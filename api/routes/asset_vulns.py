"""Remediation on asset vulnerabilities: assignee, SLA due date, workflow status with reason and expiry.

ANALYST may set assignee, due date and NEW / IN_PROGRESS. RISK_ACCEPTED and FALSE_POSITIVE are ADMIN only (like
code findings); with auth disabled they are blocked. The route enforces this because the middleware prefix list
cannot look at a field of the body.
"""
import hashlib
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from api.asset_models import Asset, AssetVuln
from api.auth_models import UserRole
from api.config import settings
from api.database import get_db
from api.routes.assets import _actor
from api.services.audit_log import audit_event
from scanner.assets import remediation as R
from scanner.assets.service import has_bad_chars, recompute_asset_risk

router = APIRouter(prefix="/api/assets", tags=["asset-vulns"])
BULK_MAX = 500
ASSIGNEE_MAX = 200


class Workflow(BaseModel):
    assignee: Optional[str] = Field(default=None, max_length=ASSIGNEE_MAX)
    clear_assignee: bool = False
    due_at: Optional[datetime] = None
    workflow_status: Optional[str] = None
    reason: Optional[str] = Field(default=None, max_length=R.REASON_MAX)
    accepted_until: Optional[datetime] = None

    @field_validator("assignee")
    @classmethod
    def _assignee(cls, v):
        if v is None:
            return v
        v = v.strip()
        if has_bad_chars(v):
            raise ValueError("assignee contains control characters")
        return v or None

    @field_validator("workflow_status")
    @classmethod
    def _status(cls, v):
        if v is not None and v not in R.WORKFLOW:
            raise ValueError(f"workflow_status must be one of {list(R.WORKFLOW)}")
        return v

    @field_validator("reason")
    @classmethod
    def _reason(cls, v):
        if v is None:
            return v
        v = v.strip()
        if has_bad_chars(v.replace("\n", " ")):
            raise ValueError("reason contains control characters")
        return v


class BulkIn(Workflow):
    ids: List[str] = Field(min_length=1, max_length=BULK_MAX)


def _naive(d: Optional[datetime]) -> Optional[datetime]:
    if d is not None and d.tzinfo is not None:
        from datetime import timezone
        d = d.astimezone(timezone.utc).replace(tzinfo=None)
    return d


def _check(p: Workflow, request: Request) -> None:
    """Validation and RBAC shared by single and bulk updates (raises HTTPException)."""
    now = datetime.utcnow()
    st = p.workflow_status
    if st in R.ADMIN_WORKFLOW:
        user = getattr(request.state, "user", None)
        if user is None or user.role != UserRole.ADMIN:
            raise HTTPException(status_code=403, detail="Chỉ ADMIN được đặt RISK_ACCEPTED / FALSE_POSITIVE")
        if len(p.reason or "") < R.REASON_MIN:
            raise HTTPException(status_code=422, detail=f"Cần lý do (ít nhất {R.REASON_MIN} ký tự)")
    if st == "RISK_ACCEPTED":
        until = _naive(p.accepted_until)
        if until is None or until <= now or until > now + timedelta(days=R.MAX_ACCEPT_DAYS):
            raise HTTPException(status_code=422, detail=f"accepted_until bắt buộc, trong tương lai và tối đa {R.MAX_ACCEPT_DAYS} ngày")
    elif p.accepted_until is not None:
        raise HTTPException(status_code=422, detail="accepted_until chỉ dùng với RISK_ACCEPTED")
    due = _naive(p.due_at)
    if due is not None and (due > now + timedelta(days=R.MAX_DUE_DAYS) or due < datetime(2000, 1, 1)):
        raise HTTPException(status_code=422, detail="due_at ngoài phạm vi cho phép")


def _apply(v: AssetVuln, p: Workflow, actor: str, now: datetime) -> None:
    if p.clear_assignee:
        v.assignee = None
    elif p.assignee is not None:
        v.assignee = p.assignee
    if p.due_at is not None:
        v.due_at = _naive(p.due_at)
    if p.workflow_status is not None:
        v.workflow_status = None if p.workflow_status == "NEW" else p.workflow_status
        v.workflow_reason = p.reason or None
        v.accepted_until = _naive(p.accepted_until) if p.workflow_status == "RISK_ACCEPTED" else None
        v.workflow_by, v.workflow_at = actor[:200], now
        v.reported_again = False
    elif p.reason is not None:
        v.workflow_reason = p.reason or None


def _out(v: AssetVuln) -> dict:
    return {"id": v.id, "asset_id": v.asset_id, "cve": v.cve, "assignee": v.assignee, "due_at": v.due_at,
            "workflow_status": v.workflow_status or "NEW", "workflow_reason": v.workflow_reason,
            "accepted_until": v.accepted_until, "overdue": R.is_overdue(v), "reported_again": bool(v.reported_again)}


def _rescore(db: Session, asset_ids) -> None:
    for aid in asset_ids:
        a = db.get(Asset, aid)
        if a is not None:
            recompute_asset_risk(db, a)
    db.commit()


@router.patch("/{asset_id}/vulns/{vuln_id}")
def patch_vuln(asset_id: str, vuln_id: str, payload: Workflow, request: Request, db: Session = Depends(get_db)):
    v = db.query(AssetVuln).filter(AssetVuln.id == vuln_id, AssetVuln.asset_id == asset_id).first()
    if not v:
        raise HTTPException(status_code=404, detail="Vuln không tồn tại")
    _check(payload, request)
    old = v.workflow_status or "NEW"
    _apply(v, payload, _actor(request), datetime.utcnow())
    db.commit()
    _rescore(db, [asset_id])
    audit_event("assets", "asset.vuln.workflow", _actor(request), "ok", asset_id=asset_id, vuln_id=v.id, cve=v.cve,
                status=f"{old}->{v.workflow_status or 'NEW'}", assignee=v.assignee,
                due_at=v.due_at.isoformat() if v.due_at else None)
    db.refresh(v)
    return _out(v)


@router.post("/vulns/bulk")
def bulk_vulns(payload: BulkIn, request: Request, db: Session = Depends(get_db)):
    ids = list(dict.fromkeys(payload.ids))
    _check(payload, request)
    rows = db.query(AssetVuln).filter(AssetVuln.id.in_(ids)).all()
    now, actor = datetime.utcnow(), _actor(request)
    for v in rows:
        _apply(v, payload, actor, now)
    db.commit()
    _rescore(db, {v.asset_id for v in rows})
    audit_event("assets", "asset.vuln.workflow", actor, "ok", bulk=True, count=len(rows),
                requested=len(ids), status=payload.workflow_status, assignee=payload.assignee,
                ids_sha=hashlib.sha256(",".join(sorted(ids)).encode()).hexdigest()[:16])
    return {"updated": len(rows), "not_found": len(ids) - len(rows)}
