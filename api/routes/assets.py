"""
Asset inventory + risk scoring API.
"""
from typing import Annotated, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import AfterValidator, BaseModel, Field, StringConstraints, field_validator
from sqlalchemy import func
from sqlalchemy.orm import Session

from api.asset_models import Asset, AssetAlert, AssetLink, AssetSoftware, AssetVuln, Criticality, Exposure
from api.config import settings
from api.database import get_db
from api.routes.auth import require_admin
from api.services.audit_log import LongValue, audit_event
from scanner.assets import remediation as R
from scanner.assets.query import AssetFilter, overdue_conditions, asset_aggregates, asset_count, asset_query
from scanner.assets.scoring import band
from scanner.assets.service import OWNER_MAX, has_bad_chars, is_stale, TAG_MAX, TAGS_MAX, recompute_all, recompute_asset_risk

router = APIRouter(prefix="/api/assets", tags=["assets"])


def _no_control_chars(v: str) -> str:
    if has_bad_chars(v):
        raise ValueError("Không được chứa ký tự điều khiển")
    return v


_Owner = Annotated[str, StringConstraints(strip_whitespace=True, max_length=OWNER_MAX), AfterValidator(_no_control_chars)]
_Tag = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=TAG_MAX),
                 AfterValidator(_no_control_chars)]


class AssetPatch(BaseModel):
    criticality: Optional[Criticality] = None
    exposure: Optional[Exposure] = None
    owner: Optional[_Owner] = None
    tags: Optional[List[_Tag]] = Field(default=None, max_length=TAGS_MAX)
    # hand the field back to the connectors (the value stays until the next sync)
    release_fields: Optional[List[Literal["criticality", "exposure", "owner", "tags"]]] = None

    @field_validator("criticality", "exposure", mode="before")
    @classmethod
    def _empty_enum_is_unset(cls, v):
        return None if isinstance(v, str) and not v.strip() else v

    @field_validator("tags")
    @classmethod
    def _dedupe_tags(cls, v):
        if v is None:
            return v
        seen, out = set(), []
        for t in v:
            if t.lower() not in seen:
                seen.add(t.lower())
                out.append(t)
        return out


AUDIT_TAGS_MAX = 20   # tags listed per audit line (the count is always exact)


def _actor(request: Request) -> str:
    user = getattr(request.state, "user", None)
    if user is None:
        return "anon" if settings.auth_enabled else "auth-disabled"
    return f"{getattr(user, 'id', '?')}/{getattr(user, 'email', '?')}"


def _match_fields(v) -> dict:
    """Matcher metadata, shown only while the matcher's own report is OPEN (it stays on the row after it closes)."""
    r = v.reporters if isinstance(v.reporters, dict) else {}
    cur = r.get("vg_match")
    if isinstance(cur, dict) and str(cur.get("status", "")).upper() == "OPEN":
        return {"match_method": v.match_method, "confidence": v.confidence, "evidence": v.evidence}
    return {"match_method": None, "confidence": None, "evidence": None}


def _reporter_list(v) -> list:
    r = v.reporters if isinstance(v.reporters, dict) else {}
    return [{"source": k, "status": x.get("status"), "last_seen": x.get("last_seen")}
            for k, x in r.items() if isinstance(x, dict)]


def _asset_out(a: Asset, detail: bool = False) -> dict:
    d = {
        "id": a.id, "hostname": a.hostname, "ip": a.ip, "mac": a.mac,
        "asset_type": a.asset_type.value if a.asset_type else None,
        "os": a.os, "os_version": a.os_version,
        "criticality": a.criticality.value if a.criticality else None,
        "exposure": a.exposure.value if a.exposure else None,
        "owner": a.owner, "tags": a.tags or [], "vlan": a.vlan, "nac_status": a.nac_status,
        "edr_agent_present": a.edr_agent_present, "edr_health": a.edr_health,
        "active_alert_count": a.active_alert_count, "sources": a.sources or [],
        "risk_score": a.risk_score, "risk_band": band(a.risk_score or 0),
        "last_seen": a.last_seen, "first_seen": a.first_seen, "stale": is_stale(a),
        "user_set_fields": list(a.user_set_fields or []),
    }
    if detail:
        d["risk_factors"] = a.risk_factors or {}
        d["software_count"] = len(a.software)
        d["software"] = [{"name": s.name, "version": s.version, "vendor": s.vendor, "source": s.source,
                          "purl": s.purl, "ecosystem": s.ecosystem, "cpe": s.cpe}
                         for s in a.software[:500]]
        d["overdue_count"] = sum(1 for v in a.vulns if R.is_overdue(v))
        d["vulns"] = [{"id": v.id, "assignee": v.assignee, "due_at": v.due_at,
                       "workflow_status": v.workflow_status or "NEW", "workflow_reason": v.workflow_reason,
                       "accepted_until": v.accepted_until, "overdue": R.is_overdue(v),
                       "reported_again": bool(v.reported_again), "cve": v.cve, "title": v.title, "cvss_score": v.cvss_score, "epss": v.epss,
                       "kev": v.kev, "risk_score": v.risk_score, "severity": v.severity,
                       "source": v.source, "status": v.status, "external_id": v.external_id,
                       **_match_fields(v),
                       "first_seen": v.first_seen, "last_seen": v.last_seen,
                       "reporters": _reporter_list(v)}
                      for v in sorted(a.vulns, key=lambda x: (x.status != "OPEN", -(x.risk_score or 0)))]
        d["alerts"] = [{"source": al.source, "title": al.title, "severity": al.severity,
                        "status": al.status, "technique": al.technique, "detected_at": al.detected_at}
                       for al in a.alerts]
    return d


@router.get("")
def list_assets(response: Response, f: Annotated[AssetFilter, Query()], db: Session = Depends(get_db)):
    """Filtered, sorted and paged in SQL. The body stays a list; the total number of matches is in ``X-Total-Count``."""
    response.headers["X-Total-Count"] = str(asset_count(db, f))
    rows = asset_query(db, f).all()
    out = [_asset_out(a) for a in rows]
    if rows:       # one grouped query for the overdue counts (no per-asset vuln loading)
        from datetime import datetime
        counts = dict(db.query(AssetVuln.asset_id, func.count(AssetVuln.id)).filter(
            AssetVuln.asset_id.in_([a.id for a in rows]), *overdue_conditions(datetime.utcnow()))
            .group_by(AssetVuln.asset_id).all())
        for o in out:
            o["overdue_count"] = counts.get(o["id"], 0)
    return out


@router.get("/summary")
def assets_summary(db: Session = Depends(get_db)):
    agg = asset_aggregates(db)
    top = db.query(Asset).order_by(func.coalesce(Asset.risk_score, 0.0).desc(), Asset.id).limit(10).all()
    return {**agg, "top_risk": [_asset_out(a) for a in top]}


@router.get("/rematch")
def rematch_status():
    from scanner.assets import jobs
    return jobs.status("rematch")


@router.get("/recompute")
def recompute_status():
    from scanner.assets import jobs
    return jobs.status("recompute")


@router.get("/{asset_id}")
def get_asset(asset_id: str, db: Session = Depends(get_db)):
    a = db.query(Asset).filter(Asset.id == asset_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="Asset không tồn tại")
    return _asset_out(a, detail=True)


@router.patch("/{asset_id}")
def patch_asset(asset_id: str, payload: AssetPatch, request: Request, db: Session = Depends(get_db)):
    a = db.query(Asset).filter(Asset.id == asset_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="Asset không tồn tại")
    data = payload.model_dump(exclude_unset=True)
    # a value equal to the stored one (after normalisation) is "no change": no lock, no audit field
    if data.get("criticality") is not None and a.criticality is not None and data["criticality"] == a.criticality:
        data.pop("criticality")
    if data.get("exposure") is not None and a.exposure is not None and data["exposure"] == a.exposure:
        data.pop("exposure")
    if "owner" in data and (data["owner"] or None) == ((a.owner or "").strip() or None):
        data.pop("owner")
    if data.get("tags") is not None and sorted(data["tags"]) == sorted(a.tags or []):
        data.pop("tags")
    fields = {}   # one audit field per value, each capped separately; the field names are always listed in full
    if "criticality" in data and data["criticality"]:
        old = a.criticality.value if a.criticality else None
        a.criticality = data["criticality"]
        fields["criticality"] = f"{old}->{a.criticality.value}"
    if "exposure" in data and data["exposure"]:
        old = a.exposure.value if a.exposure else None
        a.exposure = data["exposure"]
        fields["exposure"] = f"{old}->{a.exposure.value}"
    if "owner" in data:
        fields["owner_old"], fields["owner_new"] = a.owner, data["owner"]
        a.owner = data["owner"]
    if "tags" in data and data["tags"] is not None:
        old_tags, new_tags = set(a.tags or []), set(data["tags"])
        added, removed = sorted(new_tags - old_tags), sorted(old_tags - new_tags)
        fields["tags_added_count"], fields["tags_removed_count"] = len(added), len(removed)
        fields["tags_added"] = LongValue(",".join(added[:AUDIT_TAGS_MAX]))
        fields["tags_removed"] = LongValue(",".join(removed[:AUDIT_TAGS_MAX]))
        a.tags = sorted(data["tags"])
    # every field set to a value is locked against connector overwrites; a null changes nothing for
    # criticality/exposure/tags and clears owner, and in no case locks the field
    locked = set(a.user_set_fields or []) | {f for f in ("criticality", "exposure", "owner", "tags")
                                             if data.get(f) is not None}
    locked -= set(data.get("release_fields") or [])
    a.user_set_fields = sorted(locked)
    recompute_asset_risk(db, a)   # criticality/exposure đổi → risk đổi
    db.commit()
    names = sorted({k.split("_")[0] for k in fields} | set(data.get("release_fields") or []))
    audit_event("assets", "asset.patch", _actor(request), "ok", asset_id=a.id, hostname=a.hostname,
                fields=",".join(names) or "none", release_fields=",".join(data.get("release_fields") or []) or "-",
                locked=",".join(a.user_set_fields or []) or "-", **fields)
    return _asset_out(a, detail=True)


@router.delete("/{asset_id}", status_code=204)
def delete_asset(asset_id: str, request: Request, db: Session = Depends(get_db),
                 _admin=Depends(require_admin)):
    a = db.query(Asset).filter(Asset.id == asset_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="Asset không tồn tại")
    info = dict(asset_id=a.id, hostname=a.hostname, ip=a.ip, vulns=len(a.vulns), alerts=len(a.alerts),
                software=len(a.software))
    db.query(AssetLink).filter(AssetLink.asset_id == a.id).delete()
    db.delete(a)
    db.commit()
    audit_event("assets", "asset.delete", _actor(request), "ok", **info)
    return None


@router.post("/rematch", status_code=202)
async def rematch(request: Request, db: Session = Depends(get_db), _admin=Depends(require_admin)):
    """ADMIN. Re-run the software matcher over every asset with software, as a single-flight background job (202).
    Poll `GET /api/assets/rematch` for the outcome."""
    from scanner.assets import jobs
    from scanner.assets.service import BULK_LOCK
    from scanner.inventory.matcher import run_matcher
    bind = db.get_bind()
    db.rollback()

    def _locked():
        with BULK_LOCK:                       # queue behind a recompute / KB-update rescoring
            res = run_matcher(bind, None)
        audit_event("assets", "asset.rematch.done", "job", "ok" if not res.get("failed_batches") else "partial",
                    assets=res["assets"], matched=res["matched"], closed=res["closed"],
                    failed_batches=res.get("failed_batches", 0), kb=str(res["kb"]))
        return res
    started = jobs.start("rematch", _locked)
    audit_event("assets", "asset.rematch", _actor(request), "started" if started else "already_running")
    return {"started": started, "running": jobs.is_running("rematch"), "status": jobs.status("rematch")}


@router.post("/recompute", status_code=202)
async def recompute(request: Request, db: Session = Depends(get_db), _admin=Depends(require_admin)):
    """ADMIN. Recompute every asset's risk as a single-flight background job (202), like rematch: no HTTP thread waits
    behind the bulk lock. Poll `GET /api/assets/recompute` for the outcome."""
    from scanner.assets import jobs
    bind = db.get_bind()
    db.rollback()

    def _run():
        try:
            with Session(bind=bind) as s:
                n = recompute_all(s)                   # takes BULK_LOCK itself
        except Exception as e:
            audit_event("assets", "asset.recompute.done", "job", "error", error=type(e).__name__)
            raise
        audit_event("assets", "asset.recompute.done", "job", "ok", count=n)
        return {"recomputed": n}
    started = jobs.start("recompute", _run)
    audit_event("assets", "asset.recompute", _actor(request), "started" if started else "already_running")
    return {"started": started, "running": jobs.is_running("recompute"), "status": jobs.status("recompute")}
