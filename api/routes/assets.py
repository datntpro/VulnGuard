"""
Asset inventory + risk scoring API.
"""
from typing import Annotated, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import AfterValidator, BaseModel, Field, StringConstraints, field_validator
from sqlalchemy.orm import Session

from api.asset_models import Asset, AssetAlert, AssetSoftware, AssetVuln, Criticality, Exposure
from api.config import settings
from api.database import get_db
from api.routes.auth import require_admin
from api.services.audit_log import audit_event
from scanner.assets.scoring import band
from scanner.assets.service import OWNER_MAX, has_bad_chars, TAG_MAX, TAGS_MAX, recompute_all, recompute_asset_risk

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


def _actor(request: Request) -> str:
    user = getattr(request.state, "user", None)
    if user is None:
        return "anon" if settings.auth_enabled else "auth-disabled"
    return f"{getattr(user, 'id', '?')}/{getattr(user, 'email', '?')}"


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
        "last_seen": a.last_seen, "first_seen": a.first_seen,
        "user_set_fields": list(a.user_set_fields or []),
    }
    if detail:
        d["risk_factors"] = a.risk_factors or {}
        d["software"] = [{"name": s.name, "version": s.version, "vendor": s.vendor, "source": s.source}
                         for s in a.software]
        d["vulns"] = [{"cve": v.cve, "title": v.title, "cvss_score": v.cvss_score, "epss": v.epss,
                       "kev": v.kev, "risk_score": v.risk_score, "severity": v.severity,
                       "source": v.source, "status": v.status, "external_id": v.external_id,
                       "first_seen": v.first_seen, "last_seen": v.last_seen}
                      for v in sorted(a.vulns, key=lambda x: (x.status != "OPEN", -(x.risk_score or 0)))]
        d["alerts"] = [{"source": al.source, "title": al.title, "severity": al.severity,
                        "status": al.status, "technique": al.technique, "detected_at": al.detected_at}
                       for al in a.alerts]
    return d


@router.get("")
def list_assets(sort: str = "risk", min_risk: float = 0, source: Optional[str] = None,
                db: Session = Depends(get_db)):
    q = db.query(Asset)
    rows = q.all()
    if source:
        rows = [a for a in rows if source in (a.sources or [])]
    if min_risk:
        rows = [a for a in rows if (a.risk_score or 0) >= min_risk]
    if sort == "risk":
        rows.sort(key=lambda a: a.risk_score or 0, reverse=True)
    elif sort == "hostname":
        rows.sort(key=lambda a: (a.hostname or a.ip or ""))
    return [_asset_out(a) for a in rows]


@router.get("/summary")
def assets_summary(db: Session = Depends(get_db)):
    rows = db.query(Asset).all()
    bands = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for a in rows:
        bands[band(a.risk_score or 0)] += 1
    top = sorted(rows, key=lambda a: a.risk_score or 0, reverse=True)[:10]
    return {"total": len(rows), "by_band": bands,
            "with_active_alerts": sum(1 for a in rows if (a.active_alert_count or 0) > 0),
            "top_risk": [_asset_out(a) for a in top]}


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
        fields["tags_added"] = sorted(new_tags - old_tags)
        fields["tags_removed"] = sorted(old_tags - new_tags)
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
    db.delete(a)
    db.commit()
    audit_event("assets", "asset.delete", _actor(request), "ok", **info)
    return None


@router.post("/recompute")
def recompute(request: Request, db: Session = Depends(get_db), _admin=Depends(require_admin)):
    n = recompute_all(db)
    audit_event("assets", "asset.recompute", _actor(request), "ok", count=n)
    return {"recomputed": n}
