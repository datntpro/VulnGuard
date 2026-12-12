"""
Asset service — upsert/dedup/merge tài sản + tính lại risk score.

dedup_key: ưu tiên mac → hostname(lower) → ip. Nhờ vậy cùng 1 máy đổi IP vẫn gộp
đúng (nếu có mac/hostname). Observation thô từ connector được normalize rồi upsert.
"""
import logging
import math
import re
from datetime import datetime
from typing import Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from api.asset_models import (
    Asset, AssetAlert, AssetSoftware, AssetVuln, AssetType, Criticality, Exposure,
    VULN_CLOSED, VULN_OPEN,
)
from scanner.connectors.base import CVE_RE, norm_status
from scanner.assets.scoring import asset_risk, band, score_vuln_row
from scanner.intel.feeds import epss_for, is_kev

logger = logging.getLogger(__name__)


def _present(v) -> bool:
    return v is not None and str(v).strip() != ""


def has_identity(norm: Dict) -> bool:
    """True when the observation carries at least one usable key (hostname, ip or mac)."""
    return any(_present(norm.get(k)) for k in ("hostname", "ip", "mac"))


def compute_dedup_key(mac: Optional[str], hostname: Optional[str], ip: Optional[str]) -> str:
    mac, hostname, ip = ((v.strip() if isinstance(v, str) else v) or None for v in (mac, hostname, ip))
    if mac:
        return "mac:" + mac.lower().replace("-", ":")
    if hostname:
        return "host:" + hostname.lower()
    if ip:
        return "ip:" + ip
    raise ValueError("no identity key")


def _enum_val(enum_cls, v, default):
    if v is None:
        return default
    try:
        return enum_cls(str(v).upper())
    except ValueError:
        return default


def _find_existing(db: Session, mac, hostname, ip) -> Optional[Asset]:
    """Match linh hoạt: mac → hostname → ip (nhiều nguồn cho định danh khác nhau về
    cùng 1 máy vẫn gộp đúng, vd NAC cho mac+hostname còn alert chỉ có hostname)."""
    if mac:
        m = "mac:" + mac.lower().replace("-", ":")
        a = db.query(Asset).filter((Asset.dedup_key == m) |
                                   (Asset.mac.isnot(None) & (func.lower(Asset.mac) == mac.lower()))).first()
        if a:
            return a
    if hostname:
        a = db.query(Asset).filter((Asset.dedup_key == "host:" + hostname.lower()) |
                                   (func.lower(Asset.hostname) == hostname.lower())).first()
        if a:
            return a
    if ip:
        a = db.query(Asset).filter((Asset.dedup_key == "ip:" + ip) | (Asset.ip == ip)).first()
        if a:
            return a
    return None


def upsert_asset(db: Session, norm: Dict, source: str) -> Asset:
    """norm: dict chuẩn hoá {hostname, ip, mac, asset_type, os, os_version, criticality,
    exposure, vlan, switch_port, nac_status, edr_agent_present, edr_health, owner, tags}."""
    if not has_identity(norm):
        raise ValueError("no identity key")
    norm = {**norm, **{k: (norm.get(k).strip() or None) for k in ("hostname", "ip", "mac")
                       if isinstance(norm.get(k), str)}}
    asset = _find_existing(db, norm.get("mac"), norm.get("hostname"), norm.get("ip"))
    if not asset:
        asset = Asset(dedup_key=compute_dedup_key(norm.get("mac"), norm.get("hostname"), norm.get("ip")))
        db.add(asset)
    else:
        # Nâng cấp dedup_key nếu nguồn mới cho định danh ổn định hơn (mac > hostname > ip)
        best = compute_dedup_key(norm.get("mac") or asset.mac, norm.get("hostname") or asset.hostname,
                                 norm.get("ip") or asset.ip)
        if best.startswith("mac:") or (best.startswith("host:") and (asset.dedup_key or "").startswith("ip:")):
            # tránh đụng unique nếu đã có asset khác giữ key này
            if not db.query(Asset).filter(Asset.dedup_key == best, Asset.id != asset.id).first():
                asset.dedup_key = best
    # Merge — chỉ ghi đè khi có giá trị mới (không xoá dữ liệu cũ bằng None)
    for f in ("hostname", "ip", "mac", "os", "os_version", "vlan", "switch_port", "nac_status",
              "edr_health", "owner"):
        if norm.get(f):
            setattr(asset, f, norm[f])
    if norm.get("asset_type"):
        asset.asset_type = _enum_val(AssetType, norm["asset_type"], AssetType.UNKNOWN)
    if norm.get("criticality"):
        asset.criticality = _enum_val(Criticality, norm["criticality"], asset.criticality or Criticality.MEDIUM)
    if norm.get("exposure"):
        asset.exposure = _enum_val(Exposure, norm["exposure"], asset.exposure or Exposure.UNKNOWN)
    if "edr_agent_present" in norm and norm["edr_agent_present"] is not None:
        asset.edr_agent_present = bool(norm["edr_agent_present"])
    if norm.get("tags"):
        asset.tags = sorted(set((asset.tags or []) + list(norm["tags"])))
    asset.sources = sorted(set((asset.sources or []) + [source]))
    asset.last_seen = datetime.utcnow()
    db.flush()
    return asset


def replace_software(db: Session, asset: Asset, items: List[Dict], source: str):
    db.query(AssetSoftware).filter(AssetSoftware.asset_id == asset.id,
                                   AssetSoftware.source == source).delete()
    for it in items:
        db.add(AssetSoftware(asset_id=asset.id, name=(it.get("name") or "")[:300],
                             version=it.get("version"), vendor=it.get("vendor"),
                             cpe=it.get("cpe"), source=source))
    db.flush()


def upsert_alert(db: Session, asset: Asset, norm: Dict, source: str):
    existing = None
    if norm.get("external_id"):
        existing = db.query(AssetAlert).filter(AssetAlert.asset_id == asset.id,
                                               AssetAlert.external_id == norm["external_id"]).first()
    a = existing or AssetAlert(asset_id=asset.id)
    a.source = source
    a.external_id = norm.get("external_id")
    a.title = (norm.get("title") or "")[:500]
    a.severity = norm.get("severity")
    a.status = norm.get("status")
    a.technique = norm.get("technique")
    a.detected_at = norm.get("detected_at")
    a.raw = norm.get("raw")
    if not existing:
        db.add(a)
    db.flush()


_VENDOR_ID_RE = re.compile(r"(QID|TENABLE|OPENVAS)-[A-Za-z0-9.\-]{1,40}", re.ASCII)
_SEVERITIES = {"critical": "critical", "high": "high", "medium": "medium", "moderate": "medium",
               "low": "low", "info": "info", "informational": "info", "untriaged": "info"}
_CLOSED_ALERT = ("closed", "resolved", "fixed", "dismissed", "false_positive")


def valid_vuln_id(vuln_id) -> Optional[str]:
    """Canonical id: an uppercase CVE, or a vendor id (QID-/TENABLE-/OPENVAS-). None when invalid."""
    v = str(vuln_id or "").strip()
    if not v or len(v) > 50:
        return None
    if CVE_RE.fullmatch(v.upper()):
        return v.upper()
    return v if _VENDOR_ID_RE.fullmatch(v) else None


def _clean_cvss(cvss) -> Optional[float]:
    if isinstance(cvss, bool):
        return None
    try:
        f = float(cvss)
    except (TypeError, ValueError):
        return None
    return None if not math.isfinite(f) else max(0.0, min(10.0, f))


def upsert_vuln(db: Session, asset: Asset, cve: str, cvss: Optional[float], title: str,
                source: str, severity: Optional[str] = None, status: str = VULN_OPEN,
                external_id: Optional[str] = None, seen_at: Optional[datetime] = None) -> Optional[AssetVuln]:
    """Create/update one vulnerability row (unique per asset + id).

    Raises ValueError for an invalid id. A CLOSED update closes the row only when the same source
    owns it (or it is already closed): one scanner reporting "fixed" must not close a finding another
    scanner still sees. An OPEN update from any source (re)opens the row and takes ownership.
    Returns None when a CLOSED update is ignored.
    """
    vid = valid_vuln_id(cve)
    if vid is None:
        raise ValueError("invalid vulnerability id")
    status = norm_status(status)
    now = datetime.utcnow()
    if seen_at is not None and seen_at <= now:       # a vendor timestamp in the future is not trusted
        now = seen_at
    v = db.query(AssetVuln).filter(AssetVuln.asset_id == asset.id, AssetVuln.cve == vid).first()
    if v is None:
        v = AssetVuln(asset_id=asset.id, cve=vid, status=VULN_OPEN, first_seen=now)
        db.add(v)
    elif status == VULN_CLOSED and v.status != VULN_CLOSED and v.source != source:
        return None
    sev = _SEVERITIES.get(str(severity or "").strip().lower())
    clean = _clean_cvss(cvss)
    if clean is not None:
        v.cvss_score = clean
    v.title = (str(title) if title else (v.title or vid))[:500]
    v.source = source
    v.severity = sev or v.severity
    if external_id:
        v.external_id = str(external_id)[:200]
    v.last_seen = now
    if status == VULN_CLOSED:
        if v.status != VULN_CLOSED:
            v.closed_at = now
        v.status = VULN_CLOSED
    else:
        v.status = VULN_OPEN
        v.closed_at = None
    if CVE_RE.fullmatch(vid):
        v.epss = epss_for(vid)
        v.kev = is_kev(vid)
    db.flush()
    return v


def recompute_asset_risk(db: Session, asset: Asset) -> float:
    """Enrich + chấm điểm từng vuln MỞ, rồi tổng hợp điểm asset. Vuln đã đóng không tính. Trả risk_score."""
    active_alerts = db.query(AssetAlert).filter(
        AssetAlert.asset_id == asset.id,
        func.lower(AssetAlert.status).notin_(_CLOSED_ALERT),
    ).count()
    asset.active_alert_count = active_alerts
    scores = []
    closed = 0
    top = None   # factors của vuln rủi ro cao nhất — để giải thích threat/context trên asset
    for v in asset.vulns:
        if v.status != VULN_OPEN:
            v.risk_score = 0.0
            closed += 1
            continue
        if CVE_RE.fullmatch(v.cve or ""):
            if v.epss is None:
                v.epss = epss_for(v.cve)
            if not v.kev:
                v.kev = is_kev(v.cve)
        r = score_vuln_row(v, asset)
        v.risk_score = r["score"]
        scores.append(r["score"])
        if top is None or r["score"] > top[0]:
            top = (r["score"], v.cve, r["factors"])
    agg = asset_risk(scores, active_alerts)
    asset.risk_score = agg["score"]
    factors = {**agg["factors"], "band": band(agg["score"]), "vuln_count": len(scores),
               "open_vuln_count": len(scores), "closed_vuln_count": closed}
    if top:
        factors["top_cve"] = top[1]
        factors["threat_mult"] = top[2].get("threat_mult")
        factors["context_mult"] = top[2].get("context_mult")
        factors["top_cvss"] = top[2].get("cvss")
        factors["top_epss"] = top[2].get("epss")
        factors["top_kev"] = top[2].get("kev")
    asset.risk_factors = factors
    db.flush()
    return asset.risk_score


def recompute_all(db: Session) -> int:
    assets = db.query(Asset).all()
    for a in assets:
        recompute_asset_risk(db, a)
    db.commit()
    return len(assets)


def recompute_if_pending(engine) -> int:
    """After the m0015 cleanup (or the m0016 backfill) every asset risk is recomputed once. The ledger mark
    `inventory_recompute_pending` is removed afterwards. Never raises (must not block boot)."""
    from sqlalchemy import text
    try:
        with engine.connect() as conn:
            pending = conn.execute(text("SELECT 1 FROM pentest_schema_migrations "
                                        "WHERE name = 'inventory_recompute_pending'")).first()
        if not pending:
            return 0
        with Session(bind=engine) as db:
            n = recompute_all(db)
        with engine.connect() as conn:
            moved = conn.execute(text("SELECT COUNT(*) FROM asset_alerts_vm_backup")).scalar()
            conn.execute(text("DELETE FROM pentest_schema_migrations WHERE name = 'inventory_recompute_pending'"))
            conn.commit()
        logger.warning("[Startup] inventory cleanup: %s asset(s) recomputed, %s alert row(s) in asset_alerts_vm_backup",
                       n, moved)
        return n
    except Exception:
        logger.exception("inventory recompute after migration failed (will retry next boot)")
        return 0
