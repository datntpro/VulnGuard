"""Remediation basics on asset vulnerabilities: SLA due date, assignee, human workflow status.

The observed ``status`` (OPEN/CLOSED, derived from the reporters) stays separate from ``workflow_status`` (what a
person decided). Connectors, reconcile and the matcher never write the workflow fields.
"""
import logging
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

WORKFLOW = ("NEW", "IN_PROGRESS", "RISK_ACCEPTED", "FALSE_POSITIVE")
ADMIN_WORKFLOW = ("RISK_ACCEPTED", "FALSE_POSITIVE")
EXCLUDED = ("RISK_ACCEPTED", "FALSE_POSITIVE")          # score 0 while set (an acceptance only until it expires)
REASON_MIN = 10
REASON_MAX = 1000
MAX_ACCEPT_DAYS = 365
REOPEN_RESET_DAYS = 30
MAX_DUE_DAYS = 3650


def severity_of(v) -> Optional[str]:
    s = str(v.severity or "").strip().lower()
    if s in ("critical", "high", "medium", "low", "info"):
        return s
    c = v.cvss_score
    if c is None:
        return None
    return "critical" if c >= 9 else "high" if c >= 7 else "medium" if c >= 4 else "low" if c > 0 else "info"


def sla_days(v) -> Optional[int]:
    """Days from first report to the due date (D6): KEV 7, critical 15, high 30, medium 90, low 180, info none."""
    from api.config import settings
    if v.kev:
        return settings.sla_kev_days
    return {"critical": settings.sla_days_critical, "high": settings.sla_days_high,
            "medium": settings.sla_days_medium, "low": settings.sla_days_low}.get(severity_of(v))


def due_for(v, start: Optional[datetime]) -> Optional[datetime]:
    d = sla_days(v)
    return None if d is None or start is None else start + timedelta(days=d)


def on_report(v, asset, is_new: bool, prev_status: Optional[str], prev_closed_at: Optional[datetime],
              now: datetime) -> None:
    """Called by upsert_vuln after a report is stored. Sets the default assignee and the due date at the first open
    (and on a reopen after more than 30 days closed); flags a scanner that reports a row a person set aside."""
    if v.status != "OPEN":
        return
    if is_new and not v.assignee and asset is not None and asset.owner:
        v.assignee = asset.owner
    reopened = (not is_new) and prev_status == "CLOSED"
    stale_close = reopened and prev_closed_at is not None and now - prev_closed_at > timedelta(days=REOPEN_RESET_DAYS)
    if is_new or v.due_at is None or stale_close:
        v.due_at = due_for(v, v.first_seen if is_new else now)
    if v.workflow_status in EXCLUDED and reopened:
        v.reported_again = True


def is_excluded(v, now: Optional[datetime] = None) -> bool:
    """Scored as 0: false positive, or risk accepted and not expired (D13)."""
    now = now or datetime.utcnow()
    if v.workflow_status == "FALSE_POSITIVE":
        return True
    # fail closed: an acceptance without an expiry (the API cannot create one) does not hide anything
    return v.workflow_status == "RISK_ACCEPTED" and v.accepted_until is not None and v.accepted_until > now


def is_overdue(v, now: Optional[datetime] = None) -> bool:
    now = now or datetime.utcnow()
    return v.status == "OPEN" and v.due_at is not None and v.due_at < now and not is_excluded(v, now)


def expire_acceptances(db: Session, now: Optional[datetime] = None) -> int:
    """Daily: an expired risk acceptance goes back to NEW (reason kept in the audit line) and the asset is rescored."""
    from api.asset_models import Asset, AssetVuln
    from api.services.audit_log import audit_event
    from scanner.assets.service import recompute_asset_risk
    now = now or datetime.utcnow()
    rows = db.query(AssetVuln).filter(AssetVuln.workflow_status == "RISK_ACCEPTED",
                                      AssetVuln.accepted_until.isnot(None), AssetVuln.accepted_until <= now).all()
    assets = set()
    n = 0
    for v in rows:
        until = v.accepted_until
        # conditional UPDATE: an ADMIN renewal committed since we read the row is not reset
        res = db.execute(AssetVuln.__table__.update().where(
            AssetVuln.__table__.c.id == v.id, AssetVuln.__table__.c.workflow_status == "RISK_ACCEPTED",
            AssetVuln.__table__.c.accepted_until <= now)
            .values(workflow_status="NEW", accepted_until=None, workflow_at=now, workflow_by="system"))
        if res.rowcount == 1:
            n += 1
            assets.add(v.asset_id)
            audit_event("assets", "asset.vuln.accept_expired", "system", "ok", asset_id=v.asset_id, vuln_id=v.id,
                        cve=v.cve, accepted_until=until.isoformat() if until else None)
    db.commit()
    for aid in assets:
        a = db.get(Asset, aid)
        if a is not None:
            recompute_asset_risk(db, a)
    db.commit()
    return n


def backfill_due_dates(engine) -> int:
    """One-time (ledger mark `inventory_remediation_pending`): OPEN rows without a due date get first_seen + policy."""
    from sqlalchemy import text
    from api.asset_models import AssetVuln
    with engine.connect() as conn:
        if not conn.execute(text("SELECT 1 FROM pentest_schema_migrations "
                                 "WHERE name = 'inventory_remediation_pending'")).first():
            return 0
    n = 0
    now = datetime.utcnow()
    with Session(bind=engine) as db:
        for v in db.query(AssetVuln).filter(AssetVuln.status == "OPEN", AssetVuln.due_at.is_(None)).all():
            v.due_at = due_for(v, v.first_seen or now)
            n += v.due_at is not None
        db.commit()
    with engine.connect() as conn:
        conn.execute(text("DELETE FROM pentest_schema_migrations WHERE name = 'inventory_remediation_pending'"))
        conn.commit()
    logger.warning("[Startup] inventory: SLA due date set for %s open asset vuln row(s)", n)
    return n
