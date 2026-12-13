"""Asset list queries done in SQL: one filter model shared by the list route, the CSV export and MCP.

Every user value is bound as a parameter; ``LIKE`` patterns escape ``% _ \\``; sort columns come from a fixed map.
"""
import json
from typing import Annotated, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import Text, and_, case, cast, func, literal, or_, select
from sqlalchemy.orm import Query, Session

from api.asset_models import Asset, AssetAlert, AssetType, AssetVuln, Criticality, Exposure, VULN_OPEN
from scanner.connectors.base import CVE_RE

# (inclusive low, exclusive high); must mirror ``scoring.band`` (>=80 / >=60 / >=35 / >0 / 0)
BAND_RANGES = {
    "CRITICAL": (80.0, None),
    "HIGH": (60.0, 80.0),
    "MEDIUM": (35.0, 60.0),
    "LOW": (0.0, 35.0),     # strictly above 0, see _band_clause
    "INFO": (None, None),   # 0 or NULL
}
_SORTS = {"risk": Asset.risk_score, "hostname": None, "last_seen": Asset.last_seen, "first_seen": Asset.first_seen}
MAX_LIMIT = 1000
_Tag = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]


class AssetFilter(BaseModel):
    model_config = ConfigDict(extra="ignore")

    q: Optional[str] = Field(default=None, max_length=100)
    tag: List[_Tag] = Field(default_factory=list, max_length=5)
    owner: Optional[str] = Field(default=None, max_length=200)
    asset_type: Optional[AssetType] = None
    criticality: Optional[Criticality] = None
    exposure: Optional[Exposure] = None
    band: Optional[Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]] = None
    source: Optional[str] = Field(default=None, max_length=50)
    min_risk: float = Field(default=0, ge=0, le=100)
    overdue: Optional[bool] = None        # True: has an open vulnerability past its SLA due date (not accepted / FP)
    assignee: Optional[str] = Field(default=None, max_length=200)   # has an open vulnerability assigned to this person
    stale: Optional[bool] = None          # True: only stale assets, False: only fresh ones (see stale_clause)
    sort: Literal["risk", "hostname", "last_seen", "first_seen"] = "risk"
    order: Optional[Literal["asc", "desc"]] = None      # default: asc for hostname, desc for the others
    limit: int = Field(default=500, ge=1, le=MAX_LIMIT)
    offset: int = Field(default=0, ge=0, le=1_000_000)


def escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _json_array_has(db: Session, column, value: str):
    """Case-insensitive membership test on a JSON string-array column (tags, sources). Value is always bound."""
    value = value.strip().lower()
    if db.get_bind().dialect.name == "sqlite":
        je = func.json_each(column).table_valued("value")
        return select(literal(1)).select_from(je).where(func.lower(je.c.value) == value).exists()
    # other dialects: approximate match on the JSON text with the encoded token (documented as approximate)
    token = json.dumps(value, ensure_ascii=False)
    return func.lower(cast(column, Text)).like("%" + escape_like(token) + "%", escape="\\")


def _band_clause(band: str):
    lo, hi = BAND_RANGES[band]
    score = func.coalesce(Asset.risk_score, 0.0)
    if band == "INFO":
        return score <= 0
    if band == "LOW":
        return and_(score > 0, score < hi)
    conds = [score >= lo]
    if hi is not None:
        conds.append(score < hi)
    return and_(*conds)


def overdue_conditions(now):
    """Conditions of an overdue asset vulnerability: open, past its due date, not set aside by a person."""
    return (AssetVuln.status == VULN_OPEN, AssetVuln.due_at.isnot(None), AssetVuln.due_at < now,
            or_(AssetVuln.workflow_status.is_(None), AssetVuln.workflow_status.notin_(("FALSE_POSITIVE",))),
            or_(AssetVuln.workflow_status.is_(None), AssetVuln.workflow_status != "RISK_ACCEPTED",
                and_(AssetVuln.accepted_until.isnot(None), AssetVuln.accepted_until <= now)))


def stale_clause(db: Session):
    """SQL for "no connector reported this asset for STALE_DAYS": it has a connector source and ``last_seen`` is
    older than the cut-off. Manual/import-only assets are never stale. ``last_seen`` is also moved by imports, so
    an asset that a connector stopped reporting but a manual import touched counts as fresh here (the per-asset
    ``stale`` flag of the API looks at the connector sources only)."""
    from datetime import datetime, timedelta
    from api.config import settings
    from scanner.assets.service import connector_sources
    if settings.stale_days <= 0:
        return literal(False)
    cutoff = datetime.utcnow() - timedelta(days=settings.stale_days)
    has_conn = or_(*[_json_array_has(db, Asset.sources, s) for s in sorted(connector_sources())])
    if db.get_bind().dialect.name != "sqlite":
        return and_(Asset.last_seen.isnot(None), Asset.last_seen < cutoff, has_conn)
    # same rule as is_stale(): newest report of any connector source (source_last_seen), falling back to last_seen
    # for rows that have no per-source stamp of a connector
    je = func.json_each(Asset.source_last_seen).table_valued("key", "value")
    conn_keys = sorted(connector_sources())
    recent = select(literal(1)).select_from(je).where(je.c.key.in_(conn_keys), je.c.value >= cutoff.isoformat()).exists()
    any_stamp = select(literal(1)).select_from(je).where(je.c.key.in_(conn_keys)).exists()
    fresh = or_(recent, and_(~any_stamp, Asset.last_seen >= cutoff))
    return and_(has_conn, ~fresh)


def asset_query(db: Session, f: AssetFilter, paged: bool = True) -> Query:
    qry = db.query(Asset)
    if f.q:
        q = f.q.strip()
        pat = "%" + escape_like(q.lower()) + "%"
        ors = [func.lower(col).like(pat, escape="\\")
               for col in (Asset.hostname, Asset.ip, Asset.mac, Asset.owner, Asset.os)]
        if CVE_RE.fullmatch(q.upper()):
            ors.append(Asset.id.in_(db.query(AssetVuln.asset_id).filter(
                AssetVuln.cve == q.upper(), AssetVuln.status == VULN_OPEN)))
        qry = qry.filter(or_(*ors))
    for t in f.tag:
        qry = qry.filter(_json_array_has(db, Asset.tags, t))
    if f.owner:
        qry = qry.filter(func.lower(Asset.owner) == f.owner.strip().lower())
    if f.asset_type:
        qry = qry.filter(Asset.asset_type == f.asset_type)
    if f.criticality:
        qry = qry.filter(Asset.criticality == f.criticality)
    if f.exposure:
        qry = qry.filter(Asset.exposure == f.exposure)
    if f.band:
        qry = qry.filter(_band_clause(f.band))
    if f.source:
        qry = qry.filter(_json_array_has(db, Asset.sources, f.source.strip()))
    if f.min_risk:
        qry = qry.filter(func.coalesce(Asset.risk_score, 0.0) >= f.min_risk)
    if f.overdue:
        from datetime import datetime
        qry = qry.filter(Asset.id.in_(db.query(AssetVuln.asset_id).filter(*overdue_conditions(datetime.utcnow()))))
    if f.assignee:
        qry = qry.filter(Asset.id.in_(db.query(AssetVuln.asset_id).filter(
            AssetVuln.status == VULN_OPEN, func.lower(AssetVuln.assignee) == f.assignee.strip().lower())))
    if f.stale is not None:
        sc = stale_clause(db)
        qry = qry.filter(sc if f.stale else ~sc)
    desc = (f.order or ("asc" if f.sort == "hostname" else "desc")) == "desc"
    if f.sort == "hostname":
        key = func.lower(func.coalesce(Asset.hostname, Asset.ip, ""))
    else:
        key = _SORTS[f.sort]
    qry = qry.order_by(key.desc() if desc else key.asc(), Asset.id)   # id: stable paging
    if paged:
        qry = qry.limit(f.limit).offset(f.offset)
    return qry


def asset_count(db: Session, f: AssetFilter) -> int:
    return asset_query(db, f, paged=False).order_by(None).count()


def asset_aggregates(db: Session) -> dict:
    """Totals per band and assets with active alerts, in one query. Stale assets are counted in ``total`` and
    ``stale`` only, not in the bands."""
    score = func.coalesce(Asset.risk_score, 0.0)
    fresh = ~stale_clause(db)
    row = db.query(
        func.count(Asset.id),
        func.coalesce(func.sum(case((and_(score >= 80, fresh), 1), else_=0)), 0),
        func.coalesce(func.sum(case((and_(score >= 60, score < 80, fresh), 1), else_=0)), 0),
        func.coalesce(func.sum(case((and_(score >= 35, score < 60, fresh), 1), else_=0)), 0),
        func.coalesce(func.sum(case((and_(score > 0, score < 35, fresh), 1), else_=0)), 0),
        func.coalesce(func.sum(case((and_(score <= 0, fresh), 1), else_=0)), 0),
        func.coalesce(func.sum(case((func.coalesce(Asset.active_alert_count, 0) > 0, 1), else_=0)), 0),
        func.coalesce(func.sum(case((~fresh, 1), else_=0)), 0),
    ).one()
    return {"total": row[0],
            "by_band": {"CRITICAL": row[1], "HIGH": row[2], "MEDIUM": row[3], "LOW": row[4], "INFO": row[5]},
            "with_active_alerts": row[6], "stale": row[7]}
