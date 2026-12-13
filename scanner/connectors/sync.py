"""
Sync engine — kéo asset + alert từ 1 connector vào Asset inventory, rồi tính lại risk.

Alert được match về asset theo hostname/ip/mac; nếu chưa có asset thì tạo mới từ
thông tin host của alert. Sau sync, recompute risk cho các asset bị chạm.
"""
import asyncio
import logging
from dataclasses import asdict
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Optional

from sqlalchemy import or_, update
from sqlalchemy.orm import Session, sessionmaker

from api.connector_models import ConnectorConfig
from scanner.assets.service import (
    NOT_REPORTED, VULN_OPEN, _CLOSED_ALERT, close_report, find_asset, has_identity, recompute_asset_risk,
    replace_software, upsert_alert, upsert_asset, upsert_vuln, valid_vuln_id,
)
from scanner.connectors.base import NormAlert, NormAsset, NormVuln, brief_error
from scanner.connectors.registry import build_connector

logger = logging.getLogger(__name__)


def _norm_asset_dict(na: NormAsset) -> Dict:
    d = asdict(na)
    d["software"] = [{"name": s["name"], "version": s.get("version"), "vendor": s.get("vendor"),
                      "cpe": s.get("cpe")} for s in d.get("software", [])]
    return d


def connector_from_config(cfg: ConnectorConfig):
    from api.security import decrypt_secret
    secrets = {k: decrypt_secret(v) for k, v in (cfg.secrets_enc or {}).items()}
    return build_connector(cfg.kind.value if hasattr(cfg.kind, "value") else cfg.kind,
                           cfg.base_url, cfg.config or {}, secrets)


MAX_CVES_PER_FINDING = 50
MAX_ERRORS_LISTED = 20
BATCH_SIZE = 200


def _add_error(stats: Dict, msg: str) -> None:
    stats["errors_total"] += 1
    if len(stats["errors"]) < MAX_ERRORS_LISTED:
        stats["errors"].append(msg[:200])


def _apply_in_batches(db: Session, records: List, fn: Callable, stats: Dict, touched: set,
                      label: str, size: int = BATCH_SIZE) -> None:
    """Run ``fn(record) -> [(counter_key, asset_id, n), ...] | None`` over records, committing every ``size``.

    A failing batch is rolled back and replayed one record per commit, so one bad record is
    counted and skipped instead of poisoning the whole sync. ``fn`` returns None for a skipped record.
    """
    def _commit_results(results):
        db.commit()
        for r in results:
            for key, asset_id, n in (r or []):
                stats[key] += n
                if asset_id:
                    touched.add(asset_id)

    for i in range(0, len(records), size):
        batch = records[i:i + size]
        try:
            _commit_results([fn(rec) for rec in batch])
            continue
        except Exception:
            db.rollback()
        for rec in batch:                      # replay one by one
            try:
                _commit_results([fn(rec)])
            except Exception as e:
                db.rollback()
                _add_error(stats, f"{label}: {brief_error(e)}")


async def run_sync(db: Session, cfg: ConnectorConfig, force_reconcile: bool = False,
                   claim: Optional[str] = None) -> Dict:
    """Fetch from the vendor (async, network only), then apply to the database in a worker thread.

    The DB phase is plain blocking SQLAlchemy work; running it on the event loop froze the whole API during
    large imports. It uses its own session on the same engine, so ``db`` is only used to read the config and,
    afterwards, to refresh it."""
    source = (cfg.kind.value if hasattr(cfg.kind, "value") else cfg.kind).lower()
    cfg_id = cfg.id
    connector = connector_from_config(cfg)
    stats = {"assets": 0, "alerts": 0, "software": 0, "vulns": 0, "vulns_rejected": 0, "vulns_capped": 0,
             "skipped_no_key": 0, "reconciled": 0, "alerts_reconciled": 0, "errors_total": 0, "errors": []}
    fetch_failed = False          # any fetch_* raised: the sync is reported as error even if other parts worked

    try:
        assets: List[NormAsset] = await connector.fetch_assets()
    except Exception as e:
        assets = []
        fetch_failed = True
        _add_error(stats, f"fetch_assets: {brief_error(e)}")

    alerts: List[NormAlert] = []
    if getattr(connector, "emits_alerts", True):
        try:
            alerts = await connector.fetch_alerts()
        except Exception as e:
            fetch_failed = True
            _add_error(stats, f"fetch_alerts: {brief_error(e)}")
    else:
        # VM connectors report vulnerabilities (fetch_vulns), never EDR alerts
        logger.info("connector %s does not emit alerts; fetch_alerts ignored", source)

    try:
        vulns: List[NormVuln] = await connector.fetch_vulns()
    except Exception as e:
        vulns = []
        fetch_failed = True
        _add_error(stats, f"fetch_vulns: {brief_error(e)}")

    for w in getattr(connector, "warnings", None) or []:
        _add_error(stats, w)
    # optional connector report: findings dropped before the sync saw them (e.g. Tenable max_records cut)
    stats["skipped_no_key"] += int(getattr(connector, "skipped_records", 0) or 0)
    truncated = bool(getattr(connector, "truncated", False))

    bind = db.get_bind()
    db.rollback()                 # release the caller's transaction before another connection writes
    scopes = (getattr(connector, "vuln_scope", None), getattr(connector, "alert_scope", None),
              getattr(connector, "reconcile_since", None))
    stats = await asyncio.to_thread(_apply_phase, bind, cfg_id, source, assets, alerts, vulns, stats,
                                    fetch_failed, truncated, scopes, force_reconcile, claim)
    try:
        db.refresh(cfg)
    except Exception:             # connector deleted while syncing
        db.rollback()
    return stats


def _apply_phase(bind, cfg_id: str, source: str, assets: List[NormAsset], alerts: List[NormAlert],
                 vulns: List[NormVuln], stats: Dict, fetch_failed: bool, truncated: bool,
                 scopes: tuple = (None, None, None), force_reconcile: bool = False,
                 claim: Optional[str] = None) -> Dict:
    """DB phase of a sync (runs in a worker thread with its own session)."""
    db = sessionmaker(autocommit=False, autoflush=False, bind=bind)()
    try:
        return _apply_phase_db(db, cfg_id, source, assets, alerts, vulns, stats, fetch_failed, truncated,
                               scopes, force_reconcile, claim)
    finally:
        db.close()


def _apply_phase_db(db: Session, cfg_id: str, source: str, assets: List[NormAsset], alerts: List[NormAlert],
                    vulns: List[NormVuln], stats: Dict, fetch_failed: bool, truncated: bool,
                    scopes: tuple = (None, None, None), force_reconcile: bool = False,
                    claim: Optional[str] = None) -> Dict:
    touched: set = set()
    seen_vulns: set = set()          # (asset_id, vuln id) reported in this run, any status
    seen_alerts: set = set()         # (asset_id, alert external id)
    vuln_scope, alert_scope, since = scopes
    if truncated:
        stats["vulns_truncated"] = True

    def _do_asset(na: NormAsset):
        d = _norm_asset_dict(na)
        if not has_identity(d):
            return [("skipped_no_key", None, 1)]
        a = upsert_asset(db, d, source)
        if na.software:
            replace_software(db, a, [{"name": s.name, "version": s.version, "vendor": s.vendor,
                                      "cpe": s.cpe} for s in na.software], source)
        return [("assets", a.id, 1), ("software", None, len(na.software))]

    _apply_in_batches(db, assets, _do_asset, stats, touched, "asset")

    def _do_alert(al: NormAlert):
        keys = {"hostname": al.hostname, "ip": al.ip, "mac": al.mac}
        if not has_identity(keys):
            return [("skipped_no_key", None, 1)]
        a = upsert_asset(db, keys, source)
        if al.external_id:
            seen_alerts.add((a.id, al.external_id))
        upsert_alert(db, a, {"external_id": al.external_id, "title": al.title, "severity": al.severity,
                             "status": al.status or "open", "technique": al.technique,
                             "detected_at": _parse_dt(al.detected_at), "raw": al.raw}, source)
        if al.detected_at:
            a.last_edr_alert_at = _parse_dt(al.detected_at)
        return [("alerts", a.id, 1)]

    alert_errors_before = stats["errors_total"]
    _apply_in_batches(db, alerts, _do_alert, stats, touched, "alert")
    alert_clean = stats["errors_total"] == alert_errors_before

    # Closed findings first: when two findings of one host map to the same id (one CVE, several QIDs or
    # packages), an open one must win whatever the order the vendor returned them in.
    vulns.sort(key=lambda v: str(v.status or "").strip().upper() != "CLOSED")

    def _do_vuln(nv: NormVuln):
        keys = {"hostname": nv.hostname, "ip": nv.ip, "mac": nv.mac}
        if not has_identity(keys):
            return [("skipped_no_key", None, 1)]
        raw_ids = list(dict.fromkeys(nv.cves or ([nv.vuln_id] if nv.vuln_id else [])))
        ids = [i for i in raw_ids if valid_vuln_id(i)]          # validate before touching any asset
        out = []
        if len(raw_ids) > len(ids):
            out.append(("vulns_rejected", None, len(raw_ids) - len(ids)))
        if not ids:
            return out or [("vulns_rejected", None, 1)]
        all_ids = ids
        if len(ids) > MAX_CVES_PER_FINDING:
            out.append(("vulns_capped", None, len(ids) - MAX_CVES_PER_FINDING))
            ids = ids[:MAX_CVES_PER_FINDING]
        a = upsert_asset(db, keys, source)
        # capped ids count as reported (never closed for it); ids are the normalised form that is stored
        seen_vulns.update((a.id, valid_vuln_id(i)) for i in all_ids)
        written = 0
        for vid in ids:
            row = upsert_vuln(db, a, vid, nv.cvss, nv.title or "", source, severity=nv.severity,
                              status=nv.status, external_id=nv.external_id, seen_at=_parse_dt(nv.last_found))
            written += row is not None
        out.append(("vulns", a.id, written))
        return out

    errors_before = stats["errors_total"]
    _apply_in_batches(db, vulns, _do_vuln, stats, touched, "vuln")

    # Reconcile: close what the vendor stopped reporting, only for hosts it declared complete, only after a clean fetch
    reconcile_notes: List[str] = []
    clean = not fetch_failed and not truncated
    if vuln_scope is not None and clean and stats["errors_total"] == errors_before:
        try:
            ids = _scope_asset_ids(db, vuln_scope)
            n, note = _reconcile_vulns(db, source, ids, seen_vulns, touched, force_reconcile, since)
            stats["reconciled"] += n
            if note:
                reconcile_notes.append(note)
                stats["reconcile_guard"] = True
        except Exception as e:
            db.rollback()
            _add_error(stats, f"reconcile: {brief_error(e)}")
    elif vuln_scope is not None:
        reconcile_notes.append("reconcile skipped: incomplete or failed fetch")
    if alert_scope is not None and clean and alert_clean:
        try:
            ids = _scope_asset_ids(db, alert_scope)
            n, note = _reconcile_alerts(db, source, ids, seen_alerts, touched, force_reconcile)
            stats["alerts_reconciled"] += n
            if note:
                reconcile_notes.append(note)
                stats["reconcile_guard"] = True
        except Exception as e:
            db.rollback()
            _add_error(stats, f"reconcile alerts: {brief_error(e)}")

    # Recompute risk cho asset bị chạm
    from api.asset_models import Asset
    for aid in touched:
        try:
            a = db.query(Asset).filter(Asset.id == aid).first()
            if a:
                recompute_asset_risk(db, a)
            db.commit()
        except Exception as e:
            db.rollback()
            _add_error(stats, f"risk: {brief_error(e)}")

    cfg = db.get(ConnectorConfig, cfg_id)
    if cfg is None:               # deleted while syncing: the assets stay, there is no status row to update
        return stats
    status = "error" if fetch_failed or (stats["errors_total"] and not touched) else "ok"
    summary = f"Đồng bộ {stats['assets']} asset, {stats['alerts']} alert, {stats['vulns']} vuln"
    if stats["vulns_rejected"] or stats["vulns_capped"]:
        summary += f" ({stats['vulns_rejected']} ids rejected, {stats['vulns_capped']} over the per-finding cap)"
    if truncated:
        summary += ", truncated at max_records (some findings not imported)"
    if stats["reconciled"] or stats["alerts_reconciled"]:
        summary += f", closed {stats['reconciled']} vuln(s) and {stats['alerts_reconciled']} alert(s) no longer reported"
    summary += "".join(", " + n for n in reconcile_notes)
    if stats["skipped_no_key"]:
        summary += f", skipped {stats['skipped_no_key']} without host key"
    if stats["errors_total"]:
        summary += f", {stats['errors_total']} errors: " + "; ".join(stats["errors"])
    values = {"last_sync_at": datetime.utcnow(), "last_sync_status": status, "last_sync_message": summary[:1000],
              "last_sync_stats": {k: v for k, v in stats.items() if k != "errors"} | {"touched": len(touched)}}
    if claim is None:
        for k, v in values.items():
            setattr(cfg, k, v)
        db.commit()
    else:
        # Only the owner of the claim reports the result; a run that lost it (lease takeover) must not overwrite
        # the new owner's state.
        t = ConnectorConfig.__table__
        res = db.execute(update(t).where(t.c.id == cfg_id, t.c.sync_claim_id == claim).values(**values))
        db.commit()
        if res.rowcount != 1:
            logger.warning("connector %s: sync result dropped, the claim belongs to another run", cfg_id)
    return stats


# ── Reconcile ─────────────────────────────────────────────────────────────────────────────────────────
GUARD_RATIO = 0.5
GUARD_MIN_ROWS = 20
_CHUNK = 500


def _scope_asset_ids(db: Session, scope: List[Dict]) -> set:
    ids = set()
    for keys in scope:
        a = find_asset(db, keys)
        if a is not None:
            ids.add(a.id)
    return ids


def _guard(n: int, total: int, force: bool, what: str) -> Optional[str]:
    if not force and n > GUARD_MIN_ROWS and n > total * GUARD_RATIO:
        return f"reconcile skipped: would close {n} of {total} open {what} (guard)"
    return None


def _reconcile_vulns(db: Session, source: str, asset_ids: set, seen: set, touched: set,
                     force: bool = False, since: Optional[datetime] = None) -> tuple:
    """Close this source's OPEN reports on the given assets that the run did not report. Returns (closed, note).
    Other reporters of a row are untouched (close_report), and workflow fields are never written. ``since``: the
    vendor list only covers findings seen after it (Tenable's export window), so a report this source last made
    before it cannot be judged by absence and is left alone."""
    from api.asset_models import AssetVuln
    total = 0
    for rep, in db.query(AssetVuln.reporters).filter(AssetVuln.status == VULN_OPEN).yield_per(5000):
        if isinstance(rep, dict) and (rep.get(source) or {}).get("status") == VULN_OPEN:
            total += 1
    ids = sorted(asset_ids)
    stale: List[str] = []
    for i in range(0, len(ids), _CHUNK):
        for v in db.query(AssetVuln).filter(AssetVuln.asset_id.in_(ids[i:i + _CHUNK]),
                                            AssetVuln.status == VULN_OPEN):
            rep = v.reporters if isinstance(v.reporters, dict) else {}
            mine = rep.get(source) or {}
            if mine.get("status") == VULN_OPEN and (v.asset_id, v.cve) not in seen:
                if since is not None and str(mine.get("last_seen") or "") < since.isoformat():
                    continue
                stale.append(v.id)
    note = _guard(len(stale), total, force, "reports")
    if note:
        return 0, note
    closed = 0
    for i in range(0, len(stale), BATCH_SIZE):
        for v in db.query(AssetVuln).filter(AssetVuln.id.in_(stale[i:i + BATCH_SIZE])):
            if close_report(db, v, source, "not reported"):
                closed += 1
                touched.add(v.asset_id)
        db.commit()
    return closed, None


def _reconcile_alerts(db: Session, source: str, asset_ids: set, seen: set, touched: set,
                      force: bool = False) -> tuple:
    from sqlalchemy import func
    from api.asset_models import AssetAlert

    def _open(q):
        return q.filter(AssetAlert.source == source, AssetAlert.external_id.isnot(None),
                        func.lower(func.coalesce(AssetAlert.status, "open")).notin_(_CLOSED_ALERT))
    total = _open(db.query(func.count(AssetAlert.id))).scalar() or 0
    ids = sorted(asset_ids)
    stale: List[str] = []
    for i in range(0, len(ids), _CHUNK):
        for al in _open(db.query(AssetAlert).filter(AssetAlert.asset_id.in_(ids[i:i + _CHUNK]))):
            if (al.asset_id, al.external_id) not in seen:
                stale.append(al.id)
    note = _guard(len(stale), total, force, "alerts")
    if note:
        return 0, note
    for i in range(0, len(stale), BATCH_SIZE):
        for al in db.query(AssetAlert).filter(AssetAlert.id.in_(stale[i:i + BATCH_SIZE])):
            al.status = NOT_REPORTED
            touched.add(al.asset_id)
        db.commit()
    return len(stale), None


def _parse_dt(v):
    if v is None or isinstance(v, datetime):
        return v
    s = str(v).replace("Z", "+00:00")
    for parse in (datetime.fromisoformat,):
        try:
            return parse(s).replace(tzinfo=None)
        except (ValueError, TypeError):
            pass
    return None


# ── Claim (single source of truth for "is this connector syncing?") ───────────────────────────────────

def claim_sync(db: Session, cid: str, now: Optional[datetime] = None, lease_minutes: Optional[int] = None) -> Optional[str]:
    """Atomically mark the connector 'running'. Returns the claim token when this caller owns the run, else None.

    One UPDATE with the guard in its WHERE clause (compare-and-set), so two API calls, a scheduler tick and a
    second process cannot both win. A claim whose lease (renewed by the owner's heartbeat) is older than the
    lease belongs to a dead run and can be taken over. Everything the owner writes afterwards is guarded by the
    token, so a run that lost its claim cannot touch the new owner's state."""
    import uuid
    from api.config import settings
    now = now or datetime.utcnow()
    lease = timedelta(minutes=lease_minutes if lease_minutes is not None else settings.sync_lease_minutes)
    token = uuid.uuid4().hex
    t = ConnectorConfig.__table__
    res = db.execute(
        update(t).where(
            t.c.id == cid, t.c.enabled.is_(True),
            or_(t.c.last_sync_status.is_(None), t.c.last_sync_status != "running",
                t.c.sync_started_at < now - lease))
        .values(last_sync_status="running", sync_started_at=now, sync_claim_id=token))
    db.commit()
    return token if res.rowcount == 1 else None


def sweep_expired_claims(db: Session, now: Optional[datetime] = None, lease_minutes: Optional[int] = None) -> int:
    """Turn 'running' rows whose lease expired (owner dead: no heartbeat) into 'error' and release their claim.
    A row with a fresh lease belongs to a live run, maybe of another process, and is left alone."""
    from api.config import settings
    now = now or datetime.utcnow()
    lease = timedelta(minutes=lease_minutes if lease_minutes is not None else settings.sync_lease_minutes)
    t = ConnectorConfig.__table__
    res = db.execute(update(t).where(
        t.c.last_sync_status == "running", or_(t.c.sync_started_at.is_(None), t.c.sync_started_at < now - lease))
        .values(last_sync_status="error", last_sync_message="Sync interrupted (owner stopped renewing its lease)",
                last_sync_at=now, sync_started_at=None, sync_claim_id=None))
    db.commit()
    return res.rowcount
