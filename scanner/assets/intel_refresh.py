"""Work to do after the knowledge base changed: new EPSS/KEV values and new advisories.

`kb_changed(bind)` rescoring every asset (batches of 500) and re-runs the software matcher, once per KB version
(the processed version is recorded next to the KB file). It holds `BULK_LOCK`, so a manual /recompute waits for it
(and vice versa). Blocking: call it from a worker thread.
"""
import logging
import os
import time
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from api.asset_models import Asset
from scanner.assets.service import BULK_LOCK, RECOMPUTE_BATCH, recompute_asset_risk

logger = logging.getLogger(__name__)


# After a failed run the scheduler must not restart the (long) job every 60 s: retry after 5 min, doubling to 1 h.
_BACKOFF_MIN, _BACKOFF_MAX = 300.0, 3600.0
_fail = {"count": 0, "until": 0.0}


def _now() -> float:
    return time.monotonic()


def backoff_active() -> bool:
    return _now() < _fail["until"]


def _failed() -> None:
    _fail["count"] += 1
    _fail["until"] = _now() + min(_BACKOFF_MAX, _BACKOFF_MIN * 2 ** (_fail["count"] - 1))


def _ok() -> None:
    _fail["count"], _fail["until"] = 0, 0.0


def _marker(kb_file: str) -> str:
    return kb_file + ".rescored"


def processed_version(kb_file: str) -> Optional[str]:
    try:
        with open(_marker(kb_file), "r", encoding="utf-8") as f:
            return f.read().strip() or None
    except OSError:
        return None


def _mark(kb_file: str, version: str) -> None:
    tmp = _marker(kb_file) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(version)
    os.replace(tmp, _marker(kb_file))


def pending() -> bool:
    """True when a KB is installed whose version has not been rescored yet (cheap: one stat + one small file)."""
    from scanner.knowledge.reader import get_reader
    from scanner.knowledge.store import kb_path
    r = get_reader()
    if backoff_active():
        return False
    return bool(r is not None and r.version and processed_version(kb_path()) != r.version)


def kb_changed(bind, force: bool = False) -> Dict[str, Any]:
    """Rescore + rematch when the KB version differs from the last processed one. Returns what was done.
    Blocking and long: start it with `scanner.assets.jobs.start("kb_changed", kb_changed, engine)`.
    A failure (or a matcher batch that failed) leaves the version unmarked and starts a back-off, so the scheduler
    retries later instead of every minute."""
    try:
        res = _kb_changed(bind, force)
    except Exception:
        _failed()
        raise
    if res.get("ran") and (res.get("matcher") or {}).get("failed_batches"):
        _failed()
    elif res.get("ran"):
        _ok()
    return res


def _kb_changed(bind, force: bool = False) -> Dict[str, Any]:
    from sqlalchemy import func
    from sqlalchemy.orm import selectinload, sessionmaker
    from api.asset_models import AssetAlert
    from scanner.assets.service import _CLOSED_ALERT
    from scanner.inventory.matcher import run_matcher
    from scanner.knowledge.reader import get_reader
    from scanner.knowledge.store import kb_path
    reader = get_reader()
    if reader is None:
        return {"ran": False, "reason": "no KB"}
    version = reader.version or ""
    path = kb_path()
    if not force and version and processed_version(path) == version:
        return {"ran": False, "reason": "already processed", "version": version}
    with BULK_LOCK:
        if not force and version and processed_version(path) == version:     # another run finished while we waited
            return {"ran": False, "reason": "already processed", "version": version}
        maker = sessionmaker(autocommit=False, autoflush=False, bind=bind)
        n = 0
        with maker() as db:
            ids = [r[0] for r in db.query(Asset.id).order_by(Asset.id).all()]
        for i in range(0, len(ids), RECOMPUTE_BATCH):
            chunk = ids[i:i + RECOMPUTE_BATCH]
            with maker() as db:
                alerts = dict(db.query(AssetAlert.asset_id, func.count(AssetAlert.id))
                              .filter(AssetAlert.asset_id.in_(chunk), func.lower(AssetAlert.status).notin_(_CLOSED_ALERT))
                              .group_by(AssetAlert.asset_id).all())
                for a in db.query(Asset).options(selectinload(Asset.vulns)).filter(Asset.id.in_(chunk)).all():
                    recompute_asset_risk(db, a, refresh_intel=True, active_alerts=alerts.get(a.id, 0))
                    n += 1
                db.commit()
        logger.info("[intel] KB %s: %s asset(s) rescored", version, n)
        m = run_matcher(bind, None, reader)
        logger.info("[intel] KB %s: matcher %s asset(s), %s finding(s), %s closed", version, m["assets"], m["matched"],
                    m["closed"])
        if version and not m.get("failed_batches"):
            _mark(path, version)
    return {"ran": True, "version": version, "rescored": n, "matcher": m}


def start_background(bind, force: bool = False) -> bool:
    """Start `kb_changed` as the single-flight background job (needs a running event loop). True when started."""
    from scanner.assets import jobs
    return jobs.start("kb_changed", kb_changed, bind, force)
