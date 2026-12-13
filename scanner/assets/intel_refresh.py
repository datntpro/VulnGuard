"""Work to do after the knowledge base changed: new EPSS/KEV values and new advisories.

`kb_changed(bind)` rescoring every asset (batches of 500) and re-runs the software matcher, once per KB version
(the processed version is recorded next to the KB file). It holds `BULK_LOCK`, so a manual /recompute waits for it
(and vice versa). Blocking: call it from a worker thread.
"""
import logging
import os
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from api.asset_models import Asset
from scanner.assets.service import BULK_LOCK, RECOMPUTE_BATCH, recompute_asset_risk

logger = logging.getLogger(__name__)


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


def kb_changed(bind, force: bool = False) -> Dict[str, Any]:
    """Rescore + rematch when the KB version differs from the last processed one. Returns what was done."""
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
        from sqlalchemy.orm import sessionmaker
        maker = sessionmaker(autocommit=False, autoflush=False, bind=bind)
        n = 0
        with maker() as db:
            ids = [r[0] for r in db.query(Asset.id).order_by(Asset.id).all()]
        for i in range(0, len(ids), RECOMPUTE_BATCH):
            with maker() as db:
                for a in db.query(Asset).filter(Asset.id.in_(ids[i:i + RECOMPUTE_BATCH])).all():
                    recompute_asset_risk(db, a)
                    n += 1
                db.commit()
        logger.info("[intel] KB %s: %s asset(s) rescored", version, n)
        m = run_matcher(bind, None, reader)
        logger.info("[intel] KB %s: matcher %s asset(s), %s finding(s), %s closed", version, m["assets"], m["matched"],
                    m["closed"])
        if version:
            _mark(path, version)
    return {"ran": True, "version": version, "rescored": n, "matcher": m}
