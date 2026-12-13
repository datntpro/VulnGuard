"""Batched writes shared by the connector sync and the CSV/SBOM imports."""
import time
from typing import Callable, Dict, List, Optional

from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from scanner.connectors.base import brief_error

BATCH_SIZE = 200
MAX_ERRORS_LISTED = 20


def add_error(stats: Dict, msg: str) -> None:
    stats["errors_total"] += 1
    if len(stats["errors"]) < MAX_ERRORS_LISTED:
        stats["errors"].append(msg[:200])


LOCK_RETRIES = 4          # "database is locked" is transient: another writer holds SQLite for a moment
LOCK_BACKOFF = 0.5


def _is_locked(exc: Exception) -> bool:
    return isinstance(exc, OperationalError) and "locked" in str(exc).lower()


def apply_in_batches(db: Session, records: List, fn: Callable, stats: Dict, touched: set,
                     label: str, size: int = BATCH_SIZE, describe: Optional[Callable] = None) -> None:
    """Run ``fn(record) -> [(counter_key, asset_id, n), ...] | None`` over records, committing every ``size``.

    A failing batch is rolled back and replayed one record per commit, so one bad record is
    counted and skipped instead of poisoning the whole run. ``fn`` returns None for a skipped record.
    A lock error is retried (with backoff) before a record is given up. ``describe(record)`` names a record in
    the error message (e.g. ``"line 12"``).
    """
    def _attempt(recs):
        for n in range(LOCK_RETRIES + 1):
            try:
                _commit_results([fn(rec) for rec in recs])
                return None
            except Exception as e:
                db.rollback()
                if not _is_locked(e) or n == LOCK_RETRIES:
                    return e
                time.sleep(LOCK_BACKOFF * (n + 1))

    def _commit_results(results):
        db.commit()
        for r in results:
            for key, asset_id, n in (r or []):
                stats[key] += n
                if asset_id:
                    touched.add(asset_id)

    for i in range(0, len(records), size):
        batch = records[i:i + size]
        if _attempt(batch) is None:
            continue
        for rec in batch:                      # replay one by one
            err = _attempt([rec])
            if err is not None:
                where = f" ({describe(rec)})" if describe else ""
                add_error(stats, f"{label}{where}: {brief_error(err)}")
