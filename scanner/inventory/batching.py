"""Batched writes shared by the connector sync and the CSV/SBOM imports."""
from typing import Callable, Dict, List

from sqlalchemy.orm import Session

from scanner.connectors.base import brief_error

BATCH_SIZE = 200
MAX_ERRORS_LISTED = 20


def add_error(stats: Dict, msg: str) -> None:
    stats["errors_total"] += 1
    if len(stats["errors"]) < MAX_ERRORS_LISTED:
        stats["errors"].append(msg[:200])


def apply_in_batches(db: Session, records: List, fn: Callable, stats: Dict, touched: set,
                     label: str, size: int = BATCH_SIZE) -> None:
    """Run ``fn(record) -> [(counter_key, asset_id, n), ...] | None`` over records, committing every ``size``.

    A failing batch is rolled back and replayed one record per commit, so one bad record is
    counted and skipped instead of poisoning the whole run. ``fn`` returns None for a skipped record.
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
                add_error(stats, f"{label}: {brief_error(e)}")
