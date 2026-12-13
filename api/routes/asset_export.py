"""Inventory CSV export: same filters as the asset list, formula-safe cells, bounded, streamed, audited."""
import csv
import io
import threading
import time
from datetime import datetime
from typing import Annotated, Iterator, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.asset_models import Asset, AssetVuln, VULN_OPEN
from api.database import get_db
from api.routes.assets import _actor
from api.services.audit_log import audit_event
from api.services.csv_safe import cell
from scanner.assets.query import AssetFilter, asset_query
from scanner.assets.scoring import band

class ExportFilter(AssetFilter):
    include: Optional[Literal["vulns"]] = None     # "vulns": one row per open asset vulnerability


class _ClosingStreamingResponse(StreamingResponse):
    """Starlette cancels the *send* when a client disconnects, but never closes the body generator, which would then
    only be finalized by the garbage collector. Close it here, always, and run ``on_close`` (idempotent cleanup)."""

    def __init__(self, content, on_close=None, **kw):
        super().__init__(content, **kw)
        self._on_close = on_close

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            aclose = getattr(self.body_iterator, "aclose", None)
            try:
                if aclose is not None:
                    await aclose()
            finally:
                if self._on_close is not None:
                    self._on_close()


router = APIRouter(prefix="/api/assets", tags=["assets"])

EXPORT_MAX_ROWS = 100_000
_CHUNK = 1000
_LEASE_SECONDS = 180       # a lost client cannot hold the per-user slot longer than this

ASSET_COLUMNS = ["hostname", "ip", "mac", "type", "os", "os_version", "criticality", "exposure", "owner", "tags",
                 "sources", "risk_score", "risk_band", "open_vuln_count", "active_alert_count", "first_seen",
                 "last_seen"]
VULN_COLUMNS = ["hostname", "ip", "cve", "title", "cvss", "epss", "kev", "severity", "vuln_risk_score",
                "source", "vuln_first_seen"]

_running: dict = {}
_running_lock = threading.Lock()


def _acquire(user: str):
    """Claim the user's export slot; returns a token, or None when another export of that user is running."""
    now = time.monotonic()
    with _running_lock:
        cur = _running.get(user)
        if cur is not None and now - cur[0] < _LEASE_SECONDS:
            return None
        token = object()
        _running[user] = (now, token)
        return token


def _release(user: str, token) -> None:
    """Release only the slot this export owns (a lease that expired and was re-claimed is not touched)."""
    with _running_lock:
        cur = _running.get(user)
        if cur is not None and cur[1] is token:
            del _running[user]


def _filter_summary(f: AssetFilter) -> str:
    d = f.model_dump(exclude={"limit", "offset", "include"}, mode="json", exclude_defaults=True)
    return ",".join(f"{k}={d[k]}" for k in sorted(d))[:500]


def _open_vuln_count():
    return (select(func.count(AssetVuln.id)).where(AssetVuln.asset_id == Asset.id, AssetVuln.status == VULN_OPEN)
            .correlate(Asset).scalar_subquery())


def _rows(db: Session, f: AssetFilter, include_vulns: bool, cap: int) -> Iterator[list]:
    base = asset_query(db, f, paged=False)
    if include_vulns:
        ids = asset_query(db, f, paged=False).order_by(None).with_entities(Asset.id).subquery()
        q = (db.query(Asset, AssetVuln).join(AssetVuln, AssetVuln.asset_id == Asset.id)
             .filter(AssetVuln.status == VULN_OPEN, Asset.id.in_(select(ids.c.id)))
             .order_by(func.coalesce(Asset.risk_score, 0.0).desc(), Asset.id,
                       func.coalesce(AssetVuln.risk_score, 0.0).desc(), AssetVuln.id))
        for a, v in q.limit(cap).yield_per(_CHUNK):
            yield [a.hostname, a.ip, v.cve, v.title, v.cvss_score, v.epss, bool(v.kev), v.severity,
                   v.risk_score, v.source, v.first_seen]
        return
    q = base.with_entities(Asset, _open_vuln_count()).limit(cap)
    for a, open_n in q.yield_per(_CHUNK):
        yield [a.hostname, a.ip, a.mac, a.asset_type.value if a.asset_type else None, a.os, a.os_version,
               a.criticality.value if a.criticality else None, a.exposure.value if a.exposure else None, a.owner,
               "; ".join(cell(t) for t in (a.tags or [])), "; ".join(cell(t) for t in (a.sources or [])), a.risk_score, band(a.risk_score or 0),
               open_n or 0, a.active_alert_count or 0, a.first_seen, a.last_seen]


def _count(db: Session, f: AssetFilter, include_vulns: bool) -> int:
    ids = asset_query(db, f, paged=False).order_by(None).with_entities(Asset.id)
    if not include_vulns:
        return ids.count()
    return (db.query(func.count(AssetVuln.id))
            .filter(AssetVuln.status == VULN_OPEN, AssetVuln.asset_id.in_(ids.subquery().select())).scalar() or 0)


@router.get("/export.csv")
def export_assets(request: Request, f: Annotated[ExportFilter, Query()], db: Session = Depends(get_db)):
    """One row per asset (``include=vulns``: one row per open asset vulnerability), at most 100 000 rows."""
    include_vulns = f.include == "vulns"
    actor = _actor(request)
    token = _acquire(actor)
    if token is None:
        raise HTTPException(status_code=429, detail="Một lần xuất đang chạy cho tài khoản này, thử lại sau")
    try:
        cap = EXPORT_MAX_ROWS
        total = _count(db, f, include_vulns)
        truncated = total > cap
        bind = db.get_bind()
        summary = _filter_summary(f)
        what = "asset_vulns" if include_vulns else "assets"
    except Exception:
        _release(actor, token)
        raise
    progress = {"rows": 0}

    def chunks(s: Session) -> Iterator[bytes]:
        buf = io.StringIO(newline="")
        w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
        buf.write("\ufeff")
        w.writerow(VULN_COLUMNS if include_vulns else ASSET_COLUMNS)
        for i, row in enumerate(_rows(s, f, include_vulns, cap), 1):
            w.writerow([cell(c) for c in row])
            progress["rows"] = i
            if i % _CHUNK == 0:
                yield buf.getvalue().encode("utf-8")
                buf.seek(0)
                buf.truncate(0)
        if truncated:
            w.writerow(["# truncated"])
        yield buf.getvalue().encode("utf-8")

    gen_lock = threading.Lock()          # held while a worker thread advances the chunk generator
    state = {"outcome": "aborted", "s": None, "gen": None, "closed": False}

    def cleanup() -> None:
        """Close generator and session, free the slot, write the audit line. Idempotent."""
        with gen_lock:                    # wait for an in-flight chunk (at most one) before closing the generator
            if state["closed"]:
                return
            state["closed"] = True
            try:
                if state["gen"] is not None:
                    state["gen"].close()
                if state["s"] is not None:
                    state["s"].close()
            finally:
                _release(actor, token)
                audit_event("assets", "asset.export", actor, state["outcome"], what=what, filters=summary or "-",
                            rows=progress["rows"], truncated=int(truncated))

    def advance():
        with gen_lock:
            if state["closed"]:                    # cleanup already ran (stream cancelled): start nothing new
                return None
            if state["s"] is None:
                state["s"] = Session(bind=bind)    # own session: the request session may be closed before the end
                state["gen"] = chunks(state["s"])
            return next(state["gen"], None)

    async def stream():
        """Async on purpose: when the client goes away Starlette cancels this generator, so the ``finally`` runs
        at once (slot, DB session, audit line) instead of waiting for garbage collection. Chunks are produced in a
        worker thread (the first one includes the count/sort), so the event loop is never blocked."""
        try:
            while True:
                chunk = await run_in_threadpool(advance)
                if chunk is None:
                    break
                yield chunk
            state["outcome"] = "ok"
        except Exception:
            state["outcome"] = "error"
            raise
        finally:
            finalize()

    def finalize() -> None:
        if gen_lock.acquire(blocking=False):
            gen_lock.release()
            cleanup()
        else:                              # a chunk is still being produced: finish cleaning up right after it
            threading.Thread(target=cleanup, daemon=True).start()

    headers = {
        "Content-Disposition": f'attachment; filename="vulnguard-assets-{datetime.utcnow():%Y%m%d-%H%M}.csv"',
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
    if truncated:
        headers["X-Export-Truncated"] = "1"
    return _ClosingStreamingResponse(stream(), on_close=finalize, media_type="text/csv; charset=utf-8", headers=headers)
