"""
Connector API — cấu hình & đồng bộ XDR/EDR/NAC. Secret mã hoá, không bao giờ trả raw.
"""
import asyncio
import logging
import random
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, field_validator
from sqlalchemy.orm import Session

from api.connector_models import ConnectorConfig, ConnectorKind
from api.database import SessionLocal, get_db
from api.routes.auth import require_admin
from api.security import decrypt_secret, encrypt_secret, mask_secret
from scanner.connectors.base import brief_error, describe_error
from scanner.connectors.registry import REGISTRY, describe

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/connectors", tags=["connectors"])


ALLOWED_INTERVALS = (60, 240, 720, 1440, 10080)      # minutes: 1 h, 4 h, 12 h, 1 d, 7 d
MAX_BACKOFF = timedelta(hours=24)


class ConnectorIn(BaseModel):
    name: str
    kind: ConnectorKind
    base_url: Optional[str] = None
    enabled: bool = True
    config: Dict[str, Any] = {}
    secrets: Dict[str, str] = {}         # write-only; chỉ gửi field muốn đặt/đổi


class ConnectorPatch(BaseModel):
    name: Optional[str] = None
    base_url: Optional[str] = None
    enabled: Optional[bool] = None
    config: Optional[Dict[str, Any]] = None
    secrets: Optional[Dict[str, str]] = None
    clear_secrets: Optional[List[str]] = None
    sync_interval_minutes: Optional[int] = None      # 0/null = manual only

    @field_validator("sync_interval_minutes")
    @classmethod
    def _interval_allowed(cls, v):
        if v is not None and v != 0 and v not in ALLOWED_INTERVALS:
            raise ValueError(f"sync_interval_minutes must be 0 or one of {sorted(ALLOWED_INTERVALS)}")
        return v


def _out(c: ConnectorConfig) -> dict:
    enc = c.secrets_enc or {}
    hints = {}
    for k, v in enc.items():
        val = decrypt_secret(v)
        hints[k] = mask_secret(val) if val else ""
    return {"id": c.id, "name": c.name, "kind": c.kind.value if c.kind else None,
            "enabled": c.enabled, "base_url": c.base_url, "config": c.config or {},
            "secret_hints": hints, "secret_fields_set": list(enc.keys()),
            "last_sync_at": c.last_sync_at, "last_sync_status": c.last_sync_status,
            "last_sync_message": c.last_sync_message, "last_sync_stats": c.last_sync_stats,
            "sync_interval_minutes": c.sync_interval_minutes, "next_sync_at": c.next_sync_at,
            "consecutive_failures": c.consecutive_failures or 0,
            "created_at": c.created_at}


@router.get("/kinds")
def list_kinds():
    labels = {"TRELLIX_XDR": "Trellix XDR (EDR)", "TRENDMICRO_VISION_ONE": "Trend Micro Vision One (XDR)",
              "FORTINAC": "FortiNAC", "WAZUH": "Wazuh (SIEM/XDR – open source)",
              "OPENVAS_GVM": "OpenVAS / Greenbone (VA – open source)",
              "TENABLE_IO": "Tenable.io (VM)", "QUALYS_VMDR": "Qualys VMDR (VM)"}
    return [{**d, "label": labels.get(d["kind"], d["kind"])} for d in describe()]


@router.get("/scheduler")
def scheduler_status(_=Depends(require_admin)):
    """Whether the background scheduler is running; stored intervals do nothing while it is off."""
    from api.services import scheduler
    return {"enabled": scheduler.enabled()}


@router.get("")
def list_connectors(_=Depends(require_admin), db: Session = Depends(get_db)):
    return [_out(c) for c in db.query(ConnectorConfig).order_by(ConnectorConfig.created_at).all()]


def _apply_secrets(c: ConnectorConfig, secrets: Dict[str, str]):
    enc = dict(c.secrets_enc or {})
    for k, v in (secrets or {}).items():
        if v:   # chỉ set khi có giá trị mới (rỗng = giữ nguyên)
            enc[k] = encrypt_secret(v)
    c.secrets_enc = enc


@router.post("", status_code=201)
def create_connector(payload: ConnectorIn, _=Depends(require_admin), db: Session = Depends(get_db)):
    c = ConnectorConfig(name=payload.name, kind=payload.kind, base_url=payload.base_url,
                        enabled=payload.enabled, config=payload.config, secrets_enc={})
    _apply_secrets(c, payload.secrets)
    db.add(c)
    db.commit()
    db.refresh(c)
    return _out(c)


@router.patch("/{cid}")
def update_connector(cid: str, payload: ConnectorPatch, _=Depends(require_admin), db: Session = Depends(get_db)):
    c = db.query(ConnectorConfig).filter(ConnectorConfig.id == cid).first()
    if not c:
        raise HTTPException(status_code=404, detail="Connector không tồn tại")
    data = payload.model_dump(exclude_unset=True)
    for f in ("name", "base_url", "enabled", "config"):
        if f in data and data[f] is not None:
            setattr(c, f, data[f])
    if "sync_interval_minutes" in data:
        iv = data["sync_interval_minutes"] or None
        if iv != c.sync_interval_minutes:
            c.sync_interval_minutes = iv
            c.consecutive_failures = 0
            c.next_sync_at = datetime.utcnow() + timedelta(minutes=1) if iv else None
    if payload.secrets:
        _apply_secrets(c, payload.secrets)
    if payload.clear_secrets:
        enc = dict(c.secrets_enc or {})
        for k in payload.clear_secrets:
            enc.pop(k, None)
        c.secrets_enc = enc
    db.commit()
    db.refresh(c)
    return _out(c)


@router.delete("/{cid}", status_code=204)
def delete_connector(cid: str, _=Depends(require_admin), db: Session = Depends(get_db)):
    c = db.query(ConnectorConfig).filter(ConnectorConfig.id == cid).first()
    if not c:
        raise HTTPException(status_code=404, detail="Connector không tồn tại")
    db.delete(c)
    db.commit()
    return None


@router.post("/{cid}/test")
async def test_connector(cid: str, _=Depends(require_admin), db: Session = Depends(get_db)):
    c = db.query(ConnectorConfig).filter(ConnectorConfig.id == cid).first()
    if not c:
        raise HTTPException(status_code=404, detail="Connector không tồn tại")
    from scanner.connectors.sync import connector_from_config
    try:
        return await connector_from_config(c).test_connection()
    except Exception as e:
        return {"ok": False, "message": describe_error(e)[:300], "detail": ""}


_sem_state: dict = {}


def _sync_semaphore() -> asyncio.Semaphore:
    """One sync at a time process-wide (SQLite has a single writer). Created per event loop."""
    loop = asyncio.get_running_loop()
    if _sem_state.get("loop") is not loop:
        _sem_state["loop"], _sem_state["sem"] = loop, asyncio.Semaphore(1)
    return _sem_state["sem"]


def _owned_update(db, cid: str, token: Optional[str], values: dict, *, only_running: bool = False) -> int:
    """UPDATE the connector row only while ``token`` is still the owner of its claim (token None = legacy callers
    without a claim: update unconditionally). Returns the number of rows changed."""
    from sqlalchemy import update
    t = ConnectorConfig.__table__
    conds = [t.c.id == cid]
    if token is not None:
        conds.append(t.c.sync_claim_id == token)
    if only_running:
        conds.append(t.c.last_sync_status == "running")
    res = db.execute(update(t).where(*conds).values(**values))
    db.commit()
    return res.rowcount


def _mark_sync_error(db, cid: str, message: str, token: Optional[str] = None) -> None:
    """Record an error status on a fresh transaction; never raises. Only the owner of the claim may do it, and only
    while the row is still 'running' (a run that already reported its result is left alone)."""
    try:
        db.rollback()
        _owned_update(db, cid, token, {"last_sync_status": "error", "last_sync_message": message[:500],
                                       "last_sync_at": datetime.utcnow()}, only_running=True)
    except Exception:
        logger.exception("could not record sync error for connector %s", cid)
        try:
            db.rollback()
        except Exception:
            pass


def _finish_schedule(db, cid: str, now: datetime, token: Optional[str] = None) -> None:
    """Release the claim of a finished run and update its failure counter / next run, in guarded statements: if the
    claim now belongs to another run (a newer claim after our result was stored), nothing is touched. Never raises."""
    try:
        db.rollback()
        q = db.query(ConnectorConfig).filter(ConnectorConfig.id == cid)
        if token is not None:
            q = q.filter(ConnectorConfig.sync_claim_id == token)
        c = q.first()
        if c is None:
            return
        values: dict = {"sync_started_at": None, "sync_claim_id": None}
        if c.last_sync_status == "ok":
            values["consecutive_failures"] = 0
        else:
            failures = (c.consecutive_failures or 0) + 1
            values["consecutive_failures"] = failures
            iv = c.sync_interval_minutes
            if iv and c.enabled:
                base = timedelta(minutes=iv)
                values["next_sync_at"] = now + min(base * (2 ** min(failures, 10)), max(MAX_BACKOFF, base))
        _owned_update(db, cid, token, values)
    except Exception:
        logger.exception("could not update schedule for connector %s", cid)
        try:
            db.rollback()
        except Exception:
            pass


_active: set = set()          # running _sync_bg tasks, cancelled at shutdown


async def cancel_all_syncs(timeout: float = 5.0) -> None:
    """Shutdown: cancel running/queued syncs and wait a bounded time for them to record 'interrupted'."""
    tasks = [t for t in _active if not t.done()]
    for t in tasks:
        t.cancel()
    if tasks:
        await asyncio.wait(tasks, timeout=timeout)


async def _heartbeat(cid: str, token: Optional[str]):
    """Renew the lease while the sync runs, so another process / the start-up reset can tell it is alive."""
    from api.config import settings

    def _beat():
        db = SessionLocal()
        try:
            return _owned_update(db, cid, token, {"sync_started_at": datetime.utcnow()}, only_running=True)
        finally:
            db.close()
    while True:
        await asyncio.sleep(max(1, settings.sync_heartbeat_seconds))
        try:
            await asyncio.to_thread(_beat)
        except Exception:
            logger.warning("sync heartbeat failed for connector %s", cid)


async def _sync_bg(cid: str, force_reconcile: bool = False, token: Optional[str] = None):
    """Run a sync that the caller has already claimed (``claim_sync``; ``token`` is its claim token). Everything this
    run writes about the claim is guarded by the token. The run has a hard time limit and a lease heartbeat."""
    from api.config import settings
    db = SessionLocal()
    me = asyncio.current_task()
    _active.add(me)
    beat = None
    try:
        if token is None:                 # adopt the claim that is current now (callers that do not pass it)
            row = db.get(ConnectorConfig, cid)
            token = row.sync_claim_id if row else None
        # the lease is renewed from the moment the run is queued: a run waiting behind another sync for longer
        # than the lease must not be taken for a dead one and swept
        beat = asyncio.create_task(_heartbeat(cid, token))
        async with _sync_semaphore():
            c = db.get(ConnectorConfig, cid)
            if not c:
                return
            # the lease counts from the actual start, not the queueing; 0 rows = the claim is no longer ours
            if _owned_update(db, cid, token, {"sync_started_at": datetime.utcnow()}, only_running=True) != 1 \
                    and token is not None:
                logger.warning("connector %s: claim lost before the sync started", cid)
                token = None
                return
            from scanner.connectors.sync import run_sync
            kw = {"claim": token}
            if force_reconcile:
                kw["force_reconcile"] = True
            try:
                await asyncio.wait_for(run_sync(db, c, **kw), timeout=settings.sync_timeout_minutes * 60)
            except asyncio.TimeoutError:
                _mark_sync_error(db, cid, f"sync timed out after {settings.sync_timeout_minutes} min", token)
    except Exception as e:
        _mark_sync_error(db, cid, brief_error(e), token)
    except BaseException:
        # e.g. CancelledError at shutdown: record the status, then let it propagate
        _mark_sync_error(db, cid, "sync interrupted", token)
        raise
    finally:
        _active.discard(me)
        if beat is not None:
            beat.cancel()
        try:
            db.rollback()
            if token is not None:
                _mark_sync_error(db, cid, "sync interrupted", token)      # no-op unless still 'running' and ours
                _finish_schedule(db, cid, datetime.utcnow(), token)
        except Exception:
            logger.exception("final sync status check failed for connector %s", cid)
        db.close()


def claim_due_connectors(db, now: datetime) -> List[tuple]:
    """Scheduler: claim every enabled connector whose next_sync_at is due; returns [(id, claim token)] to run."""
    claimed = []
    rows = db.query(ConnectorConfig).filter(
        ConnectorConfig.enabled.is_(True), ConnectorConfig.sync_interval_minutes.isnot(None),
        ConnectorConfig.sync_interval_minutes > 0, ConnectorConfig.next_sync_at.isnot(None),
        ConnectorConfig.next_sync_at <= now).all()
    ids = [(c.id, c.sync_interval_minutes) for c in rows]
    from scanner.connectors.sync import claim_sync
    for cid, iv in ids:
        # Move next_sync_at first: if the claim is lost (a manual run is active) the tick must not retry every
        # minute, and if it is won a restart in the middle cannot trigger an immediate second run.
        jitter = random.uniform(0, 0.05) * iv
        c = db.get(ConnectorConfig, cid)
        if c is None:
            continue
        c.next_sync_at = now + timedelta(minutes=iv + jitter)
        db.commit()
        token = claim_sync(db, cid, now)
        if token:
            claimed.append((cid, token))
    return claimed


@router.post("/{cid}/sync")
def sync_connector(cid: str, background: BackgroundTasks, request: Request, force_reconcile: bool = False,
                   _=Depends(require_admin), db: Session = Depends(get_db)):
    c = db.query(ConnectorConfig).filter(ConnectorConfig.id == cid).first()
    if not c:
        raise HTTPException(status_code=404, detail="Connector không tồn tại")
    if not c.enabled:
        raise HTTPException(status_code=400, detail="Connector đang tắt")
    from scanner.connectors.sync import claim_sync
    token = claim_sync(db, cid)
    if not token:
        raise HTTPException(status_code=409, detail="Đang đồng bộ")
    if force_reconcile:
        from api.services.audit_log import audit_event
        user = getattr(request.state, "user", None)
        audit_event("connectors", "connector.sync.force_reconcile", f"{getattr(user, 'id', '?')}/{getattr(user, 'email', '?')}",
                    "started", connector_id=cid, connector=c.name)
    background.add_task(_sync_bg, cid, force_reconcile, token)
    return {"started": True}
