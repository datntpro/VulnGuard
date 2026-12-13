"""
Connector API — cấu hình & đồng bộ XDR/EDR/NAC. Secret mã hoá, không bao giờ trả raw.
"""
import asyncio
import logging
import random
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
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


def _mark_sync_error(db, cid: str, message: str) -> None:
    """Record an error status on a fresh transaction; never raises."""
    try:
        db.rollback()
        c = db.get(ConnectorConfig, cid)
        if c is not None:
            c.last_sync_status = "error"
            c.last_sync_message = message[:500]
            c.last_sync_at = datetime.utcnow()
            db.commit()
    except Exception:
        logger.exception("could not record sync error for connector %s", cid)
        try:
            db.rollback()
        except Exception:
            pass


def _finish_schedule(db, cid: str, now: datetime) -> None:
    """After a run: failure counter and, on failure, a backed-off next_sync_at. Never raises."""
    try:
        db.rollback()
        c = db.get(ConnectorConfig, cid)
        if c is None:
            return
        if c.last_sync_status == "ok":
            c.consecutive_failures = 0
        else:
            c.consecutive_failures = (c.consecutive_failures or 0) + 1
            iv = c.sync_interval_minutes
            if iv and c.enabled:
                base = timedelta(minutes=iv)
                delay = min(base * (2 ** min(c.consecutive_failures, 10)), max(MAX_BACKOFF, base))
                c.next_sync_at = now + delay
        c.sync_started_at = None
        db.commit()
    except Exception:
        logger.exception("could not update schedule for connector %s", cid)
        try:
            db.rollback()
        except Exception:
            pass


async def _sync_bg(cid: str):
    """Run a sync that the caller has already claimed (``claim_sync``)."""
    db = SessionLocal()
    try:
        async with _sync_semaphore():
            c = db.get(ConnectorConfig, cid)
            if not c:
                return
            c.sync_started_at = datetime.utcnow()      # the lease counts from the actual start, not the queueing
            db.commit()
            from scanner.connectors.sync import run_sync
            await run_sync(db, c)
    except Exception as e:
        _mark_sync_error(db, cid, brief_error(e))
    except BaseException:
        # e.g. CancelledError at shutdown: record the status, then let it propagate
        _mark_sync_error(db, cid, "sync interrupted")
        raise
    finally:
        try:
            db.rollback()
            c = db.get(ConnectorConfig, cid)
            if c is not None and c.last_sync_status == "running":
                _mark_sync_error(db, cid, "sync interrupted")
            _finish_schedule(db, cid, datetime.utcnow())
        except Exception:
            logger.exception("final sync status check failed for connector %s", cid)
        db.close()


def claim_due_connectors(db, now: datetime) -> List[str]:
    """Scheduler: claim every enabled connector whose next_sync_at is due; returns the ids to run."""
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
        if claim_sync(db, cid, now):
            claimed.append(cid)
    return claimed


@router.post("/{cid}/sync")
def sync_connector(cid: str, background: BackgroundTasks, _=Depends(require_admin), db: Session = Depends(get_db)):
    c = db.query(ConnectorConfig).filter(ConnectorConfig.id == cid).first()
    if not c:
        raise HTTPException(status_code=404, detail="Connector không tồn tại")
    if not c.enabled:
        raise HTTPException(status_code=400, detail="Connector đang tắt")
    from scanner.connectors.sync import claim_sync
    if not claim_sync(db, cid):
        raise HTTPException(status_code=409, detail="Đang đồng bộ")
    background.add_task(_sync_bg, cid)
    return {"started": True}
