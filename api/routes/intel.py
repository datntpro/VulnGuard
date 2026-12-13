"""Threat intel (EPSS/KEV): status + refresh. The source of truth is the signed knowledge base."""
import asyncio

from fastapi import APIRouter, Depends, Request

from api.config import settings
from api.routes.auth import require_admin
from api.services.audit_log import audit_event
from scanner.intel.feeds import feed_status, refresh_epss, refresh_kev

router = APIRouter(prefix="/api/intel", tags=["intel"])


@router.get("/status")
def status():
    return feed_status()


@router.post("/refresh")
async def refresh(request: Request, _=Depends(require_admin)):
    """ADMIN. Normally = check for / install a new signed KB (then rescore + rematch in the background of this call);
    with INTEL_DIRECT_FETCH=true the legacy direct download is used instead."""
    if settings.intel_direct_fetch:
        ok_e, msg_e = await asyncio.to_thread(refresh_epss)
        ok_k, msg_k = await asyncio.to_thread(refresh_kev)
        return {"mode": "direct", "epss": {"ok": ok_e, "message": msg_e}, "kev": {"ok": ok_k, "message": msg_k},
                "status": feed_status()}
    from api.database import engine
    from api.routes.assets import _actor
    from scanner.assets import jobs
    from scanner.assets.intel_refresh import start_background
    from scanner.knowledge import updater
    res = await asyncio.to_thread(updater.check_and_update)
    ok = bool(res.get("updated")) or (res.get("from") is not None and res.get("from") == res.get("to"))
    after = None
    if res.get("updated"):
        after = {"started": start_background(engine), "status": jobs.status("kb_changed")}   # runs in the background
    audit_event("intel", "intel.refresh", _actor(request), "ok" if ok else "unchanged", updated=bool(res.get("updated")),
                reason=str(res.get("reason", ""))[:100])
    msg = str(res.get("reason") or ("KB " + str(res.get("to", ""))))[:200]
    return {"mode": "kb", "kb": res, "after": after, "epss": {"ok": ok, "message": msg},
            "kev": {"ok": ok, "message": msg}, "status": feed_status()}
