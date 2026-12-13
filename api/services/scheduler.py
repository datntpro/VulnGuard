"""
Scheduler nhẹ (asyncio) cho scan theo lịch — kiểm tra mỗi 60s các ScanSchedule
đến hạn rồi chạy run_repo_scan. Không cần dependency ngoài (APScheduler…).

Chống chạy trùng: khi nhận lịch, set next_run_at ngay trước khi chạy.
Bật/tắt bằng env VULNGUARD_SCHEDULER (mặc định bật ở production).
"""
import asyncio
import logging
import os
from datetime import datetime

logger = logging.getLogger(__name__)

_task = None
_TICK_SECONDS = 60
_last_kb_check = None   # datetime lần cuối kiểm tra KB


def enabled() -> bool:
    v = os.environ.get("VULNGUARD_SCHEDULER", "").lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    # mặc định: bật khi APP_ENV=production
    return (os.environ.get("APP_ENV", "production").lower() == "production")


async def _tick():
    from api.database import SessionLocal
    from api.scm_models import ScanSchedule, ScmRepo
    from api.services.scm_service import run_repo_scan

    db = SessionLocal()
    due_ids = []
    try:
        now = datetime.utcnow()
        schedules = db.query(ScanSchedule).filter(ScanSchedule.enabled.is_(True)).all()
        for sch in schedules:
            if sch.last_status == "RUNNING":
                continue
            if sch.next_run_at is not None and sch.next_run_at > now:
                continue
            repo = db.query(ScmRepo).filter(ScmRepo.id == sch.repo_id).first()
            if not repo or not repo.enabled:
                continue
            # đánh dấu chạy ngay để tick sau không nhặt lại
            sch.last_status = "RUNNING"
            sch.next_run_at = sch.compute_next(now)
            db.commit()
            due_ids.append((sch.id, repo.id, bool(sch.email_report)))
    finally:
        db.close()

    for sch_id, repo_id, email_report in due_ids:
        logger.info(f"[scheduler] chạy lịch {sch_id} cho repo {repo_id}")
        asyncio.create_task(run_repo_scan(repo_id, email_report=email_report, schedule_id=sch_id))


async def _kb_tick():
    """Kiểm tra + tải bản KB mới theo chu kỳ kb_update_interval_hours; rescoring/matching chạy nền (single-flight)."""
    global _last_kb_check
    from datetime import timedelta

    from api.config import settings
    from api.database import engine
    from scanner.assets import intel_refresh
    # a KB that arrived by manual import/update (or while the API was down) is rescored whatever the auto-update
    # settings are; the work itself runs as a background job so this loop never waits for it
    if intel_refresh.pending():
        intel_refresh.start_background(engine)
    if not (settings.kb_auto_update and settings.kb_manifest_url):
        return
    now = datetime.utcnow()
    interval = timedelta(hours=max(1, settings.kb_update_interval_hours))
    if _last_kb_check is not None and (now - _last_kb_check) < interval:
        return
    _last_kb_check = now
    from scanner.knowledge import updater
    res = await asyncio.to_thread(updater.check_and_update)
    if res.get("updated"):
        logger.info("[scheduler] KB cập nhật %s → %s", res.get("from"), res.get("to"))
        intel_refresh.start_background(engine)
    else:
        logger.debug("[scheduler] KB: %s", res.get("reason"))


_last_nvd = None


async def _nvd_tick():
    """Every 6 h (only with an NVD API key in Settings): fetch the CPE answers that are missing or stale, then rematch."""
    global _last_nvd
    from datetime import timedelta
    from api.services import runtime_settings as rt
    if not rt.nvd_configured():
        return
    now = datetime.utcnow()
    if _last_nvd is not None and (now - _last_nvd) < timedelta(hours=6):
        return
    _last_nvd = now
    from api.database import engine
    from scanner.assets.service import BULK_LOCK
    from scanner.inventory import matcher, nvd

    def run():
        key = rt.nvd_api_key()
        st = nvd.refresh_cache(engine, key) if key else None
        if st and st["fetched"]:
            with BULK_LOCK:
                matcher.run_matcher(engine, None)
        return st
    st = await asyncio.to_thread(run)
    if st:
        logger.info("[scheduler] NVD: %s CPE fetched, %s pending", st["fetched"], st["pending"])


async def _connector_tick():
    """Start the syncs that are due (interval set, enabled). Each is claimed in the DB before it is queued, so a
    restart, a manual click or a second tick cannot start the same connector twice; syncs then run one at a time."""
    from api.database import SessionLocal
    from api.routes.connectors import _sync_bg, claim_due_connectors

    def _claim():
        db = SessionLocal()
        try:
            return claim_due_connectors(db, datetime.utcnow())
        finally:
            db.close()

    def _sweep():
        db = SessionLocal()
        try:
            return sweep_expired_claims(db)
        finally:
            db.close()
    from scanner.connectors.sync import sweep_expired_claims
    if await asyncio.to_thread(_sweep):
        logger.warning("[scheduler] connector sync(s) with an expired lease marked as error")
    for cid, token in await asyncio.to_thread(_claim):
        logger.info("[scheduler] đồng bộ connector %s", cid)
        _spawn(_sync_bg(cid, False, token))


_bg_tasks: set = set()


def _spawn(coro):
    t = asyncio.create_task(coro)          # keep a reference: the loop only holds tasks weakly
    _bg_tasks.add(t)
    t.add_done_callback(_bg_tasks.discard)


_last_accept_expiry = None


async def _remediation_tick():
    """Daily: risk acceptances past accepted_until go back to NEW and the asset is rescored."""
    global _last_accept_expiry
    now = datetime.utcnow()
    if _last_accept_expiry is not None and (now - _last_accept_expiry).total_seconds() < 86400:
        return
    _last_accept_expiry = now

    def _run():
        from api.database import SessionLocal
        from scanner.assets.remediation import expire_acceptances
        db = SessionLocal()
        try:
            return expire_acceptances(db)
        finally:
            db.close()
    n = await asyncio.to_thread(_run)
    if n:
        logger.info("[scheduler] %s risk acceptance(s) expired", n)


_last_ai_purge = None


async def _ai_purge_tick():
    """[AI PR-3] mỗi ngày: purge credential revoked/disabled quá 30 ngày (D13) + usage events quá 180 ngày (D11)."""
    global _last_ai_purge
    now = datetime.utcnow()
    if _last_ai_purge is not None and (now - _last_ai_purge).total_seconds() < 86400:
        return
    _last_ai_purge = now
    await asyncio.to_thread(_ai_purge_once)


def _ai_purge_once():
    from api.database import SessionLocal
    from api.services import ai_credentials, ai_usage
    db = SessionLocal()
    try:
        c = ai_credentials.purge_expired(db)
        u = ai_usage.purge_old(db)
        db.commit()
        if c or u:
            logger.info("[scheduler] AI purge: %s credential, %s usage event", c, u)
    finally:
        db.close()


async def _loop():
    logger.info("[scheduler] khởi động — kiểm tra lịch mỗi %ss", _TICK_SECONDS)
    while True:
        try:
            await _tick()
        except Exception as e:
            logger.warning(f"[scheduler] tick lỗi: {e}")
        try:
            await _connector_tick()
        except Exception as e:
            logger.warning(f"[scheduler] connector tick lỗi: {e}")
        try:
            await _remediation_tick()
        except Exception as e:
            logger.warning(f"[scheduler] remediation tick lỗi: {e}")
        try:
            await _kb_tick()
        except Exception as e:
            logger.warning(f"[scheduler] KB tick lỗi: {e}")
        try:
            await _nvd_tick()
        except Exception as e:
            logger.warning("[scheduler] NVD tick lỗi (%s)", type(e).__name__)
        try:
            await _ai_purge_tick()
        except Exception as e:
            logger.warning(f"[scheduler] AI purge lỗi: {e}")
        await asyncio.sleep(_TICK_SECONDS)


def start():
    global _task
    if not enabled():
        logger.info("[scheduler] tắt (VULNGUARD_SCHEDULER)")
        return
    if _task is None:
        _task = asyncio.create_task(_loop())
