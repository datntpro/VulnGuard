"""Scheduled connector sync: claim compare-and-set, lease, due selection, backoff, interval validation,
DB phase off the event loop (inventory P1-11)."""
import asyncio
import threading
import time
from datetime import datetime, timedelta

from api.auth_models import UserRole
from api.connector_models import ConnectorConfig
from api.database import SessionLocal
from api.routes import connectors as routes
from scanner.connectors import sync
from scanner.connectors.base import NormAsset
from tests._authutil import bearer, login, make_user, new_client
from tests._inventory import FakeConnector, fresh_db, make_config, run_async

NOW = datetime(2026, 1, 1, 12, 0, 0)


def _cfg(db, **kw):
    c = make_config(db)
    for k, v in kw.items():
        setattr(c, k, v)
    db.commit()
    return c.id


def _row(db, cid):
    db.expire_all()
    return db.get(ConnectorConfig, cid)


def _app_connector(name):
    db = SessionLocal()
    try:
        c0 = ConnectorConfig(name=name, kind="QUALYS_VMDR", enabled=True, config={}, secrets_enc={})
        db.add(c0)
        db.commit()
        return c0.id
    finally:
        db.close()


# ── claim ──
def test_claim_two_sessions_exactly_one_wins():
    with fresh_db() as db:
        cid = _cfg(db)
        other = db.session_factory()
        try:
            assert sync.claim_sync(db, cid, NOW)
            assert sync.claim_sync(other, cid, NOW) is None
        finally:
            other.close()
        assert _row(db, cid).last_sync_status == "running"


def test_claim_threads_race_single_winner():
    with fresh_db() as db:
        cid = _cfg(db)
        results, barrier = [], threading.Barrier(8)

        def worker():
            s = db.session_factory()
            try:
                barrier.wait()
                results.append(bool(sync.claim_sync(s, cid, NOW)))
            finally:
                s.close()
        ts = [threading.Thread(target=worker) for _ in range(8)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert results.count(True) == 1


def test_claim_refused_when_disabled():
    with fresh_db() as db:
        cid = _cfg(db, enabled=False)
        assert sync.claim_sync(db, cid, NOW) is None


def test_lease_expiry_allows_reclaim():
    with fresh_db() as db:
        cid = _cfg(db, last_sync_status="running", sync_started_at=NOW - timedelta(minutes=119))
        assert sync.claim_sync(db, cid, NOW, lease_minutes=120) is None
        assert sync.claim_sync(db, cid, NOW + timedelta(minutes=2), lease_minutes=120)


def test_claim_after_error_but_not_over_a_running_row_without_lease():
    with fresh_db() as db:
        a = _cfg(db, last_sync_status="error")
        b = _cfg(db, last_sync_status="running", sync_started_at=None)      # legacy row: the boot sweep resets it
        assert sync.claim_sync(db, a, NOW) and sync.claim_sync(db, b, NOW) is None
        assert sync.sweep_expired_claims(db, NOW) == 1 and sync.claim_sync(db, b, NOW)


def test_manual_sync_409_while_running(monkeypatch):
    cid = _app_connector("manual-409")
    started = []

    async def fake_bg(c, *a):
        started.append(c)
    monkeypatch.setattr(routes, "_sync_bg", fake_bg)
    email, _ = make_user(UserRole.ADMIN)
    cl = new_client()
    h = bearer(login(cl, email))
    assert cl.post(f"/api/connectors/{cid}/sync", headers=h).status_code == 200
    assert cl.post(f"/api/connectors/{cid}/sync", headers=h).status_code == 409
    assert started == [cid]


# ── due selection ──
def test_tick_picks_only_due_and_enabled():
    with fresh_db() as db:
        due = _cfg(db, sync_interval_minutes=60, next_sync_at=NOW - timedelta(minutes=1))
        _cfg(db, sync_interval_minutes=60, next_sync_at=NOW + timedelta(minutes=5))              # not due
        _cfg(db, sync_interval_minutes=60, next_sync_at=NOW - timedelta(minutes=1), enabled=False)
        _cfg(db, sync_interval_minutes=None, next_sync_at=NOW - timedelta(minutes=1))            # manual only
        _cfg(db, sync_interval_minutes=0, next_sync_at=NOW - timedelta(minutes=1))
        _cfg(db, sync_interval_minutes=60, next_sync_at=NOW - timedelta(minutes=1), last_sync_status="running",
             sync_started_at=NOW)                                                                # already running
        assert [c for c, _ in routes.claim_due_connectors(db, NOW)] == [due]
        r = _row(db, due)
        assert r.last_sync_status == "running"
        assert NOW + timedelta(minutes=60) <= r.next_sync_at <= NOW + timedelta(minutes=63)  # + 0-5 % jitter
        assert routes.claim_due_connectors(db, NOW) == []                                    # no second pick


def test_clock_jump_gives_one_run_not_a_burst():
    with fresh_db() as db:
        cid = _cfg(db, sync_interval_minutes=60, next_sync_at=NOW)
        later = NOW + timedelta(days=1)
        assert [c for c, _ in routes.claim_due_connectors(db, later)] == [cid]
        _row(db, cid).last_sync_status = "ok"
        db.commit()
        assert routes.claim_due_connectors(db, later + timedelta(minutes=1)) == []


# ── backoff ──
def _finish(db, cid, status):
    c = _row(db, cid)
    c.last_sync_status = status
    db.commit()
    routes._finish_schedule(db, cid, NOW)
    return _row(db, cid)


def test_backoff_growth_cap_and_reset():
    with fresh_db() as db:
        cid = _cfg(db, sync_interval_minutes=60)
        delays = []
        for _ in range(8):
            r = _finish(db, cid, "error")
            delays.append((r.next_sync_at - NOW).total_seconds() / 3600)
        assert delays[:4] == [2, 4, 8, 16] and delays[4:] == [24] * 4
        assert _row(db, cid).consecutive_failures == 8
        r = _finish(db, cid, "ok")
        assert r.consecutive_failures == 0 and r.sync_started_at is None


def test_long_interval_not_shortened_by_cap():
    with fresh_db() as db:
        cid = _cfg(db, sync_interval_minutes=10080)
        r = _finish(db, cid, "error")
        assert r.next_sync_at - NOW == timedelta(days=7)


def test_disabled_mid_sync_not_rescheduled():
    with fresh_db() as db:
        cid = _cfg(db, sync_interval_minutes=60, next_sync_at=None, enabled=False)
        r = _finish(db, cid, "error")
        assert r.next_sync_at is None


def test_connector_deleted_during_finish_is_harmless():
    with fresh_db() as db:
        cid = _cfg(db, sync_interval_minutes=60)
        db.delete(_row(db, cid))
        db.commit()
        routes._finish_schedule(db, cid, NOW)


# ── API ──
def test_interval_validation_and_next_sync():
    cid = _app_connector("iv")
    admin, _ = make_user(UserRole.ADMIN)
    analyst, _ = make_user(UserRole.ANALYST)
    viewer, _ = make_user(UserRole.VIEWER)
    cl = new_client()
    h = bearer(login(cl, admin))
    for bad in (1, 59, 61, 100000, -60):
        assert cl.patch(f"/api/connectors/{cid}", json={"sync_interval_minutes": bad}, headers=h).status_code == 422
    r = cl.patch(f"/api/connectors/{cid}", json={"sync_interval_minutes": 240}, headers=h)
    assert r.status_code == 200 and r.json()["sync_interval_minutes"] == 240 and r.json()["next_sync_at"]
    assert r.json()["consecutive_failures"] == 0
    r = cl.patch(f"/api/connectors/{cid}", json={"sync_interval_minutes": 0}, headers=h)
    assert r.json()["sync_interval_minutes"] is None and r.json()["next_sync_at"] is None
    for who in (analyst, viewer):
        c2 = new_client()
        assert c2.patch(f"/api/connectors/{cid}", json={"sync_interval_minutes": 60},
                        headers=bearer(login(c2, who))).status_code == 403
    assert "enabled" in cl.get("/api/connectors/scheduler", headers=h).json()


# ── DB phase off the event loop ──
def test_db_phase_runs_in_worker_thread(monkeypatch):
    seen = []
    real = sync._apply_phase

    def spy(*a, **k):
        seen.append(threading.current_thread() is threading.main_thread())
        return real(*a, **k)
    monkeypatch.setattr(sync, "_apply_phase", spy)
    with fresh_db() as db:
        cfg = make_config(db)
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: FakeConnector(
            assets=[NormAsset(hostname="h1", ip="10.0.0.1")]))
        run_async(sync.run_sync(db, cfg))
        assert seen == [False]
        assert cfg.last_sync_status == "ok" and cfg.last_sync_stats["assets"] == 1


def test_event_loop_stays_responsive_during_large_db_phase(monkeypatch):
    n = 3000
    assets = [NormAsset(hostname=f"bulk-{i}", ip=f"10.{i // 250}.{i % 250}.1") for i in range(n)]
    with fresh_db() as db:
        cfg = make_config(db)
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: FakeConnector(assets=assets))
        ticks, done = [], []

        async def main():
            async def heartbeat():
                while not done:
                    ticks.append(time.monotonic())
                    await asyncio.sleep(0.01)
            hb = asyncio.create_task(heartbeat())
            await asyncio.sleep(0.05)
            await sync.run_sync(db, cfg)
            done.append(1)
            await hb
        run_async(main())
        assert cfg.last_sync_stats["assets"] == n
        # the loop kept ticking while the blocking DB phase ran: it was not frozen for the whole sync
        gaps = [b - a for a, b in zip(ticks, ticks[1:])]
        total = ticks[-1] - ticks[0]
        assert len(ticks) > 5 and max(gaps) < max(0.5, total / 2)


def test_sync_when_connector_deleted_mid_run(monkeypatch):
    with fresh_db() as db:
        cfg = make_config(db)
        cid = cfg.id

        class Deleting(FakeConnector):
            async def fetch_vulns(self):
                s = db.session_factory()
                s.delete(s.get(ConnectorConfig, cid))
                s.commit()
                s.close()
                return []
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: Deleting(
            assets=[NormAsset(hostname="h9", ip="10.9.9.9")]))
        stats = run_async(sync.run_sync(db, cfg))
        assert stats["assets"] == 1


def test_boot_reset_only_clears_expired_leases(monkeypatch):
    """Two app instances on one DB: the second one's start-up must not reset the first one's live run (F3)."""
    import api.database
    import api.main
    with fresh_db() as db:
        live = _cfg(db, last_sync_status="running", sync_started_at=datetime.utcnow(), sync_claim_id="A")
        dead = _cfg(db, last_sync_status="running", sync_started_at=datetime.utcnow() - timedelta(minutes=30),
                    sync_claim_id="B")
        legacy = _cfg(db, last_sync_status="running", sync_started_at=None)
        monkeypatch.setattr(api.database, "SessionLocal", db.session_factory)
        api.main._cleanup_stale_connector_syncs()
        assert _row(db, live).last_sync_status == "running" and _row(db, live).sync_claim_id == "A"
        for cid in (dead, legacy):
            r = _row(db, cid)
            assert r.last_sync_status == "error" and r.sync_started_at is None and r.sync_claim_id is None
            assert sync.claim_sync(db, cid)
        assert sync.claim_sync(db, live) is None                    # still owned by the live run


def test_syncs_run_one_at_a_time(monkeypatch):
    """Two claimed connectors started together: the global semaphore serialises the sync phase."""
    active, peak = [0], [0]

    async def slow_run_sync(session, cfg, **kw):
        active[0] += 1
        peak[0] = max(peak[0], active[0])
        await asyncio.sleep(0.05)
        active[0] -= 1
        cfg.last_sync_status = "ok"
        session.commit()
    with fresh_db() as db:
        a, b = _cfg(db), _cfg(db)
        ta, tb = sync.claim_sync(db, a), sync.claim_sync(db, b)
        assert ta and tb
        monkeypatch.setattr(sync, "run_sync", slow_run_sync)
        monkeypatch.setattr(routes, "SessionLocal", db.session_factory)

        async def both():
            await asyncio.gather(routes._sync_bg(a), routes._sync_bg(b))
        run_async(both())
        assert peak[0] == 1
        assert _row(db, a).last_sync_status == "ok" and _row(db, b).last_sync_status == "ok"


# ── owner-aware finish (F1) ──
def test_finish_of_run_a_does_not_touch_a_newer_claim():
    """Run A stored its result; a new claim B lands before A's final cleanup: A must not clear or fail B."""
    with fresh_db() as db:
        cid = _cfg(db, sync_interval_minutes=60)
        ta = sync.claim_sync(db, cid, NOW)
        c = _row(db, cid)
        c.last_sync_status = "ok"                       # A's result is stored (status no longer 'running')
        db.commit()
        tb = sync.claim_sync(db, cid, NOW + timedelta(seconds=1))
        assert tb and tb != ta
        routes._mark_sync_error(db, cid, "sync interrupted", ta)
        routes._finish_schedule(db, cid, NOW, ta)
        r = _row(db, cid)
        assert r.last_sync_status == "running" and r.sync_claim_id == tb and r.sync_started_at is not None
        assert r.consecutive_failures == 0 and r.next_sync_at is None
        assert sync.claim_sync(db, cid, NOW + timedelta(seconds=2)) is None      # B still holds it
        routes._finish_schedule(db, cid, NOW, tb)                                # the owner can release
        assert _row(db, cid).sync_claim_id is None


def test_run_that_lost_its_claim_does_not_write_its_result(monkeypatch):
    with fresh_db() as db:
        cfg = make_config(db)
        token = sync.claim_sync(db, cfg.id)
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: FakeConnector(
            assets=[NormAsset(hostname="lc-1", ip="10.8.0.1")]))
        # the lease is taken over by another run before this one reports
        s2 = db.session_factory()
        s2.execute(ConnectorConfig.__table__.update().where(ConnectorConfig.__table__.c.id == cfg.id)
                   .values(sync_claim_id="other", last_sync_status="running"))
        s2.commit()
        s2.close()
        run_async(sync.run_sync(db, cfg, claim=token))
        r = _row(db, cfg.id)
        assert r.sync_claim_id == "other" and r.last_sync_status == "running" and r.last_sync_stats is None


def test_sync_bg_full_cycle_releases_only_its_own_claim(monkeypatch):
    with fresh_db() as db:
        cid = _cfg(db, sync_interval_minutes=60)
        token = sync.claim_sync(db, cid)
        monkeypatch.setattr(routes, "SessionLocal", db.session_factory)
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: FakeConnector(
            assets=[NormAsset(hostname="fc-1", ip="10.8.1.1")]))
        run_async(routes._sync_bg(cid, False, token))
        r = _row(db, cid)
        assert r.last_sync_status == "ok" and r.sync_claim_id is None and r.sync_started_at is None


# ── hung connector (F2) ──
def test_hung_sync_times_out_and_frees_the_queue(monkeypatch):
    from api.config import settings
    monkeypatch.setattr(settings, "sync_timeout_minutes", 0.02)       # ~1.2 s

    class Hang(FakeConnector):
        async def fetch_assets(self):
            await asyncio.sleep(3600)
    with fresh_db() as db:
        a, b = _cfg(db), _cfg(db)
        ta, tb = sync.claim_sync(db, a), sync.claim_sync(db, b)
        monkeypatch.setattr(routes, "SessionLocal", db.session_factory)
        monkeypatch.setattr(sync, "connector_from_config", lambda c: Hang() if c.id == a else FakeConnector(
            assets=[NormAsset(hostname="q-1", ip="10.8.2.1")]))

        async def both():
            await asyncio.wait_for(asyncio.gather(routes._sync_bg(a, False, ta), routes._sync_bg(b, False, tb)), 20)
        run_async(both())
        ra, rb = _row(db, a), _row(db, b)
        assert ra.last_sync_status == "error" and "timed out" in ra.last_sync_message and ra.sync_claim_id is None
        assert rb.last_sync_status == "ok"
        assert ra.consecutive_failures == 1


def test_shutdown_cancels_running_syncs_in_bounded_time(monkeypatch):
    class Hang(FakeConnector):
        async def fetch_assets(self):
            await asyncio.sleep(3600)
    with fresh_db() as db:
        cid = _cfg(db)
        tok = sync.claim_sync(db, cid)
        monkeypatch.setattr(routes, "SessionLocal", db.session_factory)
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: Hang())

        async def go():
            t = asyncio.create_task(routes._sync_bg(cid, False, tok))
            await asyncio.sleep(0.3)
            t0 = time.monotonic()
            await routes.cancel_all_syncs(timeout=5)
            assert time.monotonic() - t0 < 5
            assert t.done()
        run_async(go())
        r = _row(db, cid)
        assert r.last_sync_status == "error" and "interrupted" in r.last_sync_message and r.sync_claim_id is None


def test_heartbeat_renews_lease(monkeypatch):
    from api.config import settings
    monkeypatch.setattr(settings, "sync_heartbeat_seconds", 1)

    class Slow(FakeConnector):
        async def fetch_assets(self):
            await asyncio.sleep(2.5)
            return []
    with fresh_db() as db:
        cid = _cfg(db)
        tok = sync.claim_sync(db, cid, NOW)          # lease start far in the past
        monkeypatch.setattr(routes, "SessionLocal", db.session_factory)
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: Slow())
        seen = []

        async def go():
            t = asyncio.create_task(routes._sync_bg(cid, False, tok))
            await asyncio.sleep(1.8)
            seen.append(_row(db, cid).sync_started_at)
            await t
        run_async(go())
        assert seen[0] > NOW + timedelta(days=1) or seen[0] > datetime(2026, 12, 1)
