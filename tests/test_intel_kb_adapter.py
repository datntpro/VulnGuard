"""EPSS/KEV from the signed KB (legacy JSON cache as fallback), hardened direct fetch, refresh route, post-update
rescoring once per KB version, batched recompute under a shared lock."""
import gzip
import os
import threading
import time

import httpx
import pytest

from api.config import settings
from api.asset_models import Asset
from scanner.assets import intel_refresh
from scanner.assets import service as svc
from scanner.intel import feeds
from scanner.knowledge import reader, store
from tests._inventory import client_as, fresh_db, make_kb

LEGACY_KEV = "CVE-2021-44228"        # seeded by conftest in the legacy cache


@pytest.fixture
def kb(tmp_path, monkeypatch):
    def build(sub="a", epss=None, kev=None, version="2026.12.01", **kw):
        p = make_kb(tmp_path / sub, epss=epss or [], kev=kev or [], **kw)
        store.set_meta(p, version=version, built_at="2026-12-01T00:00:00Z")
        return p
    state = {"path": None}
    monkeypatch.setattr(store, "kb_path", lambda: state["path"] or str(tmp_path / "none" / "kb.sqlite"))
    reader.reset_thread_cache()
    feeds._kb_lru.clear()

    def use(path):
        state["path"] = path
        reader.reset_thread_cache()
        return path
    build.use = use
    yield build
    reader.reset_thread_cache()
    feeds._kb_lru.clear()


def test_kb_values_win_over_the_legacy_cache(kb):
    kb.use(kb(epss=[{"cve": "CVE-2024-0001", "epss": 0.5, "percentile": 0.9, "score_date": "2026-12-01"}],
              kev=[{"cve": "CVE-2024-0002", "date_added": "2026-01-01"}]))
    assert feeds.epss_for("cve-2024-0001") == 0.5 and feeds.epss_for("CVE-2024-9999") is None
    assert feeds.is_kev("CVE-2024-0002") is True
    assert feeds.is_kev(LEGACY_KEV) is False and feeds.epss_for("CVE-2021-44228") is None     # legacy ignored
    st = feeds.feed_status()
    assert st["source"] == "kb" and st["kb_version"] == "2026.12.01" and st["epss"]["count"] == 1 and st["kev"]["count"] == 1


def test_no_kb_or_kb_without_intel_uses_legacy_cache(kb):
    assert feeds.is_kev(LEGACY_KEV) is True and feeds.feed_status()["source"] == "legacy-cache"
    kb.use(kb(advisories=[{"id": "a", "cve": "CVE-2024-1", "ecosystem": "npm", "package": "x"}]))
    assert feeds.is_kev(LEGACY_KEV) is True and feeds.epss_for("CVE-2021-44228") == 0.97
    assert feeds.feed_status()["source"] == "legacy-cache"


def test_kb_swap_invalidates_the_cache(kb, tmp_path):
    path = kb.use(kb(epss=[{"cve": "CVE-2024-0001", "epss": 0.1}]))
    assert feeds.epss_for("CVE-2024-0001") == 0.1
    new = kb("b", epss=[{"cve": "CVE-2024-0001", "epss": 0.9}], version="2026.12.02")
    os.replace(new, path)
    assert feeds.epss_for("CVE-2024-0001") == 0.9


def test_memory_stays_bounded_with_many_rows(kb, monkeypatch):
    monkeypatch.setattr(feeds, "_KB_CACHE_MAX", 100)
    kb.use(kb(epss=[{"cve": f"CVE-2024-{i:05d}", "epss": 0.01} for i in range(3000)]))
    for i in range(3000):
        assert feeds.epss_for(f"CVE-2024-{i:05d}") == 0.01
    assert len(feeds._kb_lru) <= 100


# ── hardened direct fetch ──
def _mock(monkeypatch, handler):
    real = httpx.Client
    monkeypatch.setattr(feeds.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))


def test_direct_fetch_refuses_redirect_to_another_host(monkeypatch):
    _mock(monkeypatch, lambda r: httpx.Response(302, headers={"location": "https://evil.example/x.json"}))
    ok, msg = feeds.refresh_kev()
    assert ok is False and "redirect" in msg


def test_direct_fetch_follows_same_host_redirect_but_caps_size(monkeypatch):
    calls = []

    def h(r):
        calls.append(str(r.url))
        if r.url.path.endswith("/old.json"):
            return httpx.Response(302, headers={"location": "/new.json"})
        return httpx.Response(200, content=b"x" * 2000)
    _mock(monkeypatch, h)
    monkeypatch.setattr(feeds, "MAX_DOWNLOAD", 1000)
    monkeypatch.setattr(feeds, "KEV_URL", "https://raw.example/old.json")
    ok, msg = feeds.refresh_kev()
    assert ok is False and len(calls) == 2 and "larger" in msg


def test_direct_fetch_gzip_bomb_is_bounded(monkeypatch):
    bomb = gzip.compress(b"0" * (3 << 20))
    _mock(monkeypatch, lambda r: httpx.Response(200, content=bomb))
    monkeypatch.setattr(feeds, "MAX_UNCOMPRESSED", 1 << 20)
    ok, msg = feeds.refresh_epss()
    assert ok is False and "cap" in msg


def test_direct_fetch_over_60mb_body_is_aborted(monkeypatch):
    class Big(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(60):
                yield b"0" * (1 << 20)
    _mock(monkeypatch, lambda r: httpx.Response(200, stream=Big()))
    ok, msg = feeds.refresh_kev()
    assert ok is False and "larger" in msg


# ── refresh route ──
def test_refresh_route_uses_the_signed_updater(monkeypatch):
    from scanner.knowledge import updater
    seen = []
    monkeypatch.setattr(updater, "check_and_update", lambda *a, **k: (seen.append(1), {"updated": False, "from": "1", "to": "1", "reason": "đã mới nhất"})[1])
    monkeypatch.setattr(feeds, "refresh_epss", lambda *a, **k: pytest.fail("direct download must not run"))
    assert client_as("ANALYST")[0].post("/api/intel/refresh").status_code == 403
    r = client_as("ADMIN")[0].post("/api/intel/refresh")
    assert r.status_code == 200 and r.json()["mode"] == "kb" and r.json()["epss"]["ok"] is True and seen


def test_refresh_route_starts_the_rescoring_in_the_background(monkeypatch, caplog):
    import logging
    from scanner.knowledge import updater
    monkeypatch.setattr(updater, "check_and_update", lambda *a, **k: {"updated": True, "from": "1", "to": "2"})
    called = []
    monkeypatch.setattr(intel_refresh, "start_background", lambda bind, force=False: called.append(1) or True)
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    r = client_as("ADMIN")[0].post("/api/intel/refresh")
    assert r.status_code == 200 and called == [1] and r.json()["after"]["started"] is True
    line = next(rec.getMessage() for rec in caplog.records if rec.getMessage().startswith("intel.refresh "))
    assert "admin" not in line.split("actor=")[1][:8] if "actor=" in line else True


def test_manual_kb_update_and_import_trigger_the_rescoring(monkeypatch, tmp_path):
    from scanner.knowledge import updater
    started = []
    monkeypatch.setattr(intel_refresh, "start_background", lambda bind, force=False: started.append(1) or True)
    monkeypatch.setattr(settings, "kb_manifest_url", "https://example.invalid/m.json")
    monkeypatch.setattr(updater, "check_and_update", lambda *a, **k: {"updated": True})
    c = client_as("ADMIN")[0]
    assert c.post("/api/knowledge/update").status_code == 200 and started == [1]
    monkeypatch.setattr(updater, "import_file", lambda *a, **k: {"version": "x", "advisory_count": 1})
    r = c.post("/api/knowledge/import", files={"file": ("kb.sqlite", b"x")})
    assert r.status_code == 200 and started == [1, 1]


def test_direct_mode_is_opt_in(monkeypatch):
    monkeypatch.setattr(settings, "intel_direct_fetch", True)
    monkeypatch.setattr(feeds, "refresh_epss", lambda *a, **k: (True, "epss ok"))
    monkeypatch.setattr(feeds, "refresh_kev", lambda *a, **k: (True, "kev ok"))
    import api.routes.intel as route
    monkeypatch.setattr(route, "refresh_epss", feeds.refresh_epss)
    monkeypatch.setattr(route, "refresh_kev", feeds.refresh_kev)
    assert client_as("ADMIN")[0].post("/api/intel/refresh").json()["mode"] == "direct"


# ── rescoring once per KB version ──
def _asset_with_vuln(db, host="h1", cve="CVE-2024-0001"):
    a = svc.upsert_asset(db, {"hostname": host}, "qualys_vmdr")
    svc.upsert_vuln(db, a, cve, 5.0, "t", "qualys_vmdr")
    db.commit()
    return a


def test_kb_changed_runs_once_per_version_and_rescores(kb):
    with fresh_db() as db:
        a = _asset_with_vuln(db)
        before = svc.recompute_asset_risk(db, a)
        db.commit()
        kb.use(kb(epss=[{"cve": "CVE-2024-0001", "epss": 0.9}], version="2026.12.01"))
        out = intel_refresh.kb_changed(db.get_bind())
        assert out["ran"] and out["rescored"] == 1
        db.expire_all()
        assert db.get(Asset, a.id).risk_score > before                      # EPSS 0.9 vs the 0.05 default
        assert intel_refresh.kb_changed(db.get_bind())["reason"] == "already processed"
        kb.use(kb("b", epss=[{"cve": "CVE-2024-0001", "epss": 0.9}], version="2026.12.02"))
        assert intel_refresh.kb_changed(db.get_bind())["ran"] is True
        assert intel_refresh.kb_changed(db.get_bind(), force=True)["ran"] is True


def test_kb_changed_without_kb_does_nothing(kb):
    with fresh_db() as db:
        assert intel_refresh.kb_changed(db.get_bind()) == {"ran": False, "reason": "no KB"}


def test_scheduler_tick_runs_the_hook(monkeypatch):
    import asyncio
    from api.services import scheduler
    from scanner.knowledge import updater
    monkeypatch.setattr(settings, "kb_auto_update", True)
    monkeypatch.setattr(settings, "kb_manifest_url", "https://example.invalid/m.json")
    monkeypatch.setattr(scheduler, "_last_kb_check", None)
    monkeypatch.setattr(updater, "check_and_update", lambda *a, **k: {"updated": False, "reason": "đã mới nhất"})
    seen = []
    monkeypatch.setattr(intel_refresh, "pending", lambda: True)
    monkeypatch.setattr(intel_refresh, "start_background", lambda bind, force=False: seen.append(1) or True)
    asyncio.new_event_loop().run_until_complete(scheduler._kb_tick())
    assert seen == [1]                                           # started as a background job, not awaited


def test_scheduler_rescoring_runs_even_with_auto_update_off(monkeypatch):
    import asyncio
    from api.services import scheduler
    monkeypatch.setattr(settings, "kb_auto_update", False)
    seen = []
    monkeypatch.setattr(intel_refresh, "pending", lambda: True)
    monkeypatch.setattr(intel_refresh, "start_background", lambda bind, force=False: seen.append(1) or True)
    asyncio.new_event_loop().run_until_complete(scheduler._kb_tick())
    assert seen == [1]                                           # the air-gapped case: import_file was the only update


def test_pending_follows_the_processed_marker(kb):
    with fresh_db() as db:
        assert intel_refresh.pending() is False
        kb.use(kb(version="2026.12.07"))
        assert intel_refresh.pending() is True
        intel_refresh.kb_changed(db.get_bind())
        assert intel_refresh.pending() is False


def test_kb_update_refreshes_epss_of_existing_rows(kb):
    with fresh_db() as db:
        a = _asset_with_vuln(db)
        kb.use(kb(epss=[{"cve": "CVE-2024-0001", "epss": 0.1}], version="2026.12.01"))
        intel_refresh.kb_changed(db.get_bind())
        db.expire_all()
        assert db.query(svc.AssetVuln).one().epss == 0.1
        kb.use(kb("b", epss=[{"cve": "CVE-2024-0001", "epss": 0.8}], kev=[{"cve": "CVE-2024-0001"}], version="2026.12.02"))
        intel_refresh.kb_changed(db.get_bind())
        db.expire_all()
        v = db.query(svc.AssetVuln).one()
        assert v.epss == 0.8 and v.kev is True                   # overwritten, not only filled when empty


def test_second_run_rechecks_the_version_after_waiting_for_the_lock(kb):
    with fresh_db() as db:
        _asset_with_vuln(db)
        kb.use(kb(epss=[{"cve": "CVE-2024-0001", "epss": 0.1}], version="2026.12.03"))
        results = []
        svc.BULK_LOCK.acquire()
        ts = [threading.Thread(target=lambda: results.append(intel_refresh.kb_changed(db.get_bind()))) for _ in range(2)]
        for t in ts:
            t.start()
        time.sleep(0.3)
        svc.BULK_LOCK.release()
        for t in ts:
            t.join(10)
        assert sorted(r.get("ran") for r in results) == [False, True]            # the loser did not redo the pass


# ── recompute: batched commits + shared lock ──
def test_recompute_all_commits_per_batch():
    with fresh_db() as db:
        for i in range(5):
            _asset_with_vuln(db, f"h{i}", f"CVE-2024-{i + 1:04d}")
        commits = []
        orig = db.commit
        db.commit = lambda: (commits.append(1), orig())[1]
        assert svc.recompute_all(db, batch=2) == 5
        assert len(commits) == 3


def test_recompute_waits_for_the_bulk_lock():
    with fresh_db() as db:
        _asset_with_vuln(db)
        done = []
        svc.BULK_LOCK.acquire()
        t = threading.Thread(target=lambda: (svc.recompute_all(db), done.append(1)))
        try:
            t.start()
            time.sleep(0.3)
            assert not done                                      # queued behind the KB-update rescoring
        finally:
            svc.BULK_LOCK.release()
        t.join(5)
        assert done == [1]
