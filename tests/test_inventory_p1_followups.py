"""Follow-ups collected while verifying inventory P1: job status, matcher failure counting, KB-update back-off,
intel refresh keeps what another reporter set, NVD 404 / key clearing, SBOM risk recompute and wording, queued
sync heartbeat."""
import asyncio
import json
import logging
from datetime import datetime, timedelta

import httpx
import pytest

from api.asset_models import Asset, AssetSoftware, AssetVuln, NvdCpeCache
from scanner.assets import intel_refresh, jobs
from scanner.assets.service import recompute_asset_risk, upsert_asset, upsert_vuln
from scanner.inventory import matcher, nvd
from tests._inventory import client_as, fresh_db, make_kb, run_async
from tests.test_inventory_cpe import CPE, KEY, FakeNvd, _asset_with
from tests.test_inventory_list import api_on


# ── jobs / rematch ──
def _wait(cond, timeout=10.0):
    import time
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_job_status_is_running_as_soon_as_it_is_started():
    import threading
    release = threading.Event()

    async def go():
        assert jobs.start("t-followup", lambda: release.wait(10) and {"ok": 1}) is True
        assert jobs.status("t-followup")["running"] is True and jobs.is_running("t-followup")
        assert jobs.start("t-followup", lambda: None) is False                 # single flight
        release.set()
        for _ in range(500):
            if not jobs.is_running("t-followup"):
                break
            await asyncio.sleep(0.02)
        assert jobs.status("t-followup")["result"] == {"ok": 1}
    run_async(go())


def test_rematch_202_body_reports_running(monkeypatch):
    import threading
    release, entered = threading.Event(), threading.Event()
    admin, _ = client_as("ADMIN")

    def blocked(bind, ids, kb=None):
        entered.set()
        release.wait(10)
        return matcher._blank("t")
    monkeypatch.setattr(matcher, "run_matcher", blocked)
    with fresh_db() as db, api_on(db):
        try:
            r = admin.post("/api/assets/rematch")
            assert r.status_code == 202 and r.json()["started"] is True and r.json()["running"] is True
            assert r.json()["status"]["running"] is True
            assert entered.wait(10)                                            # the job thread really runs the matcher
        finally:
            release.set()
            _wait(lambda: jobs.status("rematch").get("running") is False, 10)    # the job finishes before the DB goes away


# ── matcher failure counting, KB-update back-off ──
def test_run_matcher_counts_failed_batches(tmp_path, monkeypatch):
    from scanner.knowledge import reader
    kb = make_kb(tmp_path, advisories=[{"id": "a", "cve": "CVE-2024-1", "ecosystem": "pypi", "package": "x"}])
    monkeypatch.setattr(matcher, "BATCH_ASSETS", 2)
    calls = {"n": 0}
    real = matcher.match_assets

    def flaky(db, ids, kb_):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("boom")
        return real(db, ids, kb_)
    monkeypatch.setattr(matcher, "match_assets", flaky)
    with fresh_db() as db:
        for i in range(5):
            upsert_asset(db, {"hostname": f"m{i}"}, "wazuh")
        db.commit()
        reader.reset_thread_cache()
        res = matcher.run_matcher(db.get_bind(), [a.id for a in db.query(Asset).all()], reader.get_reader(kb))
    assert res["failed_batches"] == 1 and res["assets"] == 3                 # 2 of 3 batches succeeded (2 + 1 assets)


def test_kb_update_failure_backs_off_instead_of_restarting_every_minute(tmp_path, monkeypatch):
    from scanner.knowledge import reader, store
    kb = make_kb(tmp_path)
    store.set_meta(kb, version="v-fail")
    monkeypatch.setattr(store, "kb_path", lambda: kb)
    reader.reset_thread_cache()
    clock = {"t": 1000.0}
    monkeypatch.setattr(intel_refresh, "_now", lambda: clock["t"])
    intel_refresh._fail.update(count=0, until=0.0)

    def boom(*a, **k):
        raise RuntimeError("matcher exploded")
    monkeypatch.setattr(matcher, "run_matcher", boom)
    with fresh_db() as db:
        assert intel_refresh.pending() is True
        with pytest.raises(RuntimeError):
            intel_refresh.kb_changed(db.get_bind())
        assert intel_refresh.pending() is False                          # back-off: the 60 s tick does not retry
        clock["t"] += 301
        assert intel_refresh.pending() is True                           # ... but retries after 5 minutes
        with pytest.raises(RuntimeError):
            intel_refresh.kb_changed(db.get_bind())
        clock["t"] += 301
        assert intel_refresh.pending() is False                          # second failure: doubled (10 min)
        clock["t"] += 600
        monkeypatch.setattr(matcher, "run_matcher", lambda *a, **k: {**matcher._blank("v"), "matched": 0})
        assert intel_refresh.kb_changed(db.get_bind(), force=True)["ran"] is True
        assert intel_refresh._fail["count"] == 0 and intel_refresh.pending() is False       # marked processed
    intel_refresh._fail.update(count=0, until=0.0)
    reader.reset_thread_cache()


def test_matcher_batch_failure_keeps_the_version_unprocessed(tmp_path, monkeypatch):
    from scanner.knowledge import reader, store
    kb = make_kb(tmp_path)
    store.set_meta(kb, version="v-partial")
    monkeypatch.setattr(store, "kb_path", lambda: kb)
    reader.reset_thread_cache()
    intel_refresh._fail.update(count=0, until=0.0)
    monkeypatch.setattr(matcher, "run_matcher", lambda *a, **k: {**matcher._blank("v"), "failed_batches": 2})
    with fresh_db() as db:
        res = intel_refresh.kb_changed(db.get_bind(), force=True)
    assert res["ran"] and intel_refresh.processed_version(kb) is None and intel_refresh._fail["count"] == 1
    intel_refresh._fail.update(count=0, until=0.0)
    reader.reset_thread_cache()


# ── intel refresh must not wipe values another reporter set ──
def test_refresh_intel_keeps_values_for_a_cve_the_kb_does_not_know(tmp_path, monkeypatch):
    from scanner.intel import feeds
    from scanner.knowledge import reader, store
    kb = make_kb(tmp_path, epss=[{"cve": "CVE-2024-0100", "epss": 0.4, "percentile": 0.5, "score_date": "2026-12-01"}],
                 kev=[{"cve": "CVE-2099-0001"}])             # the build has KEV rows, so "not listed" lowers the flag
    store.set_meta(kb, version="v1")
    monkeypatch.setattr(store, "kb_path", lambda: kb)
    reader.reset_thread_cache()
    feeds._kb_lru.clear()
    with fresh_db() as db:
        a = upsert_asset(db, {"hostname": "iv-1"}, "wazuh")
        known = upsert_vuln(db, a, "CVE-2024-0100", 7.0, "t", "qualys_vmdr", severity="high")
        unknown = upsert_vuln(db, a, "CVE-2024-0200", 7.0, "t", "qualys_vmdr", severity="high")
        known.epss, known.kev = 0.99, True                              # stale values: the KB is authoritative for it
        unknown.epss, unknown.kev = 0.77, True                          # set by another reporter, CVE not in the KB
        db.commit()
        recompute_asset_risk(db, a, refresh_intel=True)
        db.commit()
        db.refresh(known), db.refresh(unknown)
        assert known.epss == 0.4 and known.kev is False
        assert unknown.epss == 0.77 and unknown.kev is True
    reader.reset_thread_cache()
    feeds._kb_lru.clear()


# ── NVD ──
@pytest.fixture(autouse=True)
def _no_wait(monkeypatch):
    monkeypatch.setattr(nvd, "_limiter", nvd.RateLimiter(10_000, 1))


def test_404_on_a_cpe_with_a_valid_cached_answer_renews_its_age(tmp_path):
    with fresh_db() as db:
        _asset_with(db, [CPE])
        old = datetime.utcnow() - nvd.CACHE_TTL - timedelta(hours=1)
        db.add(NvdCpeCache(cpe=CPE, fetched_at=old, cves=[{"id": "CVE-2014-0160", "cvss": 7.5, "severity": "high"}]))
        db.commit()
        f = FakeNvd(lambda r: httpx.Response(404))
        st = nvd.refresh_cache(db.get_bind(), KEY, client=f.client())
        assert st["not_found"] == 1
        db.expire_all()
        row = db.get(NvdCpeCache, CPE)
        assert row.cves[0]["id"] == "CVE-2014-0160" and row.fetched_at > old + timedelta(hours=1)     # age renewed
        n = len(f.calls)
        assert nvd.refresh_cache(db.get_bind(), KEY, client=f.client())["pending"] == 0 and len(f.calls) == n


def test_clearing_the_key_stops_the_running_refresh(tmp_path):
    other = "cpe:2.3:a:vendor:other:2.0:*:*:*:*:*:*:*"
    with fresh_db() as db:
        _asset_with(db, [CPE, other])
        keys = iter([KEY, ""])                                          # the ADMIN clears the key after the first request
        f = FakeNvd(lambda r: httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []}))
        st = nvd.refresh_cache(db.get_bind(), KEY, client=f.client(), key_provider=lambda: next(keys, ""))
        assert st["fetched"] == 1 and "cleared" in st["error"] and len(f.calls) == 1


# ── SBOM: risk recomputed, wording per source ──
def test_sbom_apply_and_delete_recompute_the_asset_and_the_warning_names_the_sbom(tmp_path, monkeypatch):
    from api.routes import asset_import as mod
    from scanner.assets import service
    from scanner.knowledge import reader, store
    rows = [{"adv_id": "A", "cve": "CVE-2024-0900", "ecosystem": "npm", "package": "lodash", "range_type": "SEMVER",
             "introduced": "0", "fixed": "4.17.21", "last_affected": None, "versions_json": None}]
    kb = make_kb(tmp_path, advisories=[{"id": "A", "cve": "CVE-2024-0900", "severity": "HIGH", "cvss": 9.0,
                                        "ecosystem": "npm", "package": "lodash"}], ranges=rows)
    store.set_meta(kb, version="v1")
    monkeypatch.setattr(store, "kb_path", lambda: kb)
    reader.reset_thread_cache()
    admin, _ = client_as("ADMIN")
    sbom = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"type": "application", "name": "app"}},
                       "components": [{"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"}]}).encode()
    with fresh_db() as db, api_on(db):
        a = upsert_asset(db, {"hostname": "sb-1"}, "wazuh")
        db.commit()
        aid = a.id
        p = {"kind": "cyclonedx", "asset_id": aid, "dry_run": "false"}
        r = admin.post("/api/assets/import", params=p, files={"file": ("b.json", sbom, "application/json")})
        assert r.status_code == 200
        db.expire_all()
        asset = db.get(Asset, aid)
        assert asset.risk_score > 0 and asset.risk_factors["open_vuln_count"] == 1          # matched and scored
        src = r.json()["source"]
        assert admin.delete(f"/api/assets/{aid}/software", params={"source": src}).status_code == 200
        db.expire_all()
        asset = db.get(Asset, aid)
        assert asset.risk_score == 0 and asset.risk_factors["open_vuln_count"] == 0         # findings closed, score recomputed
        monkeypatch.setattr(mod, "MAX_SOFTWARE_PER_ASSET", 1)
        monkeypatch.setattr(service, "MAX_SOFTWARE_PER_ASSET", 1)
        two = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
            {"type": "library", "name": "a", "version": "1"}, {"type": "library", "name": "b", "version": "1"}]}).encode()
        j = admin.post("/api/assets/import", params={**p, "dry_run": "true"}, files={"file": ("c.json", two, "application/json")}).json()
        assert j["truncated"] == 1 and "của SBOM này" in j["warning"] and "mỗi nguồn SBOM" in j["warning"]
    reader.reset_thread_cache()


# ── queued scheduled sync keeps its lease ──
def test_a_queued_sync_renews_its_lease_while_it_waits(monkeypatch):
    from api.config import settings
    from api.routes import connectors as routes
    from scanner.connectors import sync
    from tests.test_inventory_scheduler import NOW, _cfg, _row
    monkeypatch.setattr(settings, "sync_heartbeat_seconds", 1)
    with fresh_db() as db:
        cid = _cfg(db)
        tok = sync.claim_sync(db, cid, NOW)                          # claimed long ago; the run is then queued
        monkeypatch.setattr(routes, "SessionLocal", db.session_factory)
        seen = []
        floor = datetime.utcnow() - timedelta(minutes=5)     # the claim was made at the fixed, older NOW; a heartbeat renews it to the real now

        async def go():
            sem = routes._sync_semaphore()
            await sem.acquire()                                      # another sync is running: this one waits
            t = asyncio.create_task(routes._sync_bg(cid, False, tok))
            for _ in range(500):                                     # poll (max 10 s) until a heartbeat has landed
                await asyncio.sleep(0.02)
                started = _row(db, cid).sync_started_at
                if started is not None and started > floor:
                    break
            seen.append(_row(db, cid).sync_started_at)
            t.cancel()
            try:
                await t
            except BaseException:
                pass
            sem.release()
        run_async(go())
        assert seen[0] is not None and seen[0] > floor       # renewed although it never started
