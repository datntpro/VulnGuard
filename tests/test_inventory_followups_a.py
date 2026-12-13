"""Inventory P1 follow-ups (lane A): KB download streaming, CVE cap counting, KEV only lowered with KEV rows, matcher
binary-name fallback, real SQL LIMIT truncation, recompute as a background job, NVD test wait cap, failing job and
scheduler tick while a job runs, ADMIN merge needs override_locks."""
import asyncio
import gzip
import hashlib
import io
import json
import threading
import zipfile

import httpx
import pytest

from api.asset_models import Asset, AssetVuln
from scanner.assets import jobs, intel_refresh
from scanner.assets import service as svc
from scanner.assets.service import replace_software, upsert_asset
from scanner.inventory import matcher, nvd
from scanner.intel import feeds
from scanner.knowledge import build, reader, store, updater
from tests._inventory import client_as, fresh_db, make_kb, run_async
from tests.test_inventory_list import api_on
from tests.test_inventory_matcher import _asset, _deb, _r, _run, _sw


def _wait(cond, timeout=10.0):
    import time
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


# ── 1. streamed snapshot download ──
class _Resp:
    def __init__(self, chunks, status=200):
        self.chunks, self.status_code = chunks, status
        self.yielded = 0

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def iter_bytes(self):
        for c in self.chunks:
            self.yielded += 1
            yield c


class _Client:
    def __init__(self, resp):
        self.resp = resp

    def stream(self, method, url):
        return self.resp


def test_snapshot_is_streamed_to_a_file_with_its_sha(tmp_path):
    resp = _Resp([b"a" * 10, b"b" * 10])
    path, sha = updater._fetch_to_file(_Client(resp), "https://x/kb.gz", 100, str(tmp_path))
    assert open(path, "rb").read() == b"a" * 10 + b"b" * 10 and sha == hashlib.sha256(b"a" * 10 + b"b" * 10).hexdigest()


def test_size_cap_is_enforced_while_streaming_and_leaves_no_file(tmp_path):
    resp = _Resp([b"x" * 10] * 100)
    with pytest.raises(RuntimeError, match="giới hạn"):
        updater._fetch_to_file(_Client(resp), "https://x/kb.gz", 25, str(tmp_path))
    assert resp.yielded == 3                                  # stopped at the first chunk over the cap, not after 100
    assert list(tmp_path.iterdir()) == []
    with pytest.raises(RuntimeError, match="HTTP 500"):
        updater._fetch_to_file(_Client(_Resp([], 500)), "https://x/kb.gz", 25, str(tmp_path))
    assert list(tmp_path.iterdir()) == []


def test_check_and_update_streams_and_installs(tmp_path, monkeypatch):
    from api.config import settings
    kb_src = make_kb(tmp_path / "src", advisories=[{"id": "a", "cve": "CVE-2024-1", "ecosystem": "npm", "package": "x"}])
    gz = gzip.compress(open(kb_src, "rb").read())
    manifest = json.dumps({"version": __import__("datetime").date.today().strftime("%Y.%m.%d"), "sha256": hashlib.sha256(gz).hexdigest(), "url": "https://h/kb.gz"}).encode()

    def handler(req):
        if req.url.path.endswith(".sig"):
            return httpx.Response(404)
        return httpx.Response(200, content=gz if req.url.path.endswith("kb.gz") else manifest)
    monkeypatch.setattr(settings, "kb_require_signature", False)
    monkeypatch.setattr(settings, "kb_manifest_url", "https://h/m.json")
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    dest = str(tmp_path / "kb" / "kb.sqlite")
    res = updater.check_and_update("https://h/m.json", dest, force=True)
    assert res["updated"] is True, res
    assert store.get_meta(dest)["available"]
    assert [p.name for p in (tmp_path / "kb").iterdir() if p.suffix == ".gz"] == []      # temp download removed
    monkeypatch.setattr(updater, "_max_download", lambda: 5)
    res = updater.check_and_update("https://h/m.json", dest, force=True)
    assert res["updated"] is False and "giới hạn" in res["reason"]


# ── 2. CVEs beyond the per-record cap are counted ──
def test_cves_beyond_the_cap_are_counted():
    ids = [f"CVE-2024-{1000 + i}" for i in range(build.MAX_CVES_PER_RECORD + 7)]
    rec = {"id": "DSA-1", "upstream": ids, "affected": [{"package": {"ecosystem": "Debian:12", "name": "x"}}]}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("DSA-1.json", json.dumps(rec))
        z.writestr("ok.json", json.dumps({"id": "A-1", "aliases": ["CVE-2024-1"]}))
    stats = {}
    build.ingest_osv_zip(buf.getvalue(), [], stats)
    assert stats == {"cves_dropped": 7, "records_capped": 1}
    assert len(build.record_cves(rec)) == build.MAX_CVES_PER_RECORD


def test_build_reports_dropped_cves(tmp_path, monkeypatch):
    ids = [f"CVE-2024-{1000 + i}" for i in range(build.MAX_CVES_PER_RECORD + 3)]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("DSA-1.json", json.dumps({"id": "DSA-1", "upstream": ids,
                                            "affected": [{"package": {"ecosystem": "Debian:12", "name": "x"}}]}))

    def fetch(url):
        if "osv" in url or url.endswith("all.zip"):
            return buf.getvalue()
        raise RuntimeError("offline")
    dest = str(tmp_path / "kb.sqlite")
    out = build.build(dest, ["Debian:12"], _fetch=fetch)
    assert out["cves_dropped"] == 3 and out["records_capped"] == 1 and store.get_meta(dest)["cves_dropped"] == 3


# ── 3. KEV is lowered only when the KB really has KEV rows ──
def _vuln_asset(db):
    a = upsert_asset(db, {"hostname": "kev-01"}, "wazuh")
    from scanner.assets.service import upsert_vuln
    upsert_vuln(db, a, "CVE-2024-0001", 7.0, "t", "tenable_io", "high")
    db.commit()
    v = db.query(AssetVuln).one()
    v.kev = True
    db.commit()
    return a


@pytest.fixture
def kbuse(tmp_path, monkeypatch):
    state = {"path": None}
    monkeypatch.setattr(store, "kb_path", lambda: state["path"] or str(tmp_path / "none" / "kb.sqlite"))
    reader.reset_thread_cache()
    feeds._kb_lru.clear()

    def use(sub, epss, kev):
        p = make_kb(tmp_path / sub, epss=epss, kev=kev)
        store.set_meta(p, version="2026.12.01", built_at="2026-12-01T00:00:00Z")
        state["path"] = p
        reader.reset_thread_cache()
        feeds._kb_lru.clear()
    yield use
    reader.reset_thread_cache()
    feeds._kb_lru.clear()


def test_kev_flag_survives_a_kb_without_kev_rows(kbuse):
    with fresh_db() as db:
        a = _vuln_asset(db)
        kbuse("nokev", [{"cve": "CVE-2024-0001", "epss": 0.2}], [])            # KEV download failed during the build
        svc.recompute_asset_risk(db, a, refresh_intel=True)
        db.commit()
        v = db.query(AssetVuln).one()
        assert v.epss == 0.2 and v.kev is True


def test_kev_flag_is_lowered_when_the_kb_has_kev_rows(kbuse):
    with fresh_db() as db:
        a = _vuln_asset(db)
        kbuse("kev", [{"cve": "CVE-2024-0001", "epss": 0.2}], [{"cve": "CVE-2099-0001"}])
        svc.recompute_asset_risk(db, a, refresh_intel=True)
        db.commit()
        assert db.query(AssetVuln).one().kev is False


# ── 4. binary-name fallback for source-keyed distro packages ──
def _deb_src(name, ver, source, src_ver="same"):
    sv = ver if src_ver == "same" else src_ver
    return {**_deb(name, ver, upstream=f"{source}@{sv}" if sv else source), "source_name": source}


def test_binary_name_is_tried_only_when_the_source_name_is_unknown_to_the_kb(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-5001", "Debian:12", "libfoo1", fixed="2.0-1"),
                                   _r("B", "CVE-2024-5002", "Debian:12", "other", fixed="2.0-1")])
    with fresh_db() as db:
        a = _asset(db)
        # source "foo" has no KB row, binary "libfoo1" has one: probable hit via the fallback
        _sw(db, a, [_deb_src("libfoo1", "1.0-1", "foo")])
        _run(db, kb)
        v = db.query(AssetVuln).one()
        assert v.cve == "CVE-2024-5001" and (v.confidence, v.match_method) == ("probable", "binary_name")
    with fresh_db() as db:
        a = _asset(db)
        # source "other" IS known to the KB: the binary name "libfoo1" is NOT added (no widening)
        _sw(db, a, [_deb_src("libfoo1", "1.0-1", "other")])
        _run(db, kb)
        assert [x.cve for x in db.query(AssetVuln)] == ["CVE-2024-5002"]


def test_no_fallback_when_binary_equals_source_or_has_no_row(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-5003", "Debian:12", "zzz", fixed="2.0-1")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [_deb_src("nothing", "1.0-1", "nothing-src")])
        assert _run(db, kb)["matched"] == 0


# ── 5. truncation through the real SQL LIMIT ──
def test_truncated_kb_query_uses_the_sql_limit_and_never_closes(tmp_path, monkeypatch):
    kb = make_kb(tmp_path, ranges=[_r(f"A{i}", f"CVE-2024-600{i}", "npm", "x", fixed=f"{i + 2}.0.0", rtype="SEMVER")
                                   for i in range(3)])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [{"name": "x", "version": "1.0.0", "purl": "pkg:npm/x@1.0.0"}])
        _run(db, kb)
        assert db.query(AssetVuln).filter_by(status="OPEN").count() == 3
        monkeypatch.setattr(reader.KBReader, "MAX_ROWS", 2)                    # only the class attribute: the SQL follows it
        reader.reset_thread_cache()
        assert len(reader.get_reader(kb).ranges("npm", "x")) == 2             # the query itself returns 2 rows
        _sw(db, a, [{"name": "x", "version": "9.0.0", "purl": "pkg:npm/x@9.0.0"}])      # upgraded past every fix
        st = _run(db, kb)
        db.expire_all()
        assert st["truncated"] == 1
        assert db.query(AssetVuln).filter_by(status="OPEN").count() == 3       # incomplete evaluation: nothing closed


# ── 6. /recompute is a 202 single-flight job ──
def test_recompute_is_a_single_flight_background_job(monkeypatch):
    release, entered = threading.Event(), threading.Event()
    admin, _ = client_as("ADMIN")

    def slow(db, batch=svc.RECOMPUTE_BATCH):
        entered.set()
        release.wait(10)
        return 4
    monkeypatch.setattr("api.routes.assets.recompute_all", slow)
    with fresh_db() as db, api_on(db):
        try:
            r = admin.post("/api/assets/recompute")
            assert r.status_code == 202 and r.json()["started"] is True and r.json()["status"]["running"] is True
            assert entered.wait(10)
            assert admin.get("/api/assets/recompute").json()["running"] is True     # not shadowed by /{asset_id}
            assert admin.get("/api/assets/rematch").json().get("running") is not None
        finally:
            release.set()
            jobs._status.pop("recompute", None)          # the TestClient loop of the POST is gone with its task
            jobs._tasks.pop("recompute", None)


# ── 7. NVD key test caps the retry wait ──
def test_retry_wait_is_capped(monkeypatch):
    slept = []
    monkeypatch.setattr(nvd.time, "sleep", slept.append)
    monkeypatch.setattr(nvd, "_limiter", nvd.RateLimiter(10_000, 1))
    c = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(429, headers={"Retry-After": "30"})))
    with pytest.raises(nvd.NvdError, match="429"):
        nvd.query_cpe("k" * 36, "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*", client=c, wait_cap=5.0)
    assert sum(slept) <= 5.0 and slept == []                                  # 30 s > cap: no sleep at all
    slept.clear()
    c = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(429, headers={"Retry-After": "2"})))
    with pytest.raises(nvd.NvdError):
        nvd.query_cpe("k" * 36, "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*", client=c, wait_cap=5.0)
    assert slept == [2.0, 2.0]                                                # two retries fit; a third would exceed 5 s... not asked
    slept.clear()
    with pytest.raises(nvd.NvdError):
        nvd.query_cpe("k" * 36, "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*", client=c)    # uncapped keeps the default behaviour
    assert len(slept) == 2


def test_nvd_test_route_passes_the_cap(monkeypatch, tmp_path):
    from api.routes import settings as route
    from api.services import runtime_settings as rt
    seen = {}
    monkeypatch.setattr(rt, "nvd_api_key", lambda: "k" * 36)
    monkeypatch.setattr(nvd, "query_cpe", lambda key, cpe, **kw: seen.update(kw) or ([], False))
    admin, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        assert admin.post("/api/settings/nvd/test").json()["ok"] is True
    assert seen["wait_cap"] == route.NVD_TEST_MAX_WAIT <= 5.0


# ── 8. failing job, scheduler tick while a job runs ──
def test_failing_job_reports_status_and_releases_the_lock():
    def boom():
        with svc.BULK_LOCK:
            raise RuntimeError("secret detail")

    async def go():
        assert jobs.start("t-fail", boom) is True
        for _ in range(500):
            if not jobs.is_running("t-fail"):
                break
            await asyncio.sleep(0.02)
        st = jobs.status("t-fail")
        assert st["running"] is False and st["error"] == "RuntimeError" and "secret" not in json.dumps(st)
        assert jobs.start("t-fail", lambda: 1) is True                       # a failed job does not block the next run
        for _ in range(500):
            if not jobs.is_running("t-fail"):
                break
            await asyncio.sleep(0.02)
    run_async(go())
    assert svc.BULK_LOCK.acquire(timeout=1)                                   # released by the failing job
    svc.BULK_LOCK.release()


def test_scheduler_tick_while_the_job_runs_does_not_start_a_second_one(monkeypatch):
    from api.config import settings
    from api.services import scheduler
    release = threading.Event()
    runs = []

    def long(bind, force=False):
        runs.append(1)
        release.wait(10)
        return {"ran": True}
    monkeypatch.setattr(settings, "kb_auto_update", False)
    monkeypatch.setattr(intel_refresh, "pending", lambda: True)
    monkeypatch.setattr(intel_refresh, "kb_changed", long)

    async def go():
        try:
            await scheduler._kb_tick()
            await asyncio.sleep(0.1)
            assert jobs.is_running("kb_changed")
            await asyncio.wait_for(scheduler._kb_tick(), 2)                    # returns at once: the loop never waits
            await scheduler._kb_tick()
        finally:
            release.set()
        for _ in range(500):
            if not jobs.is_running("kb_changed"):
                break
            await asyncio.sleep(0.02)
    run_async(go())
    assert runs == [1]


# ── 9. ADMIN merge needs the explicit opt-in ──
def test_admin_merge_keeps_hand_set_fields_unless_override_locks():
    admin, _ = client_as("ADMIN")
    analyst, _ = client_as("ANALYST")
    with fresh_db() as db, api_on(db):
        first = admin.post("/api/assets", json={"hostname": "m-01", "owner": "alice"}).json()
        assert first["owner"] == "alice"
        body = {"hostname": "m-01", "owner": "bob"}
        r = admin.post("/api/assets", params={"merge": "true"}, json=body)
        assert r.json()["owner"] == "alice" and r.json()["locked_fields_kept"] == ["owner"]
        r = analyst.post("/api/assets", params={"merge": "true", "override_locks": "true"}, json=body)
        assert r.json()["owner"] == "alice"
        r = admin.post("/api/assets", params={"override_locks": "true"}, json=body)          # no merge: still a conflict
        assert r.status_code == 409
        r = admin.post("/api/assets", params={"merge": "true", "override_locks": "true"}, json=body)
        assert r.json()["owner"] == "bob"


def test_fallback_needs_equal_source_and_binary_versions(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-5101", "Debian:12", "libfoo1", fixed="2.0-1")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [_deb_src("libfoo1", "1.0-1", "foo", src_ver="1.0-1")])
        assert _run(db, kb)["matched"] == 1
        _sw(db, a, [_deb_src("libfoo1", "1.0-1", "foo", src_ver="9.9")])          # meta/-defaults style: own version
        _run(db, kb)
        _sw(db, a, [_deb_src("libfoo1", "1.0-1", "foo", src_ver=None)])           # source version unknown
        _run(db, kb)
        db.expire_all()
        assert db.query(AssetVuln).one().status == "CLOSED"                       # the fallback no longer applies


def test_binary_name_collision_is_visible_but_never_scored(tmp_path):
    # binary "foo" built from source "bar" (no advisories); an UNRELATED source package "foo" has one
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-5201", "Debian:12", "foo", fixed="2.0-1")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [_deb_src("foo", "1.0-1", "bar")])
        _run(db, kb)
        v = db.query(AssetVuln).one()
        assert (v.confidence, v.match_method, v.status) == ("probable", "binary_name", "OPEN")
        svc.recompute_asset_risk(db, a)
        db.commit()
        db.refresh(v), db.refresh(a)
        assert v.risk_score == 0.0 and (a.risk_score or 0) == 0.0
        v.reporters = {**v.reporters, "tenable_io": {"status": "OPEN", "last_seen": "2026-12-01T00:00:00"}}
        svc.recompute_asset_risk(db, a)                                           # a scanner confirms it: scored again
        assert v.risk_score > 0


def test_failed_recompute_job_is_audited(monkeypatch, caplog):
    import logging
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    release = threading.Event()
    admin, _ = client_as("ADMIN")

    def boom(db, batch=svc.RECOMPUTE_BATCH):
        release.set()
        raise RuntimeError("x")
    monkeypatch.setattr("api.routes.assets.recompute_all", boom)
    with fresh_db() as db, api_on(db):
        admin.post("/api/assets/recompute")
        assert release.wait(10)
        assert _wait(lambda: any("asset.recompute.done" in r.getMessage() and "error" in r.getMessage()
                                 for r in caplog.records))
        jobs._status.pop("recompute", None)
        jobs._tasks.pop("recompute", None)


def test_unconfirmed_binary_match_ignores_variant_matcher_sources():
    from types import SimpleNamespace
    open_ = {"status": "OPEN"}
    mk = lambda rep: SimpleNamespace(match_method="binary_name", reporters=rep)
    assert svc._unconfirmed_binary_match(mk({"vg_match": open_}))
    assert svc._unconfirmed_binary_match(mk({"vg_match_cpe": open_}))             # variant source: not a scanner
    assert not svc._unconfirmed_binary_match(mk({"vg_match_cpe": open_, "tenable_io": open_}))
