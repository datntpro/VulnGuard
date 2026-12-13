"""CPE matching with a user-supplied NVD API key: key handling (write-only, encrypted, never logged), bounded and
rate-limited client, cache refresh, matcher branch, offline behaviour."""
import json
import logging
import os
from datetime import datetime, timedelta

import httpx
import pytest

from api.asset_models import AssetSoftware, AssetVuln, NvdCpeCache
from api.services import runtime_settings as rt
from scanner.assets.service import replace_software, upsert_asset
from scanner.inventory import matcher, nvd
from scanner.knowledge import reader
from tests._inventory import client_as, fresh_db, make_kb

KEY = "0a1b2c3d-4e5f-6789-abcd-ef0123456789"
CPE = "cpe:2.3:a:openssl:openssl:1.0.1f:*:*:*:*:*:*:*"


def _nvd_payload(ids, total=None):
    return {"totalResults": total if total is not None else len(ids), "vulnerabilities": [
        {"cve": {"id": i, "descriptions": [{"lang": "en", "value": f"desc {i}"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}}} for i in ids]}


class FakeNvd:
    def __init__(self, handler):
        self.calls, self.handler = [], handler

    def client(self):
        def h(req):
            self.calls.append(req)
            return self.handler(req)
        return httpx.Client(transport=httpx.MockTransport(h), timeout=5)


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch):
    monkeypatch.setattr(nvd, "_limiter", nvd.RateLimiter(10_000, 1))


@pytest.fixture
def key_store(tmp_path, monkeypatch):
    monkeypatch.setenv("RUNTIME_SETTINGS_FILE", str(tmp_path / "rt.json"))
    return tmp_path / "rt.json"


# ── key handling ──
def test_key_is_write_only_encrypted_and_admin_only(key_store, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr("api.routes.settings._nvd_refresh_bg", lambda: _noop())
    assert client_as("ANALYST")[0].put("/api/settings/nvd", json={"api_key": KEY}).status_code == 403
    assert client_as("VIEWER")[0].put("/api/settings/nvd", json={"api_key": KEY}).status_code == 403
    assert not rt.nvd_configured()
    admin = client_as("ADMIN")[0]
    r = admin.put("/api/settings/nvd", json={"api_key": KEY})
    assert r.status_code == 200 and r.json() == {"key_set": True}
    assert KEY not in r.text and KEY not in admin.get("/api/settings/nvd").text
    assert KEY not in key_store.read_text() and rt.nvd_api_key() == KEY            # encrypted at rest, decryptable
    assert KEY not in caplog.text and not any(KEY in rec.getMessage() for rec in caplog.records)
    assert any(rec.getMessage().startswith("settings.nvd_key ") and "set" in rec.getMessage() for rec in caplog.records)
    assert client_as("VIEWER")[0].get("/api/settings/nvd").json() == {"key_set": True}
    assert admin.put("/api/settings/nvd", json={"clear_key": True}).json() == {"key_set": False}
    assert rt.nvd_api_key() == ""


async def _noop():
    return None


@pytest.mark.parametrize("bad", ["", "short", "x" * 100, "key with spaces and more chars!", "0a1b2c3d\n4e5f6789abcdef012345"])
def test_malformed_keys_are_rejected_without_echo(key_store, monkeypatch, bad):
    monkeypatch.setattr("api.routes.settings._nvd_refresh_bg", lambda: _noop())
    r = client_as("ADMIN")[0].put("/api/settings/nvd", json={"api_key": bad})
    assert r.status_code == 422 and (not bad.strip() or bad not in r.text)
    assert not rt.nvd_configured()


def test_test_and_refresh_need_a_key(key_store):
    admin = client_as("ADMIN")[0]
    assert admin.post("/api/settings/nvd/test").status_code == 409
    assert admin.post("/api/settings/nvd/refresh").status_code == 409
    assert client_as("ANALYST")[0].post("/api/settings/nvd/refresh").status_code == 403


# ── client ──
def test_key_only_in_header_and_results_parsed():
    f = FakeNvd(lambda r: httpx.Response(200, json=_nvd_payload(["CVE-2014-0160", "CVE-2014-0076"])))
    cves, trunc = nvd.query_cpe(KEY, CPE, f.client())
    assert [c["id"] for c in cves] == ["CVE-2014-0160", "CVE-2014-0076"] and not trunc
    assert cves[0]["cvss"] == 7.5 and cves[0]["severity"] == "high"
    req = f.calls[0]
    assert req.headers["apiKey"] == KEY and KEY not in str(req.url) and req.url.params["cpeName"] == CPE


def test_paging_and_caps(monkeypatch):
    monkeypatch.setattr(nvd, "PAGE_SIZE", 2)
    f = FakeNvd(lambda r: httpx.Response(200, json=_nvd_payload(
        [f"CVE-2020-{int(r.url.params['startIndex']) + i:04d}" for i in range(2)], total=1000)))
    cves, trunc = nvd.query_cpe(KEY, CPE, f.client())
    assert len(f.calls) == nvd.MAX_PAGES and trunc and len(cves) == 2 * nvd.MAX_PAGES


@pytest.mark.parametrize("status,needle", [(429, "rate limit"), (403, "rejected"), (500, "HTTP 500")])
def test_errors_never_carry_the_key(status, needle):
    f = FakeNvd(lambda r: httpx.Response(status, text=f"bad key {KEY}"))
    with pytest.raises(nvd.NvdError) as e:
        nvd.query_cpe(KEY, CPE, f.client())
    assert needle in str(e.value) and KEY not in str(e.value)


def test_network_error_and_bad_json_are_safe():
    def boom(r):
        raise httpx.ConnectError(f"cannot reach https://x/?apiKey={KEY}")
    with pytest.raises(nvd.NvdError) as e:
        nvd.query_cpe(KEY, CPE, FakeNvd(boom).client())
    assert KEY not in str(e.value) and "ConnectError" in str(e.value)
    with pytest.raises(nvd.NvdError):
        nvd.query_cpe(KEY, CPE, FakeNvd(lambda r: httpx.Response(200, text="<html>")).client())
    assert nvd.query_cpe(KEY, CPE, FakeNvd(lambda r: httpx.Response(404)).client()) == ([], False)


def test_request_budget_is_enforced():
    f = FakeNvd(lambda r: httpx.Response(200, json=_nvd_payload([], total=0)))
    with pytest.raises(nvd.NvdError):
        nvd.query_cpe(KEY, CPE, f.client(), budget=[0])
    assert not f.calls


def test_rate_limiter_spaces_requests(monkeypatch):
    slept = []
    monkeypatch.setattr(nvd.time, "sleep", lambda s: slept.append(s))
    rl = nvd.RateLimiter(2, 30)
    for _ in range(3):
        rl.wait()
    assert len(slept) == 1 and slept[0] > 0


# ── cache refresh ──
def _asset_with(db, cpes, host="h1"):
    a = upsert_asset(db, {"hostname": host}, "wazuh")
    replace_software(db, a, [{"name": f"p{i}", "version": "1", "cpe": c} for i, c in enumerate(cpes)], "wazuh")
    db.commit()
    return a


def test_refresh_fetches_only_specific_cpes_and_respects_budget():
    with fresh_db() as db:
        _asset_with(db, [CPE, "cpe:2.3:a:vendor:prod:*:*:*:*:*:*:*:*", "cpe:2.3:a:vendor:other:2.0:*:*:*:*:*:*:*"])
        f = FakeNvd(lambda r: httpx.Response(200, json=_nvd_payload(["CVE-2014-0160"])))
        st = nvd.refresh_cache(db.get_bind(), KEY, budget=1, client=f.client())
        assert st["fetched"] == 1 and st["pending"] == 1 and len(f.calls) == 1        # wildcard version never queried
        st = nvd.refresh_cache(db.get_bind(), KEY, budget=10, client=f.client())
        assert st["fetched"] == 1 and st["pending"] == 0
        assert db.query(NvdCpeCache).count() == 2
        before = len(f.calls)
        assert nvd.refresh_cache(db.get_bind(), KEY, client=f.client())["fetched"] == 0 and len(f.calls) == before


def test_stale_entries_refetch_and_failures_keep_old_data():
    with fresh_db() as db:
        _asset_with(db, [CPE])
        old = datetime.utcnow() - nvd.CACHE_TTL - timedelta(hours=1)
        db.add(NvdCpeCache(cpe=CPE, fetched_at=old, cves=[{"id": "CVE-2014-0160"}]))
        db.commit()
        st = nvd.refresh_cache(db.get_bind(), KEY, client=FakeNvd(lambda r: httpx.Response(429)).client())
        assert st["errors"] == 1 and "rate limit" in st["error"] and KEY not in st["error"]
        db.expire_all()
        assert db.get(NvdCpeCache, CPE).cves == [{"id": "CVE-2014-0160"}]             # stale data still served
        st = nvd.refresh_cache(db.get_bind(), KEY, client=FakeNvd(
            lambda r: httpx.Response(200, json=_nvd_payload(["CVE-2014-0224"]))).client())
        db.expire_all()
        assert st["fetched"] == 1 and db.get(NvdCpeCache, CPE).cves[0]["id"] == "CVE-2014-0224"


# ── matcher ──
def _run(db, tmp_path, nvd_on):
    kb_file = tmp_path / "kb.sqlite"
    if not kb_file.exists():
        make_kb(tmp_path)
    reader.reset_thread_cache()
    ids = [r[0] for r in db.query(AssetSoftware.asset_id).distinct()]
    return matcher.match_assets(db, ids, reader.get_reader(str(kb_file)), nvd=nvd_on)


def test_cpe_findings_only_with_a_key(tmp_path):
    with fresh_db() as db:
        a = _asset_with(db, [CPE, "cpe:2.3:a:vendor:prod:*:*:*:*:*:*:*:*"])
        db.add(NvdCpeCache(cpe=CPE, fetched_at=datetime.utcnow(),
                           cves=[{"id": "CVE-2014-0160", "cvss": 7.5, "severity": "high", "summary": "x"}]))
        db.add(NvdCpeCache(cpe="cpe:2.3:a:vendor:prod:*:*:*:*:*:*:*:*", fetched_at=datetime.utcnow(),
                           cves=[{"id": "CVE-2000-0001"}]))
        db.commit()
        _run(db, tmp_path, False)
        assert db.query(AssetVuln).count() == 0                                       # no key: only PURL matching
        st = _run(db, tmp_path, True)
        v = db.query(AssetVuln).one()                                                 # wildcard CPE never matched
        assert (v.cve, v.match_method, v.confidence, v.source) == ("CVE-2014-0160", "cpe_range", "probable", "vg_match")
        assert v.cvss_score == 7.5 and v.severity == "high" and v.evidence["cpe"] == CPE and v.evidence["source"] == "nvd"
        assert st["matched"] == 1
        _run(db, tmp_path, False)                                                     # key removed: its findings close
        db.expire_all()
        assert db.query(AssetVuln).one().status == "CLOSED"


def test_purl_exact_match_wins_over_cpe_for_the_same_id(tmp_path):
    kb_dir = tmp_path / "kbd"
    make_kb(kb_dir, ranges=[{"adv_id": "A", "cve": "CVE-2014-0160", "ecosystem": "Debian:12", "package": "openssl",
                             "range_type": "ECOSYSTEM", "introduced": "0", "fixed": "9", "last_affected": None,
                             "versions_json": None}])
    with fresh_db() as db:
        a = upsert_asset(db, {"hostname": "h"}, "wazuh")
        replace_software(db, a, [{"name": "openssl", "version": "1.0.1f", "cpe": CPE,
                                  "purl": "pkg:deb/debian/openssl@1.0.1f?distro=debian-12"}], "wazuh")
        db.add(NvdCpeCache(cpe=CPE, fetched_at=datetime.utcnow(), cves=[{"id": "CVE-2014-0160"}, {"id": "CVE-2014-0224"}]))
        db.commit()
        reader.reset_thread_cache()
        matcher.match_assets(db, [a.id], reader.get_reader(str(kb_dir / "kb.sqlite")), nvd=True)
        got = {v.cve: (v.match_method, v.confidence) for v in db.query(AssetVuln)}
        assert got == {"CVE-2014-0160": ("purl_range", "exact"), "CVE-2014-0224": ("cpe_range", "probable")}


def test_scheduler_nvd_tick_needs_a_key(key_store, monkeypatch):
    import asyncio
    from api.services import scheduler
    ran = []
    monkeypatch.setattr(nvd, "refresh_cache", lambda *a, **k: ran.append(1) or {"fetched": 0, "pending": 0})
    monkeypatch.setattr(scheduler, "_last_nvd", None)
    asyncio.new_event_loop().run_until_complete(scheduler._nvd_tick())
    assert not ran
    rt.set_nvd(key=KEY)
    asyncio.new_event_loop().run_until_complete(scheduler._nvd_tick())
    assert ran == [1]
