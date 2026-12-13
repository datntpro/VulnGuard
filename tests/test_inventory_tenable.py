"""Tenable.io bulk vulnerability export: parsing, bounded polling, retries, sync end to end (httpx.MockTransport)."""
import json
import logging

import httpx
import pytest

from api.asset_models import Asset, AssetVuln
from scanner.connectors import tenable
from scanner.connectors.base import ConnectorError
from scanner.connectors.tenable import TenableConnector, parse_export_record
from tests._inventory import fresh_db, load_fixture, run_async, run_sync_with

AK, SK = "AKEYSECRET1234", "SKEYSECRET5678"
UUID = "11111111-2222-3333-4444-555555555555"


class FakeTenable:
    """Scriptable Tenable export API. ``statuses`` are served in order (the last one repeats)."""

    def __init__(self, statuses=None, chunks=None, post_responses=None, chunk_responses=None):
        self.statuses = list(statuses or [load_fixture("tenable_export_status_finished.json")])
        self.chunks = chunks if chunks is not None else {1: load_fixture("tenable_vulns_export_chunk.json"), 2: []}
        self.post_responses = list(post_responses or [])
        self.chunk_responses = chunk_responses or {}
        self.calls, self.post_bodies, self.keys_seen = [], [], set()

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path))
        self.keys_seen.add(req.headers.get("X-ApiKeys"))
        p = req.url.path
        if p == "/assets":
            return httpx.Response(200, json={"assets": [
                {"id": "a1", "fqdn": ["web-01.corp.local"], "ipv4": ["10.0.1.10"]},
                {"id": "a2", "hostname": ["db-01"], "ipv4": ["10.0.1.20"]}]})
        if req.method == "POST" and p == "/vulns/export":
            self.post_bodies.append(json.loads(req.content))
            if self.post_responses:
                return self.post_responses.pop(0)
            return httpx.Response(200, json={"export_uuid": UUID})
        if p == f"/vulns/export/{UUID}/status":
            st = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
            return httpx.Response(200, json=st)
        if p.startswith(f"/vulns/export/{UUID}/chunks/"):
            n = int(p.rsplit("/", 1)[1])
            if n in self.chunk_responses:
                return self.chunk_responses[n]
            return httpx.Response(200, json=self.chunks[n])
        return httpx.Response(404)


@pytest.fixture(autouse=True)
def fast_clock(monkeypatch):
    """Virtual time: sleeping advances the clock, nothing really waits."""
    clock = {"t": 0.0, "slept": []}

    async def fake_sleep(s):
        clock["slept"].append(s)
        clock["t"] += s
    monkeypatch.setattr(tenable, "_sleep", fake_sleep)
    monkeypatch.setattr(tenable, "_monotonic", lambda: clock["t"])
    return clock


def make(server, config=None) -> TenableConnector:
    c = TenableConnector("https://tenable.test", config or {}, {"access_key": AK, "secret_key": SK})
    c.transport = httpx.MockTransport(server)
    return c


def test_emits_no_alerts_and_has_no_fetch_alerts_override():
    assert TenableConnector.emits_alerts is False
    assert "fetch_alerts" not in TenableConnector.__dict__
    assert {"assets_path", "fixed_window_days", "export_timeout_s", "max_records"} <= set(TenableConnector.config_fields)


def test_parse_export_record_fields():
    rec = load_fixture("tenable_vulns_export_chunk.json")
    nv = parse_export_record(rec[0])
    assert (nv.hostname, nv.ip, nv.mac) == ("web-01.corp.local", "10.0.1.10", "AA-BB-CC-00-00-01")
    assert nv.cves == ["CVE-2021-44228"] and nv.vuln_id == "CVE-2021-44228" and nv.cvss == 10.0   # v3 wins
    assert nv.severity == "critical" and nv.status == "OPEN" and nv.external_id == "156032"
    assert nv.asset_external_id.startswith("a1111111")
    assert parse_export_record(rec[1]).status == "OPEN"                      # REOPENED
    fixed = parse_export_record(rec[2])
    assert fixed.status == "CLOSED" and fixed.hostname == "db-01" and fixed.cvss == 6.5
    nocve = parse_export_record(rec[3])
    assert nocve.cves == [] and nocve.vuln_id == "TENABLE-10003" and nocve.cvss == 5.0   # v2 fallback
    assert parse_export_record(rec[4]) is None                                # no asset keys
    assert parse_export_record("junk") is None and parse_export_record({}) is None


def test_parse_export_record_hardening():
    base = {"asset": {"ipv4": ["10.0.0.1"]}, "state": "open"}
    nv = parse_export_record({**base, "plugin": {"id": 7, "cve": ["cve-2021-44228", "CVE-2021-44228", "CVE-2021-1<x>",
                                                                  "СVE-2021-0001", None], "cvss3_base_score": "NaN",
                                                  "cvss_base_score": "1e309", "name": "x" * 9000}})
    assert nv.cves == ["CVE-2021-44228"] and nv.cvss is None and len(nv.title) == 500
    assert nv.ip == "10.0.0.1" and nv.severity is None
    assert parse_export_record({**base, "plugin": {"cve": []}}) is None       # no CVE and no plugin id


def test_happy_path_two_chunks_attach_to_right_assets(monkeypatch):
    chunk2 = [{"asset": {"hostname": "db-01", "ipv4": "10.0.1.20"},
               "plugin": {"id": 156032, "name": "Apache Log4j < 2.15.0 RCE", "cve": ["CVE-2021-44228"],
                          "cvss3_base_score": 10.0}, "severity": "critical", "state": "OPEN"}]
    srv = FakeTenable(chunks={1: load_fixture("tenable_vulns_export_chunk.json"), 2: chunk2})
    conn = make(srv)
    with fresh_db() as db:
        cfg = run_sync_with(db, "TENABLE_IO", conn, monkeypatch)
        assert cfg.last_sync_status == "ok", cfg.last_sync_message
        rows = {(a.hostname, v.cve, v.status) for a in db.query(Asset) for v in a.vulns}
        assert ("web-01.corp.local", "CVE-2021-44228", "OPEN") in rows
        assert ("db-01", "CVE-2021-44228", "OPEN") in rows           # same plugin on two hosts → two rows
        assert ("web-01.corp.local", "CVE-2022-0778", "OPEN") in rows
        assert ("db-01", "CVE-2020-0001", "CLOSED") in rows
        assert any(v.cve == "TENABLE-10003" for v in db.query(AssetVuln))
        assert db.query(AssetVuln).filter(AssetVuln.cve == "CVE-2021-44228").count() == 2
        assert db.query(AssetVuln).count() == 5
        assert all(a.active_alert_count == 0 for a in db.query(Asset))
    body = srv.post_bodies[0]
    assert body["num_assets"] == 500 and body["filters"]["state"] == ["OPEN", "REOPENED", "FIXED"]
    assert isinstance(body["filters"]["since"], int)
    assert srv.keys_seen == {f"accessKey={AK};secretKey={SK}"}
    assert conn.skipped_records == 1 and conn.truncated is False


def test_fixed_closes_existing_open_row_of_same_source(monkeypatch):
    from scanner.assets.service import upsert_asset, upsert_vuln
    srv = FakeTenable()
    with fresh_db() as db:
        a = upsert_asset(db, {"hostname": "db-01", "ip": "10.0.1.20"}, "tenable_io")
        upsert_vuln(db, a, "CVE-2020-0001", 6.5, "old kernel", "tenable_io")
        db.commit()
        run_sync_with(db, "TENABLE_IO", make(srv), monkeypatch)
        v = db.query(AssetVuln).filter(AssetVuln.cve == "CVE-2020-0001").one()
        assert v.status == "CLOSED" and v.closed_at is not None


def test_polls_until_finished(fast_clock):
    proc = load_fixture("tenable_export_status_processing.json")
    srv = FakeTenable(statuses=[proc, proc, load_fixture("tenable_export_status_finished.json")])
    out = run_async(make(srv).fetch_vulns())
    assert len(out) == 4
    assert fast_clock["slept"] == [5.0, 5.0]
    assert [c for c in srv.calls if c[1].endswith("/status")].__len__() == 3


def test_export_error_status_gives_sync_error_with_message(monkeypatch):
    srv = FakeTenable(statuses=[load_fixture("tenable_export_status_error.json")])
    with fresh_db() as db:
        cfg = run_sync_with(db, "TENABLE_IO", make(srv), monkeypatch)
        assert cfg.last_sync_status == "error"          # even though /assets returned real assets
        assert db.query(Asset).count() == 2
        assert "ERROR" in cfg.last_sync_message and "fetch_vulns" in cfg.last_sync_message
        assert db.query(AssetVuln).count() == 0
    assert not any("/chunks/" in p for _, p in srv.calls)


def test_cancelled_status_is_an_error():
    srv = FakeTenable(statuses=[{"status": "CANCELLED", "chunks_available": []}])
    with pytest.raises(ConnectorError, match="CANCELLED"):
        run_async(make(srv).fetch_vulns())


def test_never_finished_times_out_without_downloading_chunks(monkeypatch):
    srv = FakeTenable(statuses=[load_fixture("tenable_export_status_processing.json")])
    with fresh_db() as db:
        cfg = run_sync_with(db, "TENABLE_IO", make(srv, {"export_timeout_s": 30}), monkeypatch)
        assert cfg.last_sync_status == "error" and "not finished after 30s" in cfg.last_sync_message
        assert db.query(Asset).count() == 2 and db.query(AssetVuln).count() == 0
    assert not any("/chunks/" in p for _, p in srv.calls)
    assert len([c for c in srv.calls if c[1].endswith("/status")]) <= 8


def test_failed_chunks_are_an_error():
    srv = FakeTenable(statuses=[{"status": "FINISHED", "chunks_available": [1], "chunks_failed": [2]}])
    with pytest.raises(ConnectorError, match="chunk"):
        run_async(make(srv).fetch_vulns())


def test_429_then_200_honours_retry_after(fast_clock):
    srv = FakeTenable(post_responses=[httpx.Response(429, headers={"Retry-After": "7"}),
                                      httpx.Response(200, json={"export_uuid": UUID})])
    assert len(run_async(make(srv).fetch_vulns())) == 4
    assert fast_clock["slept"][0] == 7.0


def test_retry_after_is_capped_and_retries_are_bounded(fast_clock):
    srv = FakeTenable(post_responses=[httpx.Response(503, headers={"Retry-After": "999999"})] * 10)
    with pytest.raises(ConnectorError, match="HTTP 503"):
        run_async(make(srv).fetch_vulns())
    assert fast_clock["slept"] == [60.0, 60.0, 60.0]
    assert len(srv.post_bodies) == 4


def test_http_error_message_has_no_secrets():
    srv = FakeTenable(post_responses=[httpx.Response(401, text=f"bad key {AK}")])
    with pytest.raises(ConnectorError) as e:
        run_async(make(srv).fetch_vulns())
    assert "401" in str(e.value) and AK not in str(e.value) and SK not in str(e.value)


def test_transport_failure_message_has_no_secrets():
    def boom(req):
        raise httpx.ConnectError(f"cannot connect {req.headers['X-ApiKeys']}")
    c = TenableConnector("https://tenable.test", {}, {"access_key": AK, "secret_key": SK})
    c.transport = httpx.MockTransport(boom)
    with pytest.raises(ConnectorError) as e:
        run_async(c.fetch_vulns())
    assert AK not in str(e.value) and SK not in str(e.value) and "ConnectError" in str(e.value)


def test_missing_credentials():
    c = TenableConnector("https://tenable.test", {}, {})
    c.transport = httpx.MockTransport(FakeTenable())
    with pytest.raises(ConnectorError):
        run_async(c.fetch_vulns())


def test_max_records_truncates_and_reports():
    srv = FakeTenable()
    conn = make(srv, {"max_records": 2})
    out = run_async(conn.fetch_vulns())
    assert len(out) == 2 and conn.truncated is True
    assert not any(p.endswith("/chunks/2") for _, p in srv.calls)      # stopped inside chunk 1
    conn2 = make(FakeTenable(), {"max_records": 5})                     # exact fit is not truncation
    run_async(conn2.fetch_vulns())
    assert conn2.truncated is False


def test_max_records_truncation_is_logged(caplog):
    with caplog.at_level(logging.WARNING, logger="vulnguard.connectors.tenable"):
        run_async(make(FakeTenable(), {"max_records": 1}).fetch_vulns())
    assert any("truncated" in r.getMessage() for r in caplog.records)


def test_malformed_chunk_is_a_connector_error():
    srv = FakeTenable(chunk_responses={1: httpx.Response(200, content=b"{not json")})
    with pytest.raises(ConnectorError, match="invalid JSON"):
        run_async(make(srv).fetch_vulns())
    srv2 = FakeTenable(chunk_responses={1: httpx.Response(200, json={"a": 1})})
    with pytest.raises(ConnectorError, match="unexpected format"):
        run_async(make(srv2).fetch_vulns())


def test_bad_export_uuid_is_rejected():
    srv = FakeTenable(post_responses=[httpx.Response(200, json={"export_uuid": "../../x"})])
    with pytest.raises(ConnectorError, match="export_uuid"):
        run_async(make(srv).fetch_vulns())


def test_config_values_are_clamped():
    srv = FakeTenable()
    run_async(make(srv, {"fixed_window_days": "junk", "export_timeout_s": -5, "max_records": 10**12}).fetch_vulns())
    assert srv.post_bodies[0]["filters"]["since"] > 0


def test_vulns_path_is_ignored_and_logged_once(caplog, monkeypatch):
    monkeypatch.setattr(tenable, "_warned_vulns_path", False)
    with caplog.at_level(logging.WARNING, logger="vulnguard.connectors.tenable"):
        run_async(make(FakeTenable(), {"vulns_path": "/workbenches/vulnerabilities"}).fetch_vulns())
        run_async(make(FakeTenable(), {"vulns_path": "/workbenches/vulnerabilities"}).fetch_vulns())
    assert len([r for r in caplog.records if "vulns_path" in r.getMessage()]) == 1


def test_api_key_absent_from_logs_and_sync_message(monkeypatch, caplog):
    srv = FakeTenable(statuses=[load_fixture("tenable_export_status_error.json")])
    with caplog.at_level(logging.DEBUG):
        with fresh_db() as db:
            cfg = run_sync_with(db, "TENABLE_IO", make(srv), monkeypatch)
            blob = (cfg.last_sync_message or "") + json.dumps(cfg.last_sync_stats or {}, default=str)
    assert AK not in blob and SK not in blob
    assert AK not in caplog.text and SK not in caplog.text


def test_malformed_chunk_ends_sync_with_error_status(monkeypatch):
    srv = FakeTenable(chunk_responses={1: httpx.Response(200, content=b"{not json")})
    with fresh_db() as db:
        cfg = run_sync_with(db, "TENABLE_IO", make(srv), monkeypatch)
        assert cfg.last_sync_status == "error" and "invalid JSON" in cfg.last_sync_message
        assert db.query(Asset).count() == 2 and db.query(AssetVuln).count() == 0


def test_truncation_and_skips_reach_sync_message_and_stats(monkeypatch):
    srv = FakeTenable()
    with fresh_db() as db:
        cfg = run_sync_with(db, "TENABLE_IO", make(srv, {"max_records": 4}), monkeypatch)
        # 5 records: 4 read (record 5, without asset keys, is cut), so nothing is skipped here
        assert cfg.last_sync_status == "ok"
        assert cfg.last_sync_stats["vulns_truncated"] is True
        assert "truncated at max_records" in cfg.last_sync_message
    with fresh_db() as db:
        cfg = run_sync_with(db, "TENABLE_IO", make(FakeTenable()), monkeypatch)
        assert "vulns_truncated" not in cfg.last_sync_stats
        assert cfg.last_sync_stats["skipped_no_key"] == 1 and "skipped 1" in cfg.last_sync_message


def test_odd_status_shapes_are_connector_errors():
    srv = FakeTenable(statuses=[{"status": "FINISHED", "chunks_failed": 3, "chunks_available": [1]}])
    with pytest.raises(ConnectorError, match="chunk"):
        run_async(make(srv).fetch_vulns())
    srv = FakeTenable(statuses=[{"status": "FINISHED", "chunks_available": 5}])
    assert run_async(make(srv).fetch_vulns()) == []


def test_retry_after_past_export_deadline_fails_fast(fast_clock):
    proc = load_fixture("tenable_export_status_processing.json")
    srv = FakeTenable(statuses=[proc])
    orig = srv.__call__
    n = {"i": 0}

    def handler(req):
        if req.url.path.endswith("/status"):
            n["i"] += 1
            if n["i"] > 1:
                return httpx.Response(429, headers={"Retry-After": "50"})
        return orig(req)
    c = TenableConnector("https://tenable.test", {"export_timeout_s": 20}, {"access_key": AK, "secret_key": SK})
    c.transport = httpx.MockTransport(handler)
    with pytest.raises(ConnectorError, match="rate limited"):
        run_async(c.fetch_vulns())
