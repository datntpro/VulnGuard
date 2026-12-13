"""Inventory CSV export: formula-safe cells, filters, cap, concurrency, auth, audit."""
import csv
import io
import logging
import threading

import pytest

from api.asset_models import Asset, AssetVuln
from api.database import get_db
from api.main import app
from api.routes import asset_export
from api.services.csv_safe import cell
from tests._inventory import client_as, fresh_db, load_fixture, run_async
from api.main import app
from tests.test_inventory_list import api_on


AUDIT = "vulnguard.audit.assets"


def _parse(text):
    assert text.startswith("﻿")
    return list(csv.reader(io.StringIO(text.lstrip("﻿"), newline="")))


@pytest.mark.parametrize("raw", ["=1+1", "+cmd", "-1+1", "@SUM(A1)", "\t=x", "\r=x", "  =1+1", "＝1", "＋1", "－1", "＠x",
                                 "​=1+1", "=HYPERLINK(\"http://x\")", "\x00=1"])
def test_dangerous_prefixes_are_neutralised(raw):
    out = cell(raw)
    assert out.startswith("'") and not out.startswith("''")


@pytest.mark.parametrize("raw,expected", [("plain", "plain"), ("a=b", "a=b"), ("", ""), (None, ""), (-5, -5), (3.5, 3.5),
                                         ("ok\x00\r\nline", "ok\r\nline"), ("a\tb\nc", "a\tb\nc"),
                                         ("x" * 5, "xxxxx")])
def test_safe_values_pass(raw, expected):
    assert cell(raw) == expected


def test_numbers_stay_numeric_and_bools_text():
    assert cell(-1) == -1 and cell(0.25) == 0.25 and cell(True) == "true"


def _seed(db, n=5):
    rows = [{"id": f"e{i}", "dedup_key": f"host:e{i}", "hostname": f"e{i}.corp", "ip": f"10.5.0.{i}",
             "owner": "team", "tags": ["a", "b"], "sources": ["wazuh"], "risk_score": float(i * 10)} for i in range(n)]
    db.bulk_insert_mappings(Asset, rows)
    db.bulk_insert_mappings(AssetVuln, [{"id": f"ev{i}", "asset_id": f"e{i}", "cve": "CVE-2024-0001",
                                         "status": "OPEN", "cvss_score": 9.0, "risk_score": 50.0} for i in range(n)] +
                            [{"id": "evc", "asset_id": "e0", "cve": "CVE-2024-0002", "status": "CLOSED"}])
    db.commit()


def test_export_rows_columns_and_headers(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    c, _ = client_as("VIEWER")
    with fresh_db() as db:
        _seed(db)
        with api_on(db):
            r = c.get("/api/assets/export.csv", params={"min_risk": 10})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-disposition"].startswith('attachment; filename="vulnguard-assets-')
    rows = _parse(r.text)
    assert rows[0] == asset_export.ASSET_COLUMNS and len(rows) == 1 + 4
    assert rows[1][0] == "e4.corp" and rows[1][9] == "a; b" and rows[1][13] == "1"      # highest risk first; open vulns
    line = [x.getMessage() for x in caplog.records if x.name == "vulnguard.audit.assets"][-1]
    assert "asset.export" in line and "rows='4'" in line and "min_risk=10" in line and "truncated='0'" in line


def test_export_include_vulns_one_row_per_open_vuln():
    c, _ = client_as("VIEWER")
    with fresh_db() as db:
        _seed(db)
        with api_on(db):
            rows = _parse(c.get("/api/assets/export.csv", params={"include": "vulns"}).text)
            assert c.get("/api/assets/export.csv", params={"include": "all"}).status_code == 422
    assert rows[0] == asset_export.VULN_COLUMNS and len(rows) == 1 + 5          # closed vuln excluded
    assert all(r[2] == "CVE-2024-0001" for r in rows[1:])


def test_import_bad_fixture_data_is_exported_without_formulas():
    """Hostile values from the shared fixture survive as text and never start a formula."""
    c, _ = client_as("VIEWER")
    raw = load_fixture("assets_import_bad.csv").lstrip("﻿")
    hostile = [row[0] for row in csv.reader(io.StringIO(raw, newline="")) if row][1:]
    with fresh_db() as db:
        db.bulk_insert_mappings(Asset, [{"id": f"h{i}", "dedup_key": f"k{i}", "hostname": h, "owner": h, "tags": [h]}
                                        for i, h in enumerate(hostile)])
        db.commit()
        with api_on(db):
            r = c.get("/api/assets/export.csv", params={"limit": 1})
    rows = _parse(r.text)
    assert len(rows) == 1 + len(hostile)
    for row in rows[1:]:
        for v in row:
            assert not v or v[0] not in "=+-@\t\r＝＋－＠", row


def test_hostname_with_quotes_commas_and_controls_roundtrips():
    c, _ = client_as("VIEWER")
    with fresh_db() as db:
        db.bulk_insert_mappings(Asset, [{"id": "q1", "dedup_key": "k1", "hostname": 'a"b,c\nd\x00e\r', "owner": "o"}])
        db.commit()
        with api_on(db):
            rows = _parse(c.get("/api/assets/export.csv").text)
    assert len(rows) == 2 and rows[1][0] == 'a"b,c\nde\r'


def test_cap_and_truncated_marker(monkeypatch):
    monkeypatch.setattr(asset_export, "EXPORT_MAX_ROWS", 10)
    c, _ = client_as("VIEWER")
    with fresh_db() as db:
        _seed(db, 12)
        with api_on(db):
            r = c.get("/api/assets/export.csv")
    rows = _parse(r.text)
    assert r.headers["x-export-truncated"] == "1" and len(rows) == 1 + 10 + 1 and rows[-1] == ["# truncated"]


def test_chunking_over_many_rows(monkeypatch):
    monkeypatch.setattr(asset_export, "_CHUNK", 7)
    c, _ = client_as("VIEWER")
    with fresh_db() as db:
        _seed(db, 40)
        with api_on(db):
            rows = _parse(c.get("/api/assets/export.csv").text)
    assert len(rows) == 41 and len({r[0] for r in rows[1:]}) == 40


def test_auth_unauthenticated_401_and_roles():
    from tests._authutil import new_client
    assert new_client().get("/api/assets/export.csv").status_code == 401
    for role in ("VIEWER", "ANALYST", "ADMIN"):
        c, _ = client_as(role)
        with fresh_db() as db:
            with api_on(db):
                assert c.get("/api/assets/export.csv").status_code == 200


def test_filter_validation_matches_list():
    c, _ = client_as("VIEWER")
    for bad in ({"sort": "risk;DROP"}, {"q": "x" * 101}, {"band": "NOPE"}):
        assert c.get("/api/assets/export.csv", params=bad).status_code == 422
    assert c.get("/api/assets/export.csv", params=[("tag", "t")] * 1000).status_code == 422


def test_second_parallel_export_from_one_user_gets_429():
    c, _ = client_as("VIEWER")
    with fresh_db() as db:
        _seed(db)
        with api_on(db):
            started, release = threading.Event(), threading.Event()
            orig = asset_export._rows

            def slow(*a, **k):
                started.set()
                release.wait(5)
                yield from orig(*a, **k)

            asset_export._rows = slow
            try:
                first = {}
                t = threading.Thread(target=lambda: first.update(r=c.get("/api/assets/export.csv")))
                t.start()
                assert started.wait(5)
                assert c.get("/api/assets/export.csv").status_code == 429
                release.set()
                t.join(10)
                assert first["r"].status_code == 200
                assert c.get("/api/assets/export.csv").status_code == 200      # slot released
            finally:
                asset_export._rows = orig
                release.set()


def test_export_route_is_not_shadowed_by_asset_id_route():
    c, _ = client_as("VIEWER")
    with fresh_db() as db:
        with api_on(db):
            assert c.get("/api/assets/export.csv").headers["content-type"].startswith("text/csv")


def test_tags_and_sources_are_neutralised_per_element():
    c, _ = client_as("VIEWER")
    with fresh_db() as db:
        db.bulk_insert_mappings(Asset, [{"id": "t1", "dedup_key": "k", "hostname": "t1",
                                         "tags": ["ok", "=HYPERLINK(\"x\")", "-1+1"], "sources": ["wazuh", "@src"]}])
        db.commit()
        with api_on(db):
            row = _parse(c.get("/api/assets/export.csv").text)[1]
    assert row[9] == "ok; '=HYPERLINK(\"x\"); '-1+1" and row[10] == "wazuh; '@src"


def test_multiline_text_keeps_its_line_breaks_inside_a_quoted_cell():
    assert cell("line1\nline2") == "line1\nline2" and cell("def f(x):\r\n\tx") == "def f(x):\r\n\tx"
    assert cell("\n=1+1") == "'\n=1+1"                 # a leading line break does not hide a formula


def test_lease_release_only_frees_the_owners_slot(monkeypatch):
    first = asset_export._acquire("u-lease")
    assert first is not None and asset_export._acquire("u-lease") is None
    monkeypatch.setattr(asset_export, "_LEASE_SECONDS", 0)           # the first lease expires
    second = asset_export._acquire("u-lease")
    assert second is not None
    asset_export._release("u-lease", first)                          # stale owner finishing late
    assert asset_export._running.get("u-lease") is not None          # the second export keeps its slot
    asset_export._release("u-lease", second)
    assert "u-lease" not in asset_export._running


def test_auth_off_export_is_allowed(monkeypatch):
    from api.config import settings
    monkeypatch.setattr(settings, "auth_enabled", False)
    from fastapi.testclient import TestClient
    from api.main import app
    with fresh_db() as db, api_on(db):
        r = TestClient(app).get("/api/assets/export.csv", headers={"Host": "localhost:8080"})
    assert r.status_code == 200


def test_client_disconnect_mid_stream_frees_slot_session_and_audits(monkeypatch, caplog):
    """No gc.collect(): the abort must be cleaned up by the generator's own finally."""
    import asyncio
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    monkeypatch.setattr(asset_export, "_CHUNK", 5)
    c, email = client_as("VIEWER")
    token = c.headers["Authorization"]
    with fresh_db() as db:
        _seed(db, 60)
        with api_on(db):
            async def call():
                sent, gone = [], asyncio.Event()
                first = [True]

                async def receive():
                    if first[0]:
                        first[0] = False
                        return {"type": "http.request", "body": b"", "more_body": False}
                    await gone.wait()
                    return {"type": "http.disconnect"}

                async def send(msg):
                    sent.append(msg)
                    if msg["type"] == "http.response.body" and len([m for m in sent if m["type"] == "http.response.body"]) >= 2:
                        gone.set()
                        await asyncio.sleep(0.2)          # the "network" is gone: keep Starlette waiting on us
                scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
                         "method": "GET", "scheme": "http", "path": "/api/assets/export.csv", "raw_path": b"/api/assets/export.csv",
                         "query_string": b"", "root_path": "", "server": ("localhost", 8080), "client": ("127.0.0.1", 5555),
                         "headers": [(b"host", b"localhost:8080"), (b"authorization", token.encode())]}
                await app(scope, receive, send)
                return sent
            sent = run_async(call())
            n_bodies = len([m for m in sent if m["type"] == "http.response.body"])
            assert sent[0]["status"] == 200 and 2 <= n_bodies < 60 // 5          # stopped early
            assert asset_export._running == {}, asset_export._running           # slot freed
            db.rollback()                       # the test's own request session (override) is not closed by the app
            pool = db.get_bind().pool
            assert not hasattr(pool, "checkedout") or pool.checkedout() == 0    # DB connection returned
    lines = [r.getMessage() for r in caplog.records if r.name == AUDIT and "asset.export" in r.getMessage()]
    assert lines and "outcome='aborted'" in lines[-1]
