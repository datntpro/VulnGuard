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
from tests._inventory import client_as, fresh_db, load_fixture
from tests.test_inventory_list import api_on


def _parse(text):
    assert text.startswith("﻿")
    return list(csv.reader(io.StringIO(text.lstrip("﻿"), newline="")))


@pytest.mark.parametrize("raw", ["=1+1", "+cmd", "-1+1", "@SUM(A1)", "\t=x", "\r=x", "  =1+1", "＝1", "＋1", "－1", "＠x",
                                 "​=1+1", "=HYPERLINK(\"http://x\")", "\x00=1"])
def test_dangerous_prefixes_are_neutralised(raw):
    out = cell(raw)
    assert out.startswith("'") and not out.startswith("''")


@pytest.mark.parametrize("raw,expected", [("plain", "plain"), ("a=b", "a=b"), ("", ""), (None, ""), (-5, -5), (3.5, 3.5),
                                         ("ok\x00\r\nline", "oklinе".replace("е", "e") if False else "okline"),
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
    assert rows[1][0] == "e4.corp" and rows[1][9] == "a;b" and rows[1][13] == "1"      # highest risk first; open vulns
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
    assert len(rows) == 2 and rows[1][0] == 'a"b,cde'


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
