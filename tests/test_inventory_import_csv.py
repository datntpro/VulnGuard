"""Manual asset create and CSV import of assets / software: limits, dry run, RBAC, audit, hostile content."""
import csv
import io
import logging

import pytest
from fastapi.testclient import TestClient

from api.asset_models import Asset, AssetImport, AssetSoftware
from api.config import settings
from api.main import app
from scanner.inventory import importers
from scanner.inventory.importers import ImportFileError, parse_csv
from tests._inventory import FIXTURES, client_as, fresh_db, load_fixture
from tests.test_inventory_list import api_on

AUDIT = "vulnguard.audit.assets"


def _upload(c, content, kind="assets", dry_run=True, name="assets.csv", **kw):
    data = content if isinstance(content, bytes) else content.encode("utf-8")
    return c.post("/api/assets/import", params={"kind": kind, "dry_run": str(dry_run).lower()},
                  files={"file": (name, data, "text/csv")}, **kw)


def _fixture_bytes(name):
    return (FIXTURES / name).read_bytes()


# ── POST /api/assets ──
def test_create_asset_201_audit_and_user_locked_fields(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    c, _ = client_as("ANALYST")
    with fresh_db() as db, api_on(db):
        r = c.post("/api/assets", json={"hostname": "New-01.corp", "ip": "10.70.0.1", "criticality": "HIGH",
                                        "owner": " team-x ", "tags": ["PCI", "pci"]})
        assert r.status_code == 201, r.text
        j = r.json()
        assert j["hostname"] == "New-01.corp" and j["owner"] == "team-x" and j["tags"] == ["PCI"]
        assert j["sources"] == ["manual"] and j["user_set_fields"] == ["criticality", "owner", "tags"]
        assert db.query(Asset).count() == 1
    assert any("asset.create" in x.getMessage() for x in caplog.records if x.name == AUDIT)


def test_create_duplicate_409_then_merge():
    c, _ = client_as("ANALYST")
    with fresh_db() as db, api_on(db):
        first = c.post("/api/assets", json={"hostname": "dup-01", "ip": "10.70.1.1"}).json()["id"]
        r = c.post("/api/assets", json={"hostname": "DUP-01.", "owner": "bob"})
        assert r.status_code == 409 and r.json()["existing_id"] == first
        assert db.query(Asset).count() == 1 and db.get(Asset, first).owner is None
        r = c.post("/api/assets", params={"merge": "true"}, json={"hostname": "dup-01", "owner": "bob"})
        assert r.status_code == 201 and r.json()["id"] == first and r.json()["owner"] == "bob"
        assert db.query(Asset).count() == 1


@pytest.mark.parametrize("body", [{}, {"os": "x"}, {"ip": "999.1.1.1"}, {"mac": "zz"}, {"hostname": "a\x00b"},
                                  {"hostname": "h" * 300}, {"hostname": "ok", "criticality": "NOPE"},
                                  {"hostname": "ok", "owner": "o" * 201}, {"hostname": "ok", "tags": ["t"] * 51 + ["x"]},
                                  {"hostname": "ok", "extra": 1}])
def test_create_validation_422(body):
    c, _ = client_as("ANALYST")
    with fresh_db() as db, api_on(db):
        assert c.post("/api/assets", json=body).status_code == 422
        assert db.query(Asset).count() == 0


def test_create_rbac_and_import_rbac():
    viewer, _ = client_as("VIEWER")
    analyst, _ = client_as("ANALYST")
    admin, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        assert viewer.post("/api/assets", json={"hostname": "v"}).status_code == 403
        assert analyst.post("/api/assets", json={"hostname": "a-1"}).status_code == 201
        assert _upload(analyst, "hostname\nx\n").status_code == 403
        assert _upload(viewer, "hostname\nx\n").status_code == 403
        assert _upload(admin, "hostname\nx\n").status_code == 200
    assert TestClient(app).post("/api/assets", json={"hostname": "a"}).status_code == 401


def test_auth_off_create_allowed_import_blocked(monkeypatch):
    monkeypatch.setattr(settings, "auth_enabled", False)
    off = TestClient(app)
    local = {"Host": "localhost:8080"}
    with fresh_db() as db, api_on(db):
        assert off.post("/api/assets", json={"hostname": "off-1"}, headers=local).status_code == 201
        assert _upload(off, "hostname\nx\n", headers=local).status_code == 403


# ── parsing ──
def test_ok_fixture_dry_run_then_apply_and_reimport():
    c, _ = client_as("ADMIN")
    raw = _fixture_bytes("assets_import_ok.csv")
    with fresh_db() as db, api_on(db):
        r = _upload(c, raw)
        j = r.json()
        assert r.status_code == 200 and j["dry_run"] is True and j["rows"] == 4 and j["would_create"] == 4
        assert j["would_update"] == 0 and j["errors"] == [] and db.query(Asset).count() == 0
        assert db.query(AssetImport).one().dry_run is True
        j = _upload(c, raw, dry_run=False).json()
        assert j["applied"]["created"] == 4 and db.query(Asset).count() == 4
        web = db.query(Asset).filter(Asset.hostname == "web-01.corp.local").one()
        assert web.owner == "team-web" and web.tags == ["pci", "prod"] and web.sources == ["csv_import"]
        assert set(web.user_set_fields) == {"criticality", "exposure", "owner", "tags"}
        j = _upload(c, raw, dry_run=False).json()
        assert j["applied"]["created"] == 0 and j["applied"]["updated"] == 4 and db.query(Asset).count() == 4
        rec = db.query(AssetImport).filter(AssetImport.dry_run.is_(False)).first()
        assert len(rec.sha256) == 64 and rec.filename == "assets.csv"


def test_bad_fixture_formulas_stored_verbatim_bad_rows_reported():
    c, _ = client_as("ADMIN")
    raw = _fixture_bytes("assets_import_bad.csv")
    with pytest.raises(ImportFileError):                       # the fixture contains a NUL byte
        parse_csv(raw, "assets")
    cleaned = raw.replace(b"\x00", b"")
    with fresh_db() as db, api_on(db):
        j = _upload(c, cleaned, dry_run=False).json()
        assert j["errors_total"] >= 1                                       # the 10k-char OS cell / control chars
        hosts = {a.hostname for a in db.query(Asset).all()}
        assert any(h and h.startswith("=HYPERLINK") for h in hosts) and "+cmd-host" in hosts   # stored as text
        assert "dup-host" in hosts and db.query(Asset).filter(Asset.hostname == "dup-host").count() == 1


def test_semicolon_and_bom_and_unknown_column_warning():
    res = parse_csv("﻿hostname;ip;color\nsemi-1;10.1.1.1;red\n".encode("utf-8"), "assets")
    assert res.delimiter == ";" and len(res.rows) == 1 and any("color" in w for w in res.warnings)
    assert parse_csv(_fixture_bytes("assets_import_semicolon.csv"), "assets").rows[0][1]["hostname"] == "semi-01"


@pytest.mark.parametrize("content,status", [
    (b"hostname\n" + b"h\n" * 10_001, 422),                       # too many rows
    (b"hostname\nbad\x00host\n", 422),                            # NUL
    ("hostname\nh\xe9\n".encode("latin-1"), 422),                 # not UTF-8
    (b"", 422),
    (b"owner\nx\n", 422),                                         # no identity column
    ((",".join(f"c{i}" for i in range(41)) + "\nx\n").encode(), 422),
    (b"hostname,ip\n" + b"x" * 200_000 + b",1.1.1.1\n", 422),   # csv field larger than the parser limit
])
def test_file_level_rejections(content, status):
    c, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        assert _upload(c, content, dry_run=False).status_code == status
        assert db.query(Asset).count() == 0


def test_size_limit_413_before_parsing(monkeypatch):
    monkeypatch.setattr(settings, "asset_import_max_bytes", 2000)
    c, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        r = _upload(c, "hostname\n" + "h\n" * 3000, dry_run=False)
        assert r.status_code == 413 and db.query(Asset).count() == 0


def test_single_row_errors_do_not_stop_the_others():
    csv_text = "hostname,ip,criticality,owner\nok-1,10.2.0.1,HIGH,a\nbad-2,not-an-ip,,\nbad-3,,WRONG,\nok-4,10.2.0.4,,b‮evil\n"
    res = parse_csv(csv_text.encode(), "assets")
    assert [v["hostname"] for _l, v in res.rows] == ["ok-1"] and res.errors_total == 3
    assert {e.field for e in res.errors} == {"ip", "criticality", "owner"}
    assert [e.line for e in res.errors] == [3, 4, 5]


def test_error_list_is_capped():
    text = "hostname,ip\n" + "".join(f"h{i},bad\n" for i in range(500))
    res = parse_csv(text.encode(), "assets")
    assert res.errors_total == 500 and len(res.errors) == importers.MAX_ERRORS_LISTED


def test_cell_over_1000_chars_is_a_row_error():
    res = parse_csv(("hostname,os\nh1," + "A" * 1001 + "\nh2,ok\n").encode(), "assets")
    assert [v["hostname"] for _l, v in res.rows] == ["h2"] and res.errors[0].field == "os"


def test_dhcp_collision_rows_follow_p0_dedup_rules():
    c, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        j = _upload(c, "hostname,ip\nlaptop-a,10.9.0.5\nlaptop-b,10.9.0.5\n", dry_run=False).json()
        assert j["applied"]["created"] == 2 and db.query(Asset).count() == 2
        j = _upload(c, "hostname,ip\nlaptop-a,10.9.0.5\n").json()
        assert j["would_create"] == 0 and j["would_update"] == 1


def test_duplicate_hosts_in_one_file_merge_once():
    c, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        j = _upload(c, "hostname,ip\ndup,10.3.0.1\nDUP,10.3.0.1\ndup.,\n").json()
        assert j["would_create"] == 1 and j["would_update"] == 2


def test_dry_run_writes_no_assets():
    c, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        _upload(c, _fixture_bytes("assets_import_ok.csv"))
        _upload(c, _fixture_bytes("software_import.csv"), kind="software")
        assert db.query(Asset).count() == 0 and db.query(AssetSoftware).count() == 0


# ── software ──
def test_software_import_replaces_the_source_list_and_flags_unknown_hosts():
    c, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        _upload(c, _fixture_bytes("assets_import_ok.csv"), dry_run=False)
        raw = _fixture_bytes("software_import.csv") + b"ghost-host,,,ghost,1.0,,,\n"
        j = _upload(c, raw, kind="software").json()
        assert j["unknown_assets"] == 1 and db.query(AssetSoftware).count() == 0
        j = _upload(c, raw, kind="software", dry_run=False).json()
        assert j["applied"]["software"] == 3 and j["applied"]["unknown_assets"] == 1
        web = db.query(Asset).filter(Asset.hostname == "web-01.corp.local").one()
        assert sorted(s.name for s in web.software) == ["nginx", "openssl"]
        assert [s.cpe for s in web.software if s.name == "nginx"][0].startswith("cpe:2.3:a:f5:nginx")
        assert all(s.source == "csv_import" for s in web.software)
        _upload(c, b"hostname,name,version\nweb-01.corp.local,curl,8.0\n", kind="software", dry_run=False)
        db.expire_all()
        assert [s.name for s in web.software] == ["curl"]                      # whole csv_import list replaced


@pytest.mark.parametrize("row", ["h,x,1,,not-a-purl,", "h,x,1,,pkg:npm/%00,", "h,x,1,,,cpe:2.3:a:*:*:1:*:*:*:*:*:*:*", "h,x,1,,,not-a-cpe", "h,,1,,,", "h,x," + "9" * 101 + ",,,"])
def test_software_row_validation(row):
    res = parse_csv(("hostname,name,version,vendor,purl,cpe\n" + row + "\n").encode(), "software")
    assert not res.rows and res.errors_total == 1


# ── abuse ──
def test_gzip_content_encoding_is_not_decoded():
    import gzip
    c, _ = client_as("ADMIN")
    bomb = gzip.compress(b"hostname\n" + b"h\n" * 1000)
    with fresh_db() as db, api_on(db):
        r = c.post("/api/assets/import", params={"dry_run": "false"},
                   files={"file": ("a.csv", bomb, "text/csv")}, headers={"Content-Encoding": "gzip"})
        assert r.status_code == 422 and db.query(Asset).count() == 0         # raw gzip bytes are not UTF-8 CSV


def test_two_file_parts_and_missing_file_rejected():
    c, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        r = c.post("/api/assets/import", files=[("file", ("a.csv", b"hostname\na\n")), ("file", ("b.csv", b"hostname\nb\n"))])
        assert r.status_code in (400, 422)
        assert c.post("/api/assets/import", data={"file": "text-not-a-file"}).status_code == 422
        assert c.post("/api/assets/import").status_code == 422


def test_filename_is_sanitised():
    c, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        _upload(c, "hostname\nx\n", name="../../<script>alert(1)</script>.csv")
        name = db.query(AssetImport).one().filename
        assert "/" not in name and "<" not in name and ">" not in name


def test_audit_line_for_import(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    c, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        _upload(c, "hostname\nx\n", dry_run=False)
    line = [x.getMessage() for x in caplog.records if x.name == AUDIT and "asset.import" in x.getMessage()][-1]
    assert "kind='assets'" in line and "dry_run='0'" in line and "sha256=" in line


def test_hostile_import_exports_without_formulas():
    c, _ = client_as("ADMIN")
    raw = _fixture_bytes("assets_import_bad.csv").replace(b"\x00", b"")
    with fresh_db() as db, api_on(db):
        _upload(c, raw, dry_run=False)
        r = c.get("/api/assets/export.csv")
        rows = list(csv.reader(io.StringIO(r.text.lstrip("﻿"), newline="")))
        assert len(rows) > 3
        for row in rows[1:]:
            assert all(not v or v[0] not in "=+-@\t\r" for v in row), row


# ── fix round 1: locks, IP-only rows, lock errors, partial failure, races ──
def _patched_asset(db, c_analyst):
    r = c_analyst.post("/api/assets", json={"hostname": "app-01", "ip": "10.4.0.4"})
    aid = r.json()["id"]
    assert c_analyst.patch(f"/api/assets/{aid}", json={"owner": "human-set", "criticality": "CRITICAL"}).status_code == 200
    return aid


def test_import_respects_user_locks_unless_override(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    analyst, _ = client_as("ANALYST")
    admin, _ = client_as("ADMIN")
    row = "hostname,ip,criticality,owner,exposure\napp-01,10.4.0.4,LOW,csv-owner,INTERNET\n"
    with fresh_db() as db, api_on(db):
        aid = _patched_asset(db, analyst)
        j = _upload(admin, row).json()                                  # dry run lists the conflicts
        assert j["locked_conflicts_total"] == 2 and {c["field"] for c in j["locked_conflicts"]} == {"owner", "criticality"}
        assert all(c["line"] == 2 and c["asset"] == "app-01" for c in j["locked_conflicts"])
        j = _upload(admin, row, dry_run=False).json()
        a = db.get(Asset, aid)
        db.refresh(a)
        assert (a.owner, a.criticality.value, a.exposure.value) == ("human-set", "CRITICAL", "INTERNET")   # exposure was free
        assert j["applied"]["locked_conflicts"] == 2 and j["applied"]["fields_changed"] == 1
        r = admin.post("/api/assets/import", params={"dry_run": "false", "override_locks": "true"},
                       files={"file": ("a.csv", row.encode(), "text/csv")})
        db.refresh(a)
        assert (a.owner, a.criticality.value) == ("csv-owner", "LOW") and r.json()["applied"]["fields_changed"] == 2
    line = [x.getMessage() for x in caplog.records if x.name == AUDIT and "asset.import" in x.getMessage()][-1]
    assert "owner human-set->csv-owner" in line and "criticality CRITICAL->LOW" in line and "override_locks='1'" in line


def test_ip_only_row_does_not_change_user_fields_of_a_named_host():
    admin, _ = client_as("ADMIN")
    row = "hostname,ip,criticality,owner\n,10.0.0.4,CRITICAL,ipowner\n"
    with fresh_db() as db, api_on(db):
        _upload(admin, "hostname,ip,owner\nWEB-01.corp.local,10.0.0.4,real-owner\n", dry_run=False)
        j = _upload(admin, row).json()
        assert j["ip_only_merges_total"] == 1 and any("chỉ có IP" in w for w in j["warnings"])
        j = _upload(admin, row, dry_run=False).json()
        a = db.query(Asset).one()
        assert a.owner == "real-owner" and a.criticality.value == "MEDIUM" and j["applied"]["ip_only_skipped"] == 1


def test_lock_errors_are_retried_then_reported_with_the_csv_line(monkeypatch):
    from sqlalchemy.exc import OperationalError
    from scanner.inventory import batching
    monkeypatch.setattr(batching, "LOCK_BACKOFF", 0)
    calls = {"n": 0}

    class _Db:
        def commit(self): pass
        def rollback(self): pass

    def flaky(rec):
        calls["n"] += 1
        if rec == "a" and calls["n"] <= 2:
            raise OperationalError("x", {}, Exception("database is locked"))
        if rec == "b":
            raise OperationalError("x", {}, Exception("database is locked"))
        return [("ok", None, 1)]
    stats = {"ok": 0, "errors_total": 0, "errors": []}
    batching.apply_in_batches(_Db(), ["a", "b"], flaky, stats, set(), "asset", describe=lambda r: f"line {ord(r)}")
    assert stats["ok"] == 0 or stats["ok"] == 1
    assert stats["errors_total"] == 1 and "line 98" in stats["errors"][0]       # "b" never gets through
    assert calls["n"] > 4                                                      # retried, not given up at once


def test_apply_errors_count_in_top_level_errors_total_with_line(monkeypatch):
    from api.routes import asset_import as mod
    admin, _ = client_as("ADMIN")
    real = mod.upsert_user_asset

    def boom(db, values, source, override=False):
        if values.get("hostname") == "bad-2":
            raise RuntimeError("disk on fire")
        return real(db, values, source, override)
    monkeypatch.setattr(mod, "upsert_user_asset", boom)
    with fresh_db() as db, api_on(db):
        j = _upload(admin, "hostname\nok-1\nbad-2\nok-3\n", dry_run=False).json()
        assert j["errors_total"] == 1 and j["errors"][0]["line"] == 3 and db.query(Asset).count() == 2


def test_failed_apply_is_recorded_and_audited(monkeypatch, caplog):
    from api.routes import asset_import as mod
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    admin, _ = client_as("ADMIN")
    monkeypatch.setattr(mod, "_apply", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with fresh_db() as db, api_on(db):
        r = _upload(admin, "hostname\nx\n", dry_run=False)
        assert r.status_code == 500 and db.query(AssetImport).filter(AssetImport.dry_run.is_(False)).count() == 1
    assert any("outcome='error'" in x.getMessage() and "asset.import" in x.getMessage() for x in caplog.records)


def test_create_race_returns_409_not_500(monkeypatch):
    from sqlalchemy.exc import IntegrityError
    from api.routes import asset_import as mod
    analyst, _ = client_as("ANALYST")
    with fresh_db() as db, api_on(db):
        first = analyst.post("/api/assets", json={"hostname": "race-01"}).json()["id"]
        real_find, state = mod.find_asset, {"n": 0}

        def find_stale(d, norm):                       # the first lookup misses (the other request is not committed yet)
            state["n"] += 1
            return None if state["n"] == 1 else real_find(d, norm)

        def clash(*a, **k):
            raise IntegrityError("x", {}, Exception("UNIQUE constraint failed: assets.dedup_key"))
        monkeypatch.setattr(mod, "find_asset", find_stale)
        monkeypatch.setattr(mod, "upsert_user_asset", clash)
        r = analyst.post("/api/assets", json={"hostname": "race-01"})
        assert r.status_code == 409 and r.json()["existing_id"] == first


def test_header_and_quote_strictness_and_software_dedupe():
    with pytest.raises(ImportFileError):
        parse_csv(b"hostname,hostname\na,b\n", "assets")
    with pytest.raises(ImportFileError):
        parse_csv(b'hostname,owner\na,"unterminated\n', "assets")
    admin, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        _upload(admin, "hostname\nweb-01\n", dry_run=False)
        raw = "hostname,name,version\nweb-01,curl,8\nweb-01,CURL,8\nweb-01,curl,9\n"
        j = _upload(admin, raw, kind="software", dry_run=False).json()
        assert j["applied"]["software"] == 2
