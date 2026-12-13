"""CycloneDX JSON import: parser limits and hostile input, then the route (ADMIN only, dry run, replace semantics)."""
import json
import logging
import time

import pytest

from api.asset_models import Asset, AssetImport, AssetSoftware
from api.config import settings
from scanner.inventory.cyclonedx import SbomError, parse_cyclonedx
from tests._inventory import FIXTURES, client_as, fresh_db
from tests.test_inventory_list import api_on

BIG = 20 * 1024 * 1024
AUDIT = "vulnguard.audit.assets"


def _fx(name):
    return (FIXTURES / name).read_bytes()


def _doc(components=None, **extra):
    d = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components if components is not None else []}
    d.update(extra)
    return json.dumps(d).encode()


def _lib(name, version="1", purl=None, **kw):
    c = {"type": "library", "name": name, "version": version}
    if purl:
        c["purl"] = purl
    c.update(kw)
    return c


# ── parser ──
def test_app_fixture_components_and_ecosystems():
    s = parse_cyclonedx(_fx("cyclonedx_1_5_app.json"), BIG)
    assert [c["name"] for c in s.components] == ["requests", "lodash", "@angular/core", "no-purl-lib"]   # file skipped
    assert s.skipped_types == {"file": 1} and s.without_purl == 1
    assert s.by_ecosystem == {"PyPI": 1, "npm": 2} and s.source == "sbom:3e671687-395b-41"
    assert s.components[0]["cpe"].startswith("cpe:2.3:a:python:requests") and s.components[2]["vendor"] == "Google"


def test_os_fixture_distro_ecosystems_and_default_distro():
    s = parse_cyclonedx(_fx("cyclonedx_1_6_os.json"), BIG)
    assert s.distro == "debian-12" and s.spec_version == "1.6"
    assert s.by_ecosystem == {"Debian:12": 2, "Alpine:v3.19": 1, "Rocky Linux:9": 1}
    bare = _doc([_lib("openssl", "3.0.11-1~deb12u1", "pkg:deb/debian/openssl@3.0.11-1~deb12u1")],
                metadata={"component": {"type": "operating-system", "name": "debian", "version": "12"}})
    s = parse_cyclonedx(bare, BIG)                                   # purl without distro: taken from the SBOM's OS
    assert s.by_ecosystem == {"Debian:12": 1} and "distro=debian-12" in s.components[0]["purl"]


def test_nested_components_and_duplicates():
    s = parse_cyclonedx(_fx("cyclonedx_nested.json"), BIG)
    assert sorted(c["name"] for c in s.components) == ["inner", "innermost", "outer"]
    d = parse_cyclonedx(_doc([_lib("a", "1", "pkg:npm/a@1"), _lib("A", "1", "pkg:npm/a@1")]), BIG)
    assert len(d.components) == 1                                    # same component listed twice


@pytest.mark.parametrize("raw", [
    _fx("cyclonedx_bad.json"),                                       # bomFormat SPDX
    json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.3", "components": []}).encode(),
    json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": {"a": 1}}).encode(),
    b"[]", b"", b"{", b"not json", b'{"bomFormat": "CycloneDX', b'{"a": "unterminated}',
    "<bom xmlns='http://cyclonedx.org/schema/bom/1.5'/>".encode(),
    _doc([]).decode().encode("utf-16"),                              # UTF-16
    b'{"bomFormat":"CycloneDX","specVersion":"1.5","x":NaN}', b'{"bomFormat":"CycloneDX","specVersion":"1.5","x":Infinity}',
])
def test_invalid_files_are_422(raw):
    with pytest.raises(SbomError) as e:
        parse_cyclonedx(raw, BIG)
    assert e.value.status == 422


def _timed(raw, limit=3.0):
    t = time.perf_counter()
    with pytest.raises(SbomError):
        parse_cyclonedx(raw, BIG)
    assert time.perf_counter() - t < limit


def test_deep_json_bombs_fail_fast():
    _timed(b'{"bomFormat":"CycloneDX","specVersion":"1.5","x":' + b"[" * 2000 + b"]" * 2000 + b"}", 1.0)
    _timed(b'{"bomFormat":"CycloneDX","specVersion":"1.5","x":' + b"[" * 200_000, 1.0)
    _timed(b"[" * (8 * 1024 * 1024), 3.0)


def test_component_nesting_and_count_limits():
    inner = _lib("leaf")
    for i in range(17):
        inner = _lib(f"n{i}", components=[inner])
    _timed(_doc([inner]))
    many = b'{"bomFormat":"CycloneDX","specVersion":"1.5","components":[' + b",".join(
        [b'{"type":"library","name":"a%d"}' % i for i in range(100_000)]) + b"]}"
    _timed(many, 10.0)                                               # 100k components: refused before anything is written


def test_numbers_hostile():
    _timed(b'{"bomFormat":"CycloneDX","specVersion":"1.5","x":1e999999}')
    _timed(b'{"bomFormat":"CycloneDX","specVersion":"1.5","x":' + b"9" * 1_000_000 + b"}")
    _timed(b'{"bomFormat":"CycloneDX","specVersion":"1.5","x":0.' + b"1" * 5000 + b"}")


def test_huge_strings_are_rejected_per_component_or_ignored():
    s = parse_cyclonedx(_doc([_lib("x" * (1 << 20)), _lib("ok", description="y" * (1 << 20))]), BIG)
    assert [c["name"] for c in s.components] == ["ok"] and s.rejected_total == 1
    assert s.rejected[0]["reason"].startswith("name")
    s = parse_cyclonedx(_doc([_lib("v", "9" * 101)]), BIG)
    assert s.components == [] and s.rejected_total == 1


def test_duplicate_keys_last_wins_and_odd_values():
    raw = b'{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"a","name":"b","version":"1"}]}'
    assert parse_cyclonedx(raw, BIG).components[0]["name"] == "b"
    s = parse_cyclonedx(_doc([_lib("u", "1", "pkg:npm/%E2%82%AC@1"), _lib("bad", "1", "pkg:npm/%00x@1"),
                              _lib("traversal", "1", "pkg:npm/..%2F..%2Fetc@1"), 5, None, {"type": "library"},
                              {"type": 7, "name": "x"}]), BIG)
    names = [c["name"] for c in s.components]
    assert "u" in names and "bad" in names and "traversal" in names          # kept; invalid purls only lose the purl
    assert s.purl_invalid >= 1 and s.rejected_total == 3                      # 5, None and the nameless component


def test_size_limit_413_before_parsing():
    with pytest.raises(SbomError) as e:
        parse_cyclonedx(b" " * 100, 50)
    assert e.value.status == 413


# ── route ──
def _post(c, asset_id, raw, dry_run=True, name="bom.json", **params):
    p = {"kind": "cyclonedx", "dry_run": str(dry_run).lower(), **params}
    if asset_id:
        p["asset_id"] = asset_id
    return c.post("/api/assets/import", params=p, files={"file": (name, raw, "application/json")})


def _asset(db, aid="sb1"):
    db.add(Asset(id=aid, dedup_key=f"host:{aid}", hostname=aid))
    db.commit()
    return aid


def test_route_rbac_and_validation():
    viewer, _ = client_as("VIEWER")
    analyst, _ = client_as("ANALYST")
    admin, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        aid = _asset(db)
        raw = _fx("cyclonedx_1_5_app.json")
        assert _post(viewer, aid, raw).status_code == 403 and _post(analyst, aid, raw).status_code == 403
        assert _post(admin, None, raw).status_code == 422                       # asset_id required
        assert _post(admin, "nope", raw).status_code == 404
        assert _post(admin, aid, _fx("cyclonedx_bad.json")).status_code == 422
        assert _post(admin, aid, b"<xml/>").status_code == 422
        assert _post(admin, aid, raw).status_code == 200


def test_dry_run_writes_nothing_apply_replaces_and_second_sbom_is_separate(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    admin, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        aid = _asset(db)
        app, osb = _fx("cyclonedx_1_5_app.json"), _fx("cyclonedx_1_6_os.json")
        j = _post(admin, aid, app).json()
        assert j["components"] == 4 and j["by_ecosystem"] == {"PyPI": 1, "npm": 2} and j["without_purl"] == 1
        assert db.query(AssetSoftware).count() == 0
        j = _post(admin, aid, app, dry_run=False).json()
        assert j["applied"]["software"] == 4 and db.query(AssetSoftware).count() == 4
        rows = db.query(AssetSoftware).filter(AssetSoftware.name == "requests").all()
        assert rows[0].ecosystem == "PyPI" and rows[0].pkg_name == "requests" and rows[0].source == "sbom:3e671687-395b-41"
        _post(admin, aid, app, dry_run=False)                                    # same SBOM again: replaced, not doubled
        assert db.query(AssetSoftware).count() == 4
        _post(admin, aid, osb, dry_run=False)                                    # another SBOM: kept separately
        assert db.query(AssetSoftware).count() == 8
        assert {s.source for s in db.query(AssetSoftware)} == {"sbom:3e671687-395b-41", "sbom:11111111-2222-43"}
        rec = db.query(AssetImport).filter(AssetImport.kind == "cyclonedx", AssetImport.dry_run.is_(False)).first()
        assert rec and len(rec.sha256) == 64 and rec.counts["asset_id"] == aid
    assert any("asset.import" in r.getMessage() and "kind='cyclonedx'" in r.getMessage() for r in caplog.records)


def test_route_size_cap_413_and_hostile_component_names_are_text(monkeypatch):
    admin, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        aid = _asset(db)
        raw = _doc([_lib("<script>alert(1)</script>", "1", "pkg:npm/%3Cb%3E@1")])
        assert _post(admin, aid, raw, dry_run=False).status_code == 200
        assert db.query(AssetSoftware).one().name == "<script>alert(1)</script>"   # stored as text; the UI uses textContent
        monkeypatch.setattr(settings, "sbom_max_bytes", 500)
        assert _post(admin, aid, _doc([_lib(f"c{i}") for i in range(100)]), dry_run=False).status_code == 413
