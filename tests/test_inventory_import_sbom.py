"""CycloneDX JSON import: parser limits and hostile input, then the route (ADMIN only, dry run, replace semantics)."""
import json
import logging
import os
import time

import pytest

from api.asset_models import Asset, AssetImport, AssetSoftware
from api.config import settings
from scanner.inventory.cyclonedx import SbomError, parse_cyclonedx
from tests._inventory import FIXTURES, client_as, fresh_db
from tests.test_inventory_list import api_on

BIG = 20 * 1024 * 1024
AUDIT = "vulnguard.audit.assets"
APP_SRC = parse_cyclonedx((FIXTURES / "cyclonedx_1_5_app.json").read_bytes(), BIG).source
OS_SRC = parse_cyclonedx((FIXTURES / "cyclonedx_1_6_os.json").read_bytes(), BIG).source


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
    assert s.by_ecosystem == {"PyPI": 1, "npm": 2} and s.source == APP_SRC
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
        assert rows[0].ecosystem == "PyPI" and rows[0].pkg_name == "requests" and rows[0].source == APP_SRC
        _post(admin, aid, app, dry_run=False)                                    # same SBOM again: replaced, not doubled
        assert db.query(AssetSoftware).count() == 4
        _post(admin, aid, osb, dry_run=False)                                    # another SBOM: kept separately
        assert db.query(AssetSoftware).count() == 8
        assert {s.source for s in db.query(AssetSoftware)} == {APP_SRC, OS_SRC}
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


# ── fix round 1 ──
def _with_main(name, version="1", ctype="application", serial=None, comps=None):
    md = {"component": {"type": ctype, "name": name, "version": version}}
    d = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": md, "components": comps or [_lib("a")]}
    if serial:
        d["serialNumber"] = serial
    return json.dumps(d).encode()


def test_source_is_the_stable_identity_of_the_main_component_not_the_serial():
    a = parse_cyclonedx(_with_main("demo", "1.0", serial="urn:uuid:11111111-0000-4000-8000-000000000001"), BIG)
    b = parse_cyclonedx(_with_main("demo", "2.0", serial="urn:uuid:22222222-0000-4000-8000-000000000002"), BIG)
    c = parse_cyclonedx(_with_main("other"), BIG)
    assert a.source == b.source != c.source and len(a.source) == len("sbom:") + 12
    img1 = parse_cyclonedx(_with_main("reg.example/base/debian:12", ctype="container"), BIG).source
    img2 = parse_cyclonedx(_with_main("reg.example/base/debian@sha256:abc", ctype="container"), BIG).source
    img3 = parse_cyclonedx(_with_main("reg.example/base/debian:13", ctype="container"), BIG).source
    assert img1 == img2 == img3                                           # tag/digest do not make a new SBOM
    assert parse_cyclonedx(_doc([_lib("a")]), BIG).source == "sbom:main"          # no main component: one shared label
    assert parse_cyclonedx(_doc([_lib("a")], serialNumber="urn:uuid:1"), BIG).source == "sbom:main"


def test_regenerated_sbom_replaces_instead_of_piling_up():
    admin, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        aid = _asset(db)
        for i in range(3):                                            # three runs of a generator: new serial every time
            raw = _with_main("demo", f"1.{i}", serial=f"urn:uuid:0000000{i}-0000-4000-8000-000000000000",
                             comps=[_lib(f"pkg{i}", "1", f"pkg:npm/pkg{i}@1")])
            j = _post(admin, aid, raw, dry_run=False).json()
        assert [s.name for s in db.query(AssetSoftware)] == ["pkg2"] and j["replaces_rows"] == 1


def test_cap_of_distinct_sboms_and_delete_by_source():
    admin, _ = client_as("ADMIN")
    analyst, _ = client_as("ANALYST")
    with fresh_db() as db, api_on(db):
        aid = _asset(db)
        for i in range(10):
            assert _post(admin, aid, _with_main(f"app{i}"), dry_run=False).status_code == 200
        r = _post(admin, aid, _with_main("app-eleven"), dry_run=False)
        assert r.status_code == 409 and "tối đa 10" in r.json()["detail"]
        assert _post(admin, aid, _with_main("app3"), dry_run=False).status_code == 200      # re-import of a known one is fine
        db.add(AssetSoftware(asset_id=aid, name="curl", source="wazuh"))
        db.commit()
        src = parse_cyclonedx(_with_main("app0"), BIG).source
        assert analyst.delete(f"/api/assets/{aid}/software", params={"source": src}).status_code == 403
        assert admin.delete(f"/api/assets/{aid}/software", params={"source": "wazuh"}).status_code == 422   # only sbom: sources
        r = admin.delete(f"/api/assets/{aid}/software", params={"source": src})
        assert r.status_code == 200 and r.json()["deleted"] == 1
        assert admin.delete("/api/assets/nope/software", params={"source": src}).status_code == 404
        assert db.query(AssetSoftware).filter(AssetSoftware.source == "wazuh").count() == 1     # untouched
        assert _post(admin, aid, _with_main("app-eleven"), dry_run=False).status_code == 200     # room again


def test_many_keys_and_many_containers_are_refused_before_parsing():
    head = b'{"bomFormat":"CycloneDX","specVersion":"1.5","x":{'
    wide = head + b'"k":1,' * 2_500_000 + b'"z":1}}'
    assert len(wide) < BIG
    _timed(wide, 4.0)
    containers = b'{"bomFormat":"CycloneDX","specVersion":"1.5","x":[' + b"{}," * 3_000_000 + b"{}]}"
    _timed(containers, 4.0)
    items = b'{"bomFormat":"CycloneDX","specVersion":"1.5","x":[' + b"1," * 5_000_000 + b"1]}"
    _timed(items, 4.0)
    assert len(parse_cyclonedx(_doc([_lib(f"p{i}", "1", f"pkg:npm/p{i}@1") for i in range(100)]), BIG).components) == 100


def _syft_like(i):
    """A component shaped like real syft output (cpe, purl, several syft: properties, layer ids)."""
    purl = f"pkg:deb/debian/lib{i}@1.{i}-1?arch=amd64&distro=debian-12"
    return {"bom-ref": f"{purl}&package-id={i:016x}", "type": "library", "publisher": "Debian Maintainers",
            "name": f"lib{i}", "version": f"1.{i}-1", "licenses": [{"license": {"name": "GPL-2.0-only"}}],
            "cpe": f"cpe:2.3:a:lib{i}:lib{i}:1.{i}-1:*:*:*:*:*:*:*", "purl": f"{purl}&upstream=lib{i}",
            "properties": [{"name": "syft:package:foundBy", "value": "dpkg-db-cataloger"},
                           {"name": "syft:package:type", "value": "deb"},
                           {"name": "syft:package:metadataType", "value": "dpkg-db-entry"},
                           {"name": "syft:cpe23", "value": f"cpe:2.3:a:vendor0:lib{i}:1.{i}-1:*:*:*:*:*:*:*"},
                           {"name": "syft:cpe23", "value": f"cpe:2.3:a:vendor1:lib{i}:1.{i}-1:*:*:*:*:*:*:*"},
                           {"name": "syft:location:0:path", "value": f"/var/lib/dpkg/status.d/lib{i}"},
                           {"name": "syft:location:0:layerID", "value": "sha256:" + "ab" * 32}]}


def test_realistic_20k_syft_sbom_is_accepted_and_the_pre_scan_has_headroom():
    from scanner.inventory import cyclonedx as cx
    comps = [_syft_like(i) for i in range(20_000)]
    raw = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps,
                      "dependencies": [{"ref": c["bom-ref"], "dependsOn": []} for c in comps]},
                     separators=(",", ":")).encode()
    text = raw.decode()
    assert len(raw) < BIG                                      # fits the 20 MB upload limit like a real one
    assert text.count(":") < cx.MAX_MEMBERS * 0.9              # measured ~1.6M colons (those in strings count too)
    assert text.count("{") + text.count("[") < cx.MAX_CONTAINERS and text.count(",") < cx.MAX_ITEMS
    assert len(parse_cyclonedx(raw, BIG).components) == 20_000


def test_plain_50k_components_stay_within_the_pre_scan():
    raw = _doc([_lib(f"p{i}", "1", f"pkg:npm/p{i}@1") for i in range(50_000)])        # the documented component limit
    assert len(parse_cyclonedx(raw, BIG).components) == 50_000


def test_syft_and_cdxgen_fixtures():
    s = parse_cyclonedx(_fx("cyclonedx_syft_container.json"), BIG)
    assert s.distro == "debian-12" and s.spec_version == "1.6"
    assert s.by_ecosystem == {"Debian:12": 3} and s.by_type == {"library": 3, "operating-system": 1}
    libssl = [c for c in s.components if c["name"] == "libssl3"][0]
    assert "distro=debian-12" in libssl["purl"]                     # purl had no distro: taken from the OS component
    assert s.source == parse_cyclonedx(_fx("cyclonedx_syft_container.json").replace(b"sha256:0f1e", b"sha256:ffff"), BIG).source
    c = parse_cyclonedx(_fx("cyclonedx_cdxgen_app.json"), BIG)
    assert [x["name"] for x in c.components] == ["lodash", "core", "requests"]
    assert c.by_ecosystem == {"npm": 2, "PyPI": 1} and c.by_type == {"library": 2, "framework": 1}
    assert c.distro is None and c.source != s.source


def test_truncation_is_reported_and_applied_count_is_what_was_stored(monkeypatch):
    from api.routes import asset_import as mod
    from scanner.assets import service
    admin, _ = client_as("ADMIN")
    monkeypatch.setattr(mod, "MAX_SOFTWARE_PER_ASSET", 3)
    monkeypatch.setattr(service, "MAX_SOFTWARE_PER_ASSET", 3)
    with fresh_db() as db, api_on(db):
        aid = _asset(db)
        raw = _with_main("big", comps=[_lib(f"p{i}", "1", f"pkg:npm/p{i}@1") for i in range(8)])
        j = _post(admin, aid, raw).json()
        assert j["components"] == 8 and j["truncated"] == 5 and "3" in j["warning"]
        j = _post(admin, aid, raw, dry_run=False).json()
        assert j["applied"]["software"] == 3 and j["truncated"] == 5 and db.query(AssetSoftware).count() == 3


def test_failed_apply_is_audited_and_leaves_no_rows(monkeypatch, caplog):
    from api.routes import asset_import as mod
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    admin, _ = client_as("ADMIN")
    real = mod.replace_software

    def boom(s, a, items, source):
        real(s, a, items, source)
        raise RuntimeError("disk on fire")
    monkeypatch.setattr(mod, "replace_software", boom)
    with fresh_db() as db, api_on(db):
        aid = _asset(db)
        assert _post(admin, aid, _fx("cyclonedx_1_5_app.json"), dry_run=False).status_code == 500
        assert db.query(AssetSoftware).count() == 0                          # rolled back, nothing half-written
    assert any("outcome='error'" in r.getMessage() and "asset.import" in r.getMessage() for r in caplog.records)


def test_rejections_are_audited(monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    admin, _ = client_as("ADMIN")
    with fresh_db() as db, api_on(db):
        aid = _asset(db)
        _post(admin, None, b"{}")
        _post(admin, "ghost", b"{}")
        monkeypatch.setattr(settings, "sbom_max_bytes", 100)
        _post(admin, aid, b"x" * 500)
    lines = [r.getMessage() for r in caplog.records if r.name == AUDIT and "asset.import" in r.getMessage()]
    assert sum("outcome='rejected'" in l for l in lines) >= 3
    assert any("status='404'" in l for l in lines) and any("status='413'" in l for l in lines)


def test_auth_off_blocks_sbom_import_and_delete(monkeypatch):
    from fastapi.testclient import TestClient
    from api.main import app
    monkeypatch.setattr(settings, "auth_enabled", False)
    off, local = TestClient(app), {"Host": "localhost:8080"}
    with fresh_db() as db, api_on(db):
        aid = _asset(db)
        r = off.post("/api/assets/import", params={"kind": "cyclonedx", "asset_id": aid, "dry_run": "false"},
                     files={"file": ("b.json", _fx("cyclonedx_1_5_app.json"), "application/json")}, headers=local)
        assert r.status_code == 403
        assert off.delete(f"/api/assets/{aid}/software", params={"source": "sbom:abc123"}, headers=local).status_code == 403


def test_upload_limit_middleware_matches_the_kind_value_exactly_and_counts_chunks():
    import asyncio
    from api.upload_limit import UploadSizeLimitMiddleware, _limit_for, _MARGIN

    def scope(q):
        return {"type": "http", "method": "POST", "path": "/api/assets/import", "query_string": q, "headers": []}
    big = settings.sbom_max_bytes + _MARGIN
    small = settings.asset_import_max_bytes + _MARGIN
    assert _limit_for(scope(b"kind=cyclonedx&asset_id=a")) == big
    assert _limit_for(scope(b"kind=assets&kind=cyclonedx")) == big          # last value wins, like the route
    assert _limit_for(scope(b"kind=cyclonedx&kind=assets")) == small
    assert _limit_for(scope(b"xkind=cyclonedx")) == small and _limit_for(scope(b"kind=cyclonedx2")) == small
    assert _limit_for(scope(b"kind=%63yclonedx")) == big                       # percent-encoded is decoded as well

    async def run():                                   # chunked body (no Content-Length) over the cap -> 413
        sent, chunks = [], [{"type": "http.request", "body": b"x" * (1 << 20), "more_body": True}] * 22

        async def receive():
            return chunks.pop(0) if chunks else {"type": "http.disconnect"}

        async def send(m):
            sent.append(m)

        async def app(sc, rc, sd):
            while (await rc())["type"] == "http.request":
                pass
        sc = scope(b"kind=cyclonedx")
        sc["method"] = "POST"
        await UploadSizeLimitMiddleware(app)(sc, receive, send)
        return sent
    from tests._inventory import run_async
    sent = run_async(run())
    assert sent and sent[0]["status"] == 413


def _race_cap(bind, aid):
    """Four concurrent imports of different SBOMs onto an asset with room for one more: exactly one wins."""
    import threading
    from api.routes import asset_import as mod
    results, barrier = [], threading.Barrier(4)

    def worker(i):
        sbom = parse_cyclonedx(_doc([_lib("x", "1")], metadata={"component": {"type": "application", "name": f"race{i}"}}), BIG)
        barrier.wait()
        try:
            mod._apply_sbom(bind, aid, sbom)
            results.append("ok")
        except mod.SbomCapReached:
            results.append("cap")
        except Exception as e:                                   # a lock timeout is not a way past the cap
            results.append(type(e).__name__)

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    [t.start() for t in ts]
    [t.join(60) for t in ts]
    with bind.connect() as c:
        from sqlalchemy import text
        n = c.execute(text("SELECT COUNT(DISTINCT source) FROM asset_software WHERE source LIKE 'sbom:%'")).scalar()
    assert n <= mod.MAX_SBOMS_PER_ASSET and results.count("ok") == 1, (results, n)


def test_sbom_cap_is_enforced_inside_the_writing_transaction_under_concurrency():
    from api.routes import asset_import as mod
    with fresh_db() as db:
        aid = _asset(db)
        for i in range(mod.MAX_SBOMS_PER_ASSET - 1):
            db.add(AssetSoftware(asset_id=aid, name=f"p{i}", source=f"sbom:seed{i}"))
        db.commit()
        _race_cap(db.get_bind(), aid)


@pytest.mark.skipif(not os.environ.get("VG_TEST_PG_URL"), reason="needs a PostgreSQL server (VG_TEST_PG_URL)")
def test_sbom_cap_race_on_postgres():
    import uuid
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session
    import api.asset_models  # noqa: F401
    import api.connector_models  # noqa: F401
    from api.database import Base
    from api.routes import asset_import as mod
    url = os.environ["VG_TEST_PG_URL"]
    schema = "vg_t_" + uuid.uuid4().hex[:12]
    root = create_engine(url)
    eng, created = None, False
    try:
        with root.begin() as c:
            c.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        eng = create_engine(url, connect_args={"options": f"-csearch_path={schema}"}, pool_size=8)
        Base.metadata.create_all(bind=eng)
        with Session(bind=eng) as s:
            s.add(Asset(id="pg1", dedup_key="host:pg1", hostname="pg1"))
            s.commit()
            for i in range(mod.MAX_SBOMS_PER_ASSET - 1):
                s.add(AssetSoftware(asset_id="pg1", name=f"p{i}", source=f"sbom:seed{i}"))
            s.commit()
        _race_cap(eng, "pg1")
    finally:
        if eng is not None:
            eng.dispose()
        try:
            if created:
                with root.begin() as c:
                    c.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        finally:
            root.dispose()


def test_a_lost_sqlite_lock_race_is_409_not_500(monkeypatch):
    from sqlalchemy.exc import OperationalError
    from api.routes import asset_import as mod
    admin, _ = client_as("ADMIN")

    def locked(*a, **k):
        raise OperationalError("UPDATE assets", {}, Exception("database is locked"))
    monkeypatch.setattr(mod, "_apply_sbom", locked)
    with fresh_db() as db, api_on(db):
        aid = _asset(db)
        r = _post(admin, aid, _with_main("app"), dry_run=False)
        assert r.status_code == 409 and "thử lại" in r.json()["detail"]
