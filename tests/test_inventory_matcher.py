"""Software matcher: KB v2 ranges (exact), KB v1 advisories (probable), upgrades close the matcher's own report,
other reporters keep the row open, name-only rows are never written, bounded fan-out."""
import json

import pytest

from api.asset_models import Asset, AssetSoftware, AssetVuln
from scanner.assets.service import replace_software, upsert_asset, upsert_vuln
from scanner.inventory import matcher
from scanner.knowledge import reader
from tests._inventory import fresh_db, make_kb

DEB12 = "Debian:12"


def _r(adv, cve, eco, pkg, intro="0", fixed=None, last=None, rtype="ECOSYSTEM", versions=None):
    return {"adv_id": adv, "cve": cve, "ecosystem": eco, "package": pkg, "range_type": rtype, "introduced": intro,
            "fixed": fixed, "last_affected": last, "versions_json": json.dumps(versions) if versions else None}


def _asset(db, host="h1"):
    return upsert_asset(db, {"hostname": host}, "wazuh")


def _sw(db, a, items):
    replace_software(db, a, items, "wazuh")
    db.commit()


def _deb(name, ver, rel="12", upstream=None):
    q = f"?distro=debian-{rel}" + (f"&upstream={upstream}" if upstream else "")
    return {"name": name, "version": ver, "purl": f"pkg:deb/debian/{name}@{ver}{q}"}


def _run(db, kb_path, ids=None):
    reader.reset_thread_cache()
    kb = reader.get_reader(kb_path)
    return matcher.match_assets(db, ids or [a.id for a in db.query(Asset).all()], kb)


def test_exact_match_by_range_and_upgrade_closes(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("DEBIAN-CVE-2024-1111", "CVE-2024-1111", DEB12, "openssl", fixed="3.0.11-1~deb12u2")],
                 advisories=[{"id": "x", "cve": "CVE-2024-1111", "severity": "HIGH", "ecosystem": "debian", "package": "openssl"}])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [_deb("openssl", "3.0.11-1~deb12u1")])
        st = _run(db, kb)
        v = db.query(AssetVuln).one()
        assert st["matched"] == 1 and v.cve == "CVE-2024-1111" and v.status == "OPEN"
        assert (v.match_method, v.confidence, v.source) == ("purl_range", "exact", "vg_match")
        assert v.evidence["installed"] == "3.0.11-1~deb12u1" and v.evidence["fixed"] == "3.0.11-1~deb12u2"
        assert v.severity == "high" and v.cvss_score == 7.5 and set(v.reporters) == {"vg_match"}
        _sw(db, a, [_deb("openssl", "3.0.11-1~deb12u2")])                 # upgraded
        st = _run(db, kb)
        db.expire_all()
        assert st["closed"] == 1 and db.query(AssetVuln).one().status == "CLOSED"


def test_other_release_and_other_reporter(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-2222", "Debian:11", "curl", fixed="7.74.0-1.3+deb11u9")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [_deb("curl", "7.74.0-1", rel="12")])                  # host is Debian 12: the 11 advisory is not applied
        assert _run(db, kb)["matched"] == 0 and db.query(AssetVuln).count() == 0
    kb2 = make_kb(tmp_path / "b", ranges=[_r("A", "CVE-2024-3333", DEB12, "curl", fixed="8.0.0")])
    with fresh_db() as db:
        a = _asset(db)
        upsert_vuln(db, a, "CVE-2024-3333", 9.0, "t", "tenable_io")
        _sw(db, a, [_deb("curl", "7.9")])
        _run(db, kb2)
        v = db.query(AssetVuln).one()
        assert set(v.reporters) == {"tenable_io", "vg_match"} and v.cvss_score == 9.0     # scanner CVSS kept
        _sw(db, a, [_deb("curl", "8.0.0")])
        _run(db, kb2)
        db.expire_all()
        v = db.query(AssetVuln).one()
        assert v.status == "OPEN" and v.reporters["vg_match"]["status"] == "CLOSED"       # Tenable still reports it


def test_source_package_is_tried_first(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-4444", DEB12, "openssl", fixed="3.0.12-1")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [_deb("libssl3", "3.0.11-1", upstream="openssl")])      # binary package, advisory keyed by source
        assert _run(db, kb)["matched"] == 1
        assert db.query(AssetVuln).one().evidence["package"] == "openssl"


def test_versions_list_last_affected_and_unparseable(tmp_path):
    kb = make_kb(tmp_path, ranges=[
        _r("A", "CVE-2024-5001", "PyPI", "pillow", intro=None, rtype="VERSIONS", versions=["9.0.0", "9.1.0"]),
        _r("B", "CVE-2024-5002", "npm", "lodash", intro="0", last="4.17.20", rtype="SEMVER"),
        _r("C", "CVE-2024-5003", "PyPI", "weird", intro="0", fixed="not a version!"),
    ])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [{"name": "Pillow", "version": "9.1.0", "purl": "pkg:pypi/Pillow@9.1.0"},
                    {"name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"},
                    {"name": "lodash2", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
                    {"name": "weird", "version": "1.0", "purl": "pkg:pypi/weird@1.0"}])
        st = _run(db, kb)
        assert sorted(v.cve for v in db.query(AssetVuln)) == ["CVE-2024-5001", "CVE-2024-5002"]
        assert st["unparseable"] == 1


def test_name_only_rows_are_possible_not_written(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-6001", "PyPI", "requests", fixed="3.0")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [{"name": "requests"}, {"name": "requests", "version": "2.0"},
                    {"name": "r2", "purl": "pkg:pypi/requests"}])
        st = _run(db, kb)
        assert st["possible"] == 3 and db.query(AssetVuln).count() == 0


def test_v1_kb_gives_probable(tmp_path):
    kb = make_kb(tmp_path, advisories=[{"id": "GHSA-1::pypi/django", "cve": "CVE-2024-7001", "ecosystem": "pypi",
                                        "package": "django", "introduced": "3.2", "fixed": "3.2.20", "severity": "MODERATE"},
                                       {"id": "d::debian/openssl", "cve": "CVE-2024-7002", "ecosystem": "debian",
                                        "package": "openssl", "introduced": "0", "fixed": "9"}])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [{"name": "Django", "version": "3.2.5", "purl": "pkg:pypi/Django@3.2.5"}, _deb("openssl", "1.0")])
        _run(db, kb)
        v = db.query(AssetVuln).one()                                          # the distro advisory has no release: skipped
        assert (v.cve, v.confidence, v.match_method) == ("CVE-2024-7001", "probable", "advisory_fixed")


def test_ghsa_without_cve_and_no_id_skipped(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("GHSA-cfgh-2345-wxrv", None, "npm", "left-pad", fixed="2.0.0", rtype="SEMVER"),
                                   _r("PYSEC-2024-1", None, "npm", "left-pad", fixed="2.0.0", rtype="SEMVER")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [{"name": "left-pad", "version": "1.0.0", "purl": "pkg:npm/left-pad@1.0.0"}])
        _run(db, kb)
        assert [v.cve for v in db.query(AssetVuln)] == ["GHSA-cfgh-2345-wxrv"]


def test_fanout_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(matcher, "MAX_MATCHES_PER_ASSET", 5)
    kb = make_kb(tmp_path, ranges=[_r(f"A{i}", f"CVE-2024-{9000 + i}", "npm", "big", fixed="2.0.0", rtype="SEMVER")
                                   for i in range(30)])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [{"name": "big", "version": "1.0.0", "purl": "pkg:npm/big@1.0.0"}])
        st = _run(db, kb)
        assert db.query(AssetVuln).count() == 5 and st["capped"] == 25


def test_no_kb_means_nothing_is_closed(tmp_path):
    with fresh_db() as db:
        a = _asset(db)
        v = upsert_vuln(db, a, "CVE-2024-1234", 7.0, "t", "vg_match")
        db.commit()
        reader.reset_thread_cache()
        st = matcher.match_assets(db, [a.id], reader.get_reader(str(tmp_path / "missing.sqlite")))
        assert st["kb"] == "unavailable" and db.query(AssetVuln).one().status == "OPEN"


def test_run_matcher_batches_and_kb_swap(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-8001", "npm", "x", fixed="2.0.0", rtype="SEMVER")])
    with fresh_db() as db:
        ids = []
        for i in range(120):
            a = _asset(db, f"h{i}")
            replace_software(db, a, [{"name": "x", "version": "1.0.0", "purl": "pkg:npm/x@1.0.0"}], "wazuh")
            ids.append(a.id)
        db.commit()
        reader.reset_thread_cache()
        res = matcher.run_matcher(db.get_bind(), None, reader.get_reader(kb))
        assert res["assets"] == 120 and res["matched"] == 120 and db.query(AssetVuln).count() == 120
        # the KB file is swapped (updater): the cached reader notices and the old findings close
        make_kb(tmp_path / "new", ranges=[_r("A", "CVE-2024-8001", "npm", "x", fixed="0.5.0", rtype="SEMVER")])
        import os
        os.replace(str(tmp_path / "new" / "kb.sqlite"), kb)
        r2 = matcher.run_matcher(db.get_bind(), None, reader.get_reader(kb))
        db.expire_all()
        assert r2["closed"] == 120 and db.query(AssetVuln).filter(AssetVuln.status == "OPEN").count() == 0


def test_sync_runs_the_matcher_only_for_changed_software(tmp_path, monkeypatch):
    from scanner.connectors.base import NormAsset, NormSoftware
    from scanner.knowledge import store
    from tests._inventory import FakeConnector, run_sync_with
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-9100", DEB12, "openssl", fixed="3.0.12-1")])
    monkeypatch.setattr(store, "kb_path", lambda: kb)
    reader.reset_thread_cache()
    asset = lambda ver: NormAsset(hostname="sw-host", software=[NormSoftware(                       # noqa: E731
        name="openssl", version=ver, purl=f"pkg:deb/debian/openssl@{ver}?distro=debian-12")])
    with fresh_db() as db:
        cfg = run_sync_with(db, "WAZUH", FakeConnector(assets=[asset("3.0.11-1")]), monkeypatch)
        assert db.query(AssetVuln).one().status == "OPEN" and cfg.last_sync_stats["sw_matched"] == 1
        assert "software matcher" in cfg.last_sync_message
        cfg = run_sync_with(db, "WAZUH", FakeConnector(assets=[asset("3.0.11-1")]), monkeypatch)
        assert not cfg.last_sync_stats.get("sw_matched")                                           # unchanged: not re-run
        cfg = run_sync_with(db, "WAZUH", FakeConnector(assets=[asset("3.0.12-1")]), monkeypatch)
        db.expire_all()
        assert cfg.last_sync_stats["sw_closed"] == 1 and db.query(AssetVuln).one().status == "CLOSED"


def test_rematch_route_is_admin_only_and_starts_a_background_job(monkeypatch, caplog):
    import logging
    from scanner.assets import jobs
    from tests._inventory import client_as
    started = []

    def fake_start(name, fn, *a, **k):                    # the TestClient loop dies with each request: run inline
        started.append(name)
        if len(started) == 1:
            monkeypatch.setattr(matcher, "run_matcher", lambda bind, ids=None, kb=None: {
                "assets": 3, "matched": 2, "closed": 1, "kb": "t"})
            fn()
            return True
        return False
    monkeypatch.setattr(jobs, "start", fake_start)
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    assert client_as("ANALYST")[0].post("/api/assets/rematch").status_code == 403
    assert client_as("VIEWER")[0].post("/api/assets/rematch").status_code == 403
    c = client_as("ADMIN")[0]
    r = c.post("/api/assets/rematch")
    assert r.status_code == 202 and r.json()["started"] is True and started == ["rematch"]
    assert c.post("/api/assets/rematch").json()["started"] is False
    msgs = [rec.getMessage() for rec in caplog.records]
    assert any(m.startswith("asset.rematch ") and "started" in m for m in msgs)
    assert any(m.startswith("asset.rematch ") and "already_running" in m for m in msgs)


def test_jobs_are_single_flight_and_survive_errors():
    import asyncio
    import threading
    from scanner.assets import jobs

    async def go():
        gate = threading.Event()
        assert jobs.start("t1", lambda: (gate.wait(5), "done")[1]) is True
        assert jobs.start("t1", lambda: "second") is False and jobs.is_running("t1")
        gate.set()
        for _ in range(100):
            if not jobs.is_running("t1"):
                break
            await asyncio.sleep(0.02)
        assert jobs.status("t1")["result"] == "done" and not jobs.status("t1")["running"]
        assert jobs.start("t1", lambda: 1 / 0) is True                 # a failed job can be started again later
        for _ in range(100):
            if not jobs.is_running("t1"):
                break
            await asyncio.sleep(0.02)
        assert jobs.status("t1")["error"] == "ZeroDivisionError"
    asyncio.new_event_loop().run_until_complete(go())


# ── review fixes (real OSV distro records) ──
from tests._inventory import load_fixture                      # noqa: E402
from scanner.knowledge import build as kb_build                  # noqa: E402
from scanner.knowledge.store import bulk_insert_ranges, init_db, set_meta  # noqa: E402

REAL = {r["id"]: r for r in load_fixture("osv_distro_real.json")}


def _kb_from_records(tmp_path, ids, ecosystems=None):
    rows = []
    for i in ids:
        rows += kb_build.parse_osv_ranges(REAL[i])
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = str(tmp_path / "kb.sqlite")
    init_db(p)
    bulk_insert_ranges(p, rows)
    eco = ecosystems if ecosystems is not None else {}
    if ecosystems is None:
        for r in rows:
            b = r["ecosystem"].split(":")[0]
            eco[b] = eco.get(b, 0) + 1
    set_meta(p, version="2026.12.02", schema_version=2, ecosystems=eco)
    return p


def test_real_debian_record_produces_a_finding(tmp_path):
    kb = _kb_from_records(tmp_path, ["DEBIAN-CVE-2023-0286"])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [_deb("openssl", "3.0.7-1")])
        assert _run(db, kb)["matched"] == 1
        v = db.query(AssetVuln).one()
        assert v.cve == "CVE-2023-0286" and v.evidence["fixed"] == "3.0.8-1" and v.confidence == "exact"


def test_dsa_with_several_cves_gives_one_finding_per_cve(tmp_path):
    kb = _kb_from_records(tmp_path, ["DSA-5343-1"])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [_deb("openssl", "1.1.1n-0+deb11u3", rel="11")])
        _run(db, kb)
        assert sorted(v.cve for v in db.query(AssetVuln)) == [
            "CVE-2022-2097", "CVE-2022-4304", "CVE-2022-4450", "CVE-2023-0215", "CVE-2023-0286"]
        _sw(db, a, [_deb("openssl", "1.1.1n-0+deb11u4", rel="11")])
        _run(db, kb)
        db.expire_all()
        assert {v.status for v in db.query(AssetVuln)} == {"CLOSED"}


def test_real_alma_record_with_epoch_in_version_and_in_purl_qualifier(tmp_path):
    kb = _kb_from_records(tmp_path, ["ALSA-2023:0946"])
    with fresh_db() as db:
        a = _asset(db)
        # OSV fixed = 1:3.0.1-47.el9_1. Trivy/CycloneDX style input: the epoch is only a qualifier
        _sw(db, a, [{"name": "openssl-libs", "version": "3.0.1-47.el9_1",
                     "purl": "pkg:rpm/almalinux/openssl-libs@3.0.1-47.el9_1?distro=almalinux-9&epoch=1"}])
        assert _run(db, kb)["matched"] == 0                                    # fixed: must not be reported forever
        _sw(db, a, [{"name": "openssl-libs", "version": "3.0.1-46.el9_0",
                     "purl": "pkg:rpm/almalinux/openssl-libs@3.0.1-46.el9_0?distro=almalinux-9&epoch=1"}])
        assert _run(db, kb)["matched"] == 8                                    # still vulnerable
        _sw(db, a, [{"name": "openssl-libs", "version": "1:3.0.1-47.el9_1",
                     "purl": "pkg:rpm/almalinux/openssl-libs@1:3.0.1-47.el9_1?distro=almalinux-9"}])
        _run(db, kb)
        db.expire_all()
        assert {v.status for v in db.query(AssetVuln)} == {"CLOSED"}


def test_real_alpine_record(tmp_path):
    kb = _kb_from_records(tmp_path, ["ALPINE-CVE-2023-0286"])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [{"name": "openssl", "version": "1.1.1s-r0", "purl": "pkg:apk/alpine/openssl@1.1.1s-r0?distro=alpine-3.14"}])
        assert _run(db, kb)["matched"] == 1


def test_kb_without_the_ecosystem_leaves_findings_open(tmp_path):
    full = _kb_from_records(tmp_path / "a", ["DEBIAN-CVE-2023-0286"])
    lang_only = make_kb(tmp_path / "b", ranges=[_r("A", "CVE-2024-1", "npm", "x", fixed="2.0.0", rtype="SEMVER")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [_deb("openssl", "3.0.7-1")])
        _run(db, full)
        assert db.query(AssetVuln).one().status == "OPEN"
        st = _run(db, lang_only)                                               # the new KB has no Debian rows
        db.expire_all()
        assert db.query(AssetVuln).one().status == "OPEN" and st["kept"] == 1
        _sw(db, a, [])                                                         # the package is gone: closing is right
        _run(db, lang_only)
        db.expire_all()
        assert db.query(AssetVuln).one().status == "CLOSED"


@pytest.mark.parametrize("why", ["unparseable", "capped", "truncated"])
def test_incomplete_evaluation_never_closes(tmp_path, monkeypatch, why):
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-2001", "npm", "x", fixed="2.0.0", rtype="SEMVER"),
                                   _r("B", "CVE-2024-2002", "npm", "y", fixed="2.0.0", rtype="SEMVER")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [{"name": "x", "version": "1.0.0", "purl": "pkg:npm/x@1.0.0"}])
        _run(db, kb)
        assert db.query(AssetVuln).one().status == "OPEN"
        if why == "unparseable":                          # a new unparseable range for another package of the asset
            extra = make_kb(tmp_path / "e", ranges=[_r("B", "CVE-2024-2002", "npm", "y", fixed="???", rtype="SEMVER")])
            _sw(db, a, [{"name": "y", "version": "1.0.0", "purl": "pkg:npm/y@1.0.0"}])
            _run(db, extra)
        elif why == "capped":
            monkeypatch.setattr(matcher, "MAX_MATCHES_PER_ASSET", 0)
            _run(db, kb)
        else:
            monkeypatch.setattr(reader.KBReader, "MAX_ROWS", 1)
            _run(db, kb)
        db.expire_all()
        assert db.query(AssetVuln).filter_by(cve="CVE-2024-2001").one().status == "OPEN"


def test_matcher_does_not_rewrite_scanner_fields(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-3001", "npm", "x", fixed="2.0.0", rtype="SEMVER")],
                 advisories=[{"id": "z", "cve": "CVE-2024-3001", "severity": "LOW", "ecosystem": "npm", "package": "x"}])
    with fresh_db() as db:
        a = _asset(db)
        upsert_vuln(db, a, "CVE-2024-3001", 9.1, "Scanner title", "tenable_io", "critical", external_id="TENABLE-1")
        db.commit()
        _sw(db, a, [{"name": "x", "version": "1.0.0", "purl": "pkg:npm/x@1.0.0"}])
        _run(db, kb)
        _run(db, kb)
        v = db.query(AssetVuln).one()
        assert (v.title, v.severity, v.external_id, v.source, v.cvss_score) == \
            ("Scanner title", "critical", "TENABLE-1", "tenable_io", 9.1)
        assert v.reporters["vg_match"]["external_id"] == "A"                    # kept per reporter


def test_badge_fields_only_while_the_matcher_report_is_open(tmp_path):
    from api.routes.assets import _asset_out
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-4001", "npm", "x", fixed="2.0.0", rtype="SEMVER")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [{"name": "x", "version": "1.0.0", "purl": "pkg:npm/x@1.0.0"}])
        _run(db, kb)
        assert _asset_out(a, detail=True)["vulns"][0]["match_method"] == "purl_range"
        _sw(db, a, [{"name": "x", "version": "2.0.0", "purl": "pkg:npm/x@2.0.0"}])
        _run(db, kb)
        db.expire_all()
        assert _asset_out(db.get(Asset, a.id), detail=True)["vulns"][0]["match_method"] is None


def test_source_keyed_distros_do_not_fall_back_to_the_binary_name(tmp_path):
    kb = make_kb(tmp_path, ranges=[_r("A", "CVE-2024-5001", DEB12, "libssl3", fixed="9.0"),
                                   _r("B", "CVE-2024-5002", DEB12, "openssl", fixed="9.0")])
    with fresh_db() as db:
        a = _asset(db)
        _sw(db, a, [_deb("libssl3", "3.0.1", upstream="openssl")])
        _run(db, kb)
        assert [v.cve for v in db.query(AssetVuln)] == ["CVE-2024-5002"]


def test_ghsa_id_info_uses_the_indexed_column(tmp_path):
    kb = make_kb(tmp_path, advisories=[{"id": "g", "ghsa": "GHSA-cfgh-2345-wxrv", "cve": None, "severity": "HIGH",
                                        "ecosystem": "npm", "package": "x"}])
    reader.reset_thread_cache()
    r = reader.get_reader(kb)
    assert r.cve_info("GHSA-cfgh-2345-wxrv")["severity"] == "HIGH" and r.cve_info("CVE-2024-1") == {}
    assert any("ix_adv_ghsa" in str(x[1]) for x in r.conn.execute("PRAGMA index_list(advisory)").fetchall())
