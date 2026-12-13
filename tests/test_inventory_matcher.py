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


def test_rematch_route_is_admin_only_and_audited(monkeypatch, caplog):
    import logging
    from tests._inventory import client_as
    monkeypatch.setattr(matcher, "run_matcher", lambda bind, ids=None, kb=None: {
        "assets": 3, "matched": 2, "closed": 1, "possible": 0, "unparseable": 0, "capped": 0, "kb": "t"})
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    assert client_as("ANALYST")[0].post("/api/assets/rematch").status_code == 403
    assert client_as("VIEWER")[0].post("/api/assets/rematch").status_code == 403
    r = client_as("ADMIN")[0].post("/api/assets/rematch")
    assert r.status_code == 200 and r.json()["matched"] == 2
    assert any(rec.getMessage().startswith("asset.rematch ") for rec in caplog.records)
