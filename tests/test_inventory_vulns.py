"""AssetVuln write path: validation, close rules, status-aware scoring, sync of NormVuln."""
import pytest

from api.asset_models import Asset, AssetAlert, AssetVuln
from scanner.assets.scoring import band
from scanner.assets.service import (backfill_vuln_reporters, close_report, recompute_asset_risk, upsert_asset,
                                    upsert_vuln, valid_vuln_id)
from scanner.connectors.base import NormVuln, norm_status
from tests._inventory import FakeConnector, fresh_db, run_sync_with

KEV = "CVE-2021-44228"      # seeded as KEV in conftest
OTHER = "CVE-2020-0001"


def _asset(db, host="h1", **kw):
    a = upsert_asset(db, {"hostname": host, **kw}, "test")
    db.commit()
    return a


def test_upsert_creates_updates_and_reopens():
    with fresh_db() as db:
        a = _asset(db)
        v = upsert_vuln(db, a, "cve-2021-44228", 9.8, "t", "qualys_vmdr", "Critical", external_id="QID-1")
        assert v.cve == KEV and v.status == "OPEN" and v.severity == "critical" and v.kev
        assert v.first_seen and v.last_seen and v.external_id == "QID-1"
        upsert_vuln(db, a, KEV, 9.8, "t", "qualys_vmdr", status="Fixed")
        assert v.status == "CLOSED" and v.closed_at is not None
        upsert_vuln(db, a, KEV, 9.8, "t", "qualys_vmdr", status="active")
        assert v.status == "OPEN" and v.closed_at is None
        assert db.query(AssetVuln).count() == 1


def test_close_by_other_source_is_ignored_and_reporters_are_independent():
    with fresh_db() as db:
        a = _asset(db)
        upsert_vuln(db, a, KEV, 9.8, "t", "tenable_io")
        assert upsert_vuln(db, a, KEV, 9.8, "t", "qualys_vmdr", status="CLOSED") is None   # never reported it
        assert db.query(AssetVuln).one().status == "OPEN"
        upsert_vuln(db, a, KEV, 9.8, "t", "qualys_vmdr", status="OPEN")
        v = db.query(AssetVuln).one()
        assert v.source == "qualys_vmdr" and set(v.reporters) == {"tenable_io", "qualys_vmdr"}
        upsert_vuln(db, a, KEV, 9.8, "t", "qualys_vmdr", status="CLOSED")
        assert v.status == "OPEN" and v.closed_at is None and v.source == "tenable_io"   # Tenable still reports it
        upsert_vuln(db, a, KEV, 9.8, "t", "tenable_io", status="CLOSED")
        assert v.status == "CLOSED" and v.closed_at is not None
        upsert_vuln(db, a, KEV, 5.0, "t", "vg_match", status="OPEN")                    # reopened by the matcher
        assert v.status == "OPEN" and v.closed_at is None and v.cvss_score == 9.8   # scanner CVSS kept


def test_matcher_cvss_never_lowers_scanner_value():
    with fresh_db() as db:
        a = _asset(db)
        upsert_vuln(db, a, KEV, 9.8, "t", "tenable_io")
        upsert_vuln(db, a, KEV, 3.0, "t", "vg_match")
        assert db.query(AssetVuln).one().cvss_score == 9.8


def test_repeated_matcher_upserts_never_lower_scanner_cvss():
    with fresh_db() as db:
        a = _asset(db)
        upsert_vuln(db, a, KEV, 9.8, "t", "tenable_io")
        for _ in range(3):
            upsert_vuln(db, a, KEV, 3.0, "t", "vg_match")
            assert db.query(AssetVuln).one().cvss_score == 9.8
        # a matcher-only row still takes the matcher value, and a later scanner value replaces it
        upsert_vuln(db, a, OTHER, 3.0, "t", "vg_match")
        upsert_vuln(db, a, OTHER, 4.0, "t", "vg_match")
        assert db.query(AssetVuln).filter_by(cve=OTHER).one().cvss_score == 4.0
        upsert_vuln(db, a, OTHER, 7.0, "t", "qualys_vmdr")
        assert db.query(AssetVuln).filter_by(cve=OTHER).one().cvss_score == 7.0


def test_stale_session_cannot_leave_closed_row_with_open_reporters():
    with fresh_db() as db1:
        a1 = _asset(db1)
        upsert_vuln(db1, a1, KEV, 9.8, "t", "tenable_io")
        db1.commit()
        db2 = db1.session_factory()
        try:
            v1 = db1.query(AssetVuln).one()                      # session 1 holds the row loaded (stale below)
            assert v1.status == "OPEN"
            a2 = db2.query(Asset).one()
            upsert_vuln(db2, a2, KEV, 9.8, "t", "tenable_io", status="CLOSED")
            db2.commit()                                         # committed: reporters {tenable: CLOSED}, CLOSED
            upsert_vuln(db1, a1, KEV, 9.8, "t", "qualys_vmdr")   # stale view says OPEN / tenable OPEN
            db1.commit()
            db2.expire_all()
            v = db2.query(AssetVuln).one()
            assert v.status == "OPEN" and v.reporters["tenable_io"]["status"] == "CLOSED"
            assert v.reporters["qualys_vmdr"]["status"] == "OPEN"
            # and the other direction: stale close_report must not clobber a newer OPEN report
            stale = db1.query(AssetVuln).one()
            upsert_vuln(db2, db2.query(Asset).one(), KEV, 9.8, "t", "wazuh")
            db2.commit()
            assert close_report(db1, stale, "qualys_vmdr", "gone")
            db1.commit()
            db2.expire_all()
            assert db2.query(AssetVuln).one().status == "OPEN"       # wazuh still reports it
        finally:
            db2.close()


def _interleave(db1, fn):
    """Run `fn` once, right before db1 executes its compare-and-set UPDATE (i.e. after its read, before its write)."""
    from sqlalchemy import event
    eng, fired = db1.get_bind(), []

    def hook(conn, cursor, statement, params, context, executemany):
        if "rep_version" in statement and statement.lstrip().upper().startswith("UPDATE") and not fired:
            fired.append(1)
            fn()
    event.listen(eng, "before_cursor_execute", hook)
    return lambda: (event.remove(eng, "before_cursor_execute", hook), fired)[1]


def test_commit_between_read_and_write_is_not_lost_upsert():
    with fresh_db() as db1:
        a1 = _asset(db1)
        upsert_vuln(db1, a1, KEV, 9.8, "t", "tenable_io")
        db1.commit()
        db2 = db1.session_factory()

        def other():
            upsert_vuln(db2, db2.query(Asset).one(), KEV, 9.8, "t", "tenable_io", status="CLOSED")
            db2.commit()
        done = _interleave(db1, other)
        try:
            upsert_vuln(db1, a1, KEV, 9.8, "t", "qualys_vmdr")
            db1.commit()
            assert done()                                         # the interleaving really happened
            db2.expire_all()
            v = db2.query(AssetVuln).one()
            assert v.reporters["tenable_io"]["status"] == "CLOSED"   # the other commit survived
            assert v.reporters["qualys_vmdr"]["status"] == "OPEN" and v.status == "OPEN" and v.closed_at is None
        finally:
            db2.close()


def test_commit_between_read_and_write_is_not_lost_close_report():
    with fresh_db() as db1:
        a1 = _asset(db1)
        upsert_vuln(db1, a1, KEV, 9.8, "t", "tenable_io")
        v1 = upsert_vuln(db1, a1, KEV, 9.8, "t", "qualys_vmdr")
        db1.commit()
        db2 = db1.session_factory()

        def other():
            upsert_vuln(db2, db2.query(Asset).one(), KEV, 9.8, "t", "wazuh")
            upsert_vuln(db2, db2.query(Asset).one(), KEV, 9.8, "t", "tenable_io", status="CLOSED")
            db2.commit()
        done = _interleave(db1, other)
        try:
            assert close_report(db1, v1, "qualys_vmdr", "gone")
            db1.commit()
            assert done()
            db2.expire_all()
            v = db2.query(AssetVuln).one()
            assert {k: x["status"] for k, x in v.reporters.items()} == \
                {"tenable_io": "CLOSED", "qualys_vmdr": "CLOSED", "wazuh": "OPEN"}
            assert v.status == "OPEN" and v.closed_at is None
        finally:
            db2.close()


def test_corrupt_map_without_open_entry_is_rebuilt_from_owner():
    for bad in ({"a": {"status": 5}}, {"a": {"status": "closed"}}, {"a": {}}):
        with fresh_db() as db:
            a = _asset(db)
            v = upsert_vuln(db, a, KEV, 9.8, "t", "tenable_io")
            v.reporters = bad
            db.commit()
            v = upsert_vuln(db, a, KEV, 9.8, "t", "tenable_io", status="CLOSED")   # owner can still close it
            assert v is not None and v.status == "CLOSED"
    with fresh_db() as db:
        a = _asset(db)
        v = upsert_vuln(db, a, KEV, 9.8, "t", "tenable_io")
        v.reporters = {"tenable_io": {"status": "open"}}                      # lowercase counts as OPEN
        db.commit()
        assert close_report(db, v, "tenable_io") and v.status == "CLOSED"


def test_close_report_on_not_backfilled_row_and_null_source():
    with fresh_db() as db:
        a = _asset(db)
        v = upsert_vuln(db, a, KEV, 9.8, "t", "tenable_io")
        v.reporters = None
        db.commit()
        assert close_report(db, v, "tenable_io") and v.status == "CLOSED"
        v2 = upsert_vuln(db, a, OTHER, 5.0, "t", "tenable_io")
        v2.reporters, v2.source = None, None                      # legacy row with no owner
        db.commit()
        assert upsert_vuln(db, a, OTHER, 5.0, "t", "tenable_io", status="CLOSED") is None   # "unknown" owns it
        assert v2.status == "OPEN"
        assert upsert_vuln(db, a, OTHER, 5.0, "t", "qualys_vmdr").status == "OPEN"           # still reportable


def test_close_report_and_reporter_cap():
    with fresh_db() as db:
        a = _asset(db)
        v = upsert_vuln(db, a, KEV, 9.8, "t", "s0")
        v = upsert_vuln(db, a, KEV, 9.8, "t", "vg_match")
        assert close_report(db, v, "vg_match", "gone") and v.status == "OPEN"
        assert not close_report(db, v, "vg_match") and not close_report(db, v, "nobody")
        assert close_report(db, v, "s0") and v.status == "CLOSED" and v.closed_at is not None
        for i in range(1, 26):
            upsert_vuln(db, a, KEV, 9.8, "t", f"s{i}")
        assert len(v.reporters) == 20 and v.status == "OPEN"
        assert v.reporters["s25"]["status"] == "OPEN" and v.source == "s25"


@pytest.mark.parametrize("bad", [None, [], "x", {"a": 1}, {"a": "b"}])
def test_corrupt_reporters_are_treated_as_empty(bad):
    with fresh_db() as db:
        a = _asset(db)
        v = upsert_vuln(db, a, KEV, 9.8, "t", "tenable_io")
        v.reporters = bad
        db.commit()
        v = upsert_vuln(db, a, KEV, 9.8, "t", "tenable_io")
        assert v.status == "OPEN" and set(v.reporters) >= {"tenable_io"}


def test_backfill_reporters_from_p0_rows():
    from sqlalchemy import text
    with fresh_db() as db:
        eng = db.get_bind()
        a = _asset(db)
        v1 = upsert_vuln(db, a, KEV, 9.8, "t", "qualys_vmdr")
        v2 = upsert_vuln(db, a, OTHER, 5.0, "t", "tenable_io")
        upsert_vuln(db, a, OTHER, 5.0, "t", "tenable_io", status="CLOSED")
        v1.reporters = None
        v2.reporters = None
        db.commit()
        with eng.connect() as c:
            c.execute(text("CREATE TABLE IF NOT EXISTS pentest_schema_migrations (name VARCHAR(100) PRIMARY KEY)"))
            c.execute(text("INSERT INTO pentest_schema_migrations VALUES ('inventory_vuln_reporters_pending')"))
            c.commit()
        assert backfill_vuln_reporters(eng) == 2
        assert backfill_vuln_reporters(eng) == 0                      # mark removed: second boot is a no-op
        db.expire_all()
        r1 = db.query(AssetVuln).filter_by(cve=KEV).one()
        r2 = db.query(AssetVuln).filter_by(cve=OTHER).one()
        assert r1.reporters["qualys_vmdr"]["status"] == "OPEN"
        assert r2.reporters["tenable_io"]["status"] == "CLOSED"


@pytest.mark.parametrize("bad", ["CVE-2021-44228<script>", "СVE-2021-44228", "", None,
                                 "QID-" + "9" * 60, "FOO-1", "CVE-21-1", "javascript:alert(1)"])
def test_invalid_ids_rejected(bad):
    with fresh_db() as db:
        a = _asset(db)
        with pytest.raises(ValueError):
            upsert_vuln(db, a, bad, 5.0, "t", "x")
        assert db.query(AssetVuln).count() == 0


def test_ghsa_ids_are_accepted_and_canonicalised():
    assert valid_vuln_id("GHSA-CFGH-2345-WXRV") == "GHSA-cfgh-2345-wxrv"
    for bad in ("GHSA-abcd-2345", "GHSA-aaaa-bbbb-cccc", "GHSA-cfgh-2345-wxrv-1", "ghsa_abcd_2345_wxyz"):
        assert valid_vuln_id(bad) is None


@pytest.mark.parametrize("ok", ["QID-100001", "TENABLE-156032", "OPENVAS-1.3.6.1.4.1.25623.1.0.1"])
def test_vendor_ids_accepted(ok):
    assert valid_vuln_id(ok) == ok


def test_cvss_title_severity_are_normalised():
    with fresh_db() as db:
        a = _asset(db)
        for i, bad in enumerate(["NaN", "1e309", "abc", None]):
            v = upsert_vuln(db, a, f"CVE-2021-{1000 + i}", bad, "x" * 10000, "t", "weird")
            assert v.cvss_score is None and len(v.title) == 500 and v.severity is None
        assert upsert_vuln(db, a, "CVE-2021-2000", -5, "t", "t").cvss_score == 0.0
        assert upsert_vuln(db, a, "CVE-2021-2001", 55, "t", "t").cvss_score == 10.0


def test_status_normalisation():
    assert norm_status("fixed ") == "CLOSED" and norm_status("Active") == "OPEN" and norm_status(None) == "OPEN"
    assert norm_status("OBSOLETE", ("obsolete",)) == "CLOSED"


def test_vendor_id_gets_no_epss_kev():
    with fresh_db() as db:
        a = _asset(db)
        v = upsert_vuln(db, a, "QID-42", 5.0, "t", "qualys_vmdr")
        assert v.epss is None and not v.kev


def test_recompute_counts_only_open_vulns():
    with fresh_db() as db:
        a = _asset(db, criticality="HIGH", exposure="INTERNET")
        upsert_vuln(db, a, KEV, 10.0, "kev", "qualys_vmdr", status="CLOSED")
        upsert_vuln(db, a, OTHER, 5.0, "other", "qualys_vmdr")
        recompute_asset_risk(db, a)
        f = a.risk_factors
        assert f["open_vuln_count"] == 1 and f["closed_vuln_count"] == 1 and f["top_cve"] == OTHER
        open_only = a.risk_score
        closed = [v for v in a.vulns if v.status == "CLOSED"][0]
        assert closed.risk_score == 0
        upsert_vuln(db, a, OTHER, 5.0, "other", "qualys_vmdr", status="CLOSED")
        recompute_asset_risk(db, a)
        assert a.risk_score == 0 and band(a.risk_score) == "INFO" and a.risk_score < open_only


@pytest.mark.parametrize("status", ["Fixed", "CLOSED", "dismissed", "False_Positive", "Resolved"])
def test_closed_alert_statuses_do_not_count(status):
    with fresh_db() as db:
        a = _asset(db)
        db.add(AssetAlert(asset_id=a.id, title="x", status=status))
        db.add(AssetAlert(asset_id=a.id, title="y", status="open"))
        db.commit()
        recompute_asset_risk(db, a)
        assert a.active_alert_count == 1


def test_fetch_vulns_end_to_end(monkeypatch):
    vulns = [
        NormVuln(hostname="e1", vuln_id=KEV, cves=[KEV, OTHER], cvss=9.0, severity="critical", title="a",
                 external_id="p1"),
        NormVuln(ip="10.1.1.1", vuln_id="QID-7", status="CLOSED", title="b"),
        NormVuln(vuln_id="CVE-2021-1111"),                           # no host key
        NormVuln(hostname="e1", cves=["not-a-cve", "CVE-2021-3333"], cvss=4.0),
        NormVuln(hostname="e2", cves=[f"CVE-2021-{5000 + i}" for i in range(60)], cvss=3.0),
    ]
    with fresh_db() as db:
        cfg = run_sync_with(db, "QUALYS_VMDR", FakeConnector(vulns=vulns, emits_alerts=False), monkeypatch)
        st = cfg.last_sync_stats
        assert cfg.last_sync_status == "ok" and "vuln" in cfg.last_sync_message
        assert st["skipped_no_key"] == 1 and st["vulns_rejected"] == 1 and st["vulns_capped"] == 10
        e1 = db.query(Asset).filter(Asset.hostname == "e1").one()
        assert sorted(v.cve for v in e1.vulns) == sorted([KEV, OTHER, "CVE-2021-3333"])
        assert len(db.query(Asset).filter(Asset.hostname == "e2").one().vulns) == 50
        ip_asset = db.query(Asset).filter(Asset.ip == "10.1.1.1").one()
        assert ip_asset.risk_score == 0 and ip_asset.vulns[0].status == "CLOSED"
        assert e1.risk_score > 0


def test_m0014_applies_twice_on_a_pre_fix_table(tmp_path):
    """Legacy asset_vulns (no new columns, NULL/empty status) → migration adds columns once, normalises status."""
    from sqlalchemy import create_engine, text
    from api.pentest_migrations import m0014_asset_vuln_fields as m
    eng = create_engine(f"sqlite:///{tmp_path}/legacy.db")
    with eng.begin() as c:
        c.execute(text("CREATE TABLE asset_vulns (id VARCHAR PRIMARY KEY, asset_id VARCHAR, cve VARCHAR(50), "
                       "status VARCHAR(20))"))
        c.execute(text("INSERT INTO asset_vulns VALUES ('1','a','CVE-2021-1','')"))
        c.execute(text("INSERT INTO asset_vulns VALUES ('2','a','CVE-2021-2','CLOSED')"))

    def run():
        for ddl in m.DDL:
            try:
                with eng.begin() as c:
                    c.execute(text(ddl))
            except Exception as e:
                assert "duplicate column" in str(e).lower()
    run()
    run()
    with eng.connect() as c:
        cols = {r[1] for r in c.execute(text("PRAGMA table_info(asset_vulns)"))}
        assert {"external_id", "first_seen", "last_seen", "closed_at"} <= cols
        assert [r[0] for r in c.execute(text("SELECT status FROM asset_vulns ORDER BY id"))] == ["OPEN", "CLOSED"]


def test_finding_with_only_invalid_ids_does_not_create_an_asset(monkeypatch):
    with fresh_db() as db:
        cfg = run_sync_with(db, "QUALYS_VMDR", FakeConnector(
            vulns=[NormVuln(hostname="h-alljunk", cves=["junk", "<script>"], cvss=5.0)], emits_alerts=False),
            monkeypatch)
        assert db.query(Asset).count() == 0
        assert cfg.last_sync_stats["vulns_rejected"] == 2 and "2 ids rejected" in cfg.last_sync_message


def test_non_string_title_and_bool_cvss_and_future_timestamp():
    from datetime import datetime, timedelta
    with fresh_db() as db:
        a = _asset(db)
        v = upsert_vuln(db, a, "CVE-2021-5555", True, {"x": 1}, "t", seen_at=datetime.utcnow() + timedelta(days=9999))
        assert v.cvss_score is None and v.title == "{'x': 1}"
        assert v.first_seen <= datetime.utcnow() and v.last_seen <= datetime.utcnow()
        w = upsert_vuln(db, a, "CVE-2021-5556", 5, 123, "t")
        assert w.title == "123"


def test_m0014_uppercases_legacy_status(tmp_path):
    from sqlalchemy import create_engine, text
    from api.pentest_migrations import m0014_asset_vuln_fields as m
    eng = create_engine(f"sqlite:///{tmp_path}/l.db")
    with eng.begin() as c:
        c.execute(text("CREATE TABLE asset_vulns (id VARCHAR PRIMARY KEY, asset_id VARCHAR, cve VARCHAR(50), "
                       "status VARCHAR(20))"))
        c.execute(text("INSERT INTO asset_vulns VALUES ('1','a','CVE-2021-1','open'),('2','a','CVE-2021-2',' Closed ')"))
    for _ in range(2):
        for ddl in m.DDL:
            try:
                with eng.begin() as c:
                    c.execute(text(ddl))
            except Exception as e:
                assert "duplicate column" in str(e).lower()
    with eng.connect() as c:
        assert [r[0] for r in c.execute(text("SELECT status FROM asset_vulns ORDER BY id"))] == ["OPEN", "CLOSED"]
