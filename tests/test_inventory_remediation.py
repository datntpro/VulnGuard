"""Remediation basics on asset vulns: SLA due dates, assignee, workflow status, scoring exclusion (inventory P1-14)."""
from datetime import datetime, timedelta

import pytest

from api.asset_models import Asset, AssetVuln
from api.auth_models import UserRole
from api.database import SessionLocal
from scanner.assets import remediation as R
from scanner.assets.service import close_report, recompute_asset_risk, upsert_asset, upsert_vuln
from tests._authutil import bearer, login, make_user, new_client
from tests._inventory import fresh_db


def _asset(db, host="rm-1", ip="10.30.0.1", owner=None):
    a = upsert_asset(db, {"hostname": host, "ip": ip, "owner": owner}, "qualys_vmdr")
    db.commit()
    return a


def _vuln(db, a, cve="CVE-2024-5001", sev="high", cvss=7.5, source="qualys_vmdr", status="OPEN"):
    v = upsert_vuln(db, a, cve, cvss, "t", source, severity=sev, status=status)
    db.commit()
    return v


# ── due dates (D6) ──
@pytest.mark.parametrize("sev,days", [("critical", 15), ("high", 30), ("medium", 90), ("low", 180)])
def test_due_date_per_severity(sev, days):
    with fresh_db() as db:
        a = _asset(db)
        v = _vuln(db, a, sev=sev, cvss=None)
        assert v.due_at == v.first_seen + timedelta(days=days)


def test_info_has_no_due_date_and_cvss_band_is_the_fallback():
    with fresh_db() as db:
        a = _asset(db)
        v = _vuln(db, a, "CVE-2024-5002", sev="info", cvss=None)
        assert v.due_at is None
        w = upsert_vuln(db, a, "CVE-2024-5003", 9.5, "t", "qualys_vmdr")           # no severity: CVSS band critical
        assert w.due_at == w.first_seen + timedelta(days=15)


def test_kev_is_due_in_seven_days(monkeypatch):
    from scanner.assets import service
    monkeypatch.setattr(service, "is_kev", lambda c: True)
    with fresh_db() as db:
        a = _asset(db)
        v = _vuln(db, a, sev="medium")
        assert v.kev and v.due_at == v.first_seen + timedelta(days=7)


def test_default_assignee_is_the_asset_owner_and_stays_editable():
    with fresh_db() as db:
        a = _asset(db, owner="team-a")
        v = _vuln(db, a)
        assert v.assignee == "team-a"
        v.assignee = "bob"
        db.commit()
        v2 = upsert_vuln(db, a, v.cve, 7.5, "t", "tenable_io")
        assert v2.assignee == "bob"


def test_due_date_kept_on_report_and_reset_after_long_close():
    with fresh_db() as db:
        a = _asset(db)
        v = _vuln(db, a)
        first = v.due_at
        upsert_vuln(db, a, v.cve, 7.5, "t", "qualys_vmdr")
        assert v.due_at == first
        close_report(db, v, "qualys_vmdr")
        db.commit()
        upsert_vuln(db, a, v.cve, 7.5, "t", "qualys_vmdr")                          # reopened soon: same due date
        assert v.due_at == first
        close_report(db, v, "qualys_vmdr")
        v.closed_at = datetime.utcnow() - timedelta(days=45)
        v.due_at = datetime(2020, 1, 1)
        db.commit()
        upsert_vuln(db, a, v.cve, 7.5, "t", "qualys_vmdr")                          # closed > 30 days: new SLA clock
        assert v.due_at > datetime.utcnow() + timedelta(days=29)


def test_workflow_fields_untouched_by_sync_and_close():
    with fresh_db() as db:
        a = _asset(db)
        v = _vuln(db, a)
        v.workflow_status, v.workflow_reason, v.assignee = "IN_PROGRESS", "ticket 42 opened", "carol"
        db.commit()
        upsert_vuln(db, a, v.cve, 7.5, "t2", "qualys_vmdr")
        close_report(db, v, "qualys_vmdr")
        db.commit()
        db.refresh(v)
        assert (v.workflow_status, v.workflow_reason, v.assignee) == ("IN_PROGRESS", "ticket 42 opened", "carol")


# ── scoring (D13) ──
def test_accepted_and_fp_score_zero_and_are_listed_until_expiry():
    with fresh_db() as db:
        a = _asset(db)
        v1, v2 = _vuln(db, a, "CVE-2024-5010", cvss=9.5, sev="critical"), _vuln(db, a, "CVE-2024-5011", cvss=5.0, sev="medium")
        recompute_asset_risk(db, a)
        before = a.risk_score
        v1.workflow_status, v1.accepted_until = "RISK_ACCEPTED", datetime.utcnow() + timedelta(days=10)
        db.commit()
        recompute_asset_risk(db, a)
        assert a.risk_score < before and v1.risk_score == 0.0
        assert a.risk_factors["excluded"][0]["cve"] == "CVE-2024-5010" and a.risk_factors["open_vuln_count"] == 1
        v2.workflow_status = "FALSE_POSITIVE"
        db.commit()
        recompute_asset_risk(db, a)
        assert a.risk_score == 0.0 and len(a.risk_factors["excluded"]) == 2
        v1.accepted_until = datetime.utcnow() - timedelta(minutes=1)                  # expired but not yet swept
        v2.workflow_status = None
        db.commit()
        recompute_asset_risk(db, a)
        assert a.risk_score > 0 and a.risk_factors["excluded"] == []


def test_expiry_tick_resets_to_new_audits_and_rescores(caplog):
    import logging
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    with fresh_db() as db:
        a = _asset(db)
        v = _vuln(db, a, cvss=9.0, sev="critical")
        v.workflow_status, v.accepted_until = "RISK_ACCEPTED", datetime.utcnow() - timedelta(hours=1)
        db.commit()
        recompute_asset_risk(db, a)
        # still excluded? expired acceptance is not excluded, so score is already back; the tick resets the state
        assert R.expire_acceptances(db) == 1
        db.refresh(v)
        assert v.workflow_status == "NEW" and v.accepted_until is None and a.risk_score > 0
        assert any("asset.vuln.accept_expired" in r.getMessage() for r in caplog.records)
        assert R.expire_acceptances(db) == 0


def test_reported_again_flag_when_a_scanner_reopens_a_false_positive():
    with fresh_db() as db:
        a = _asset(db)
        v = _vuln(db, a)
        v.workflow_status = "FALSE_POSITIVE"
        db.commit()
        close_report(db, v, "qualys_vmdr")
        db.commit()
        upsert_vuln(db, a, v.cve, 7.5, "t", "qualys_vmdr")
        assert v.workflow_status == "FALSE_POSITIVE" and v.reported_again is True


def test_backfill_sets_due_for_open_rows_once(tmp_path):
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session
    from api.database import Base
    eng = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(bind=eng)
    with Session(bind=eng) as s:
        a = Asset(hostname="bf", dedup_key="host:bf")
        s.add(a)
        s.flush()
        s.add_all([AssetVuln(asset_id=a.id, cve="CVE-2024-5020", status="OPEN", severity="high",
                             first_seen=datetime(2026, 1, 1)),
                   AssetVuln(asset_id=a.id, cve="CVE-2024-5021", status="CLOSED", severity="high")])
        s.commit()
    with eng.connect() as c:
        c.execute(text("CREATE TABLE IF NOT EXISTS pentest_schema_migrations (name VARCHAR(100) PRIMARY KEY)"))
        c.execute(text("INSERT INTO pentest_schema_migrations VALUES ('inventory_remediation_pending')"))
        c.commit()
    assert R.backfill_due_dates(eng) == 1
    assert R.backfill_due_dates(eng) == 0
    with Session(bind=eng) as s:
        assert s.query(AssetVuln).filter(AssetVuln.cve == "CVE-2024-5020").one().due_at == datetime(2026, 1, 31)


# ── API ──
def _client(role):
    email, _ = make_user(role)
    c = new_client()
    return c, bearer(login(c, email))


def _api_vulns(n=2):
    db = SessionLocal()
    try:
        a = upsert_asset(db, {"hostname": f"api-rm-{datetime.utcnow().timestamp()}",
                              "ip": "10.77.%d.%d" % divmod(int(datetime.utcnow().timestamp() * 1000) % 60000, 250)},
                         "qualys_vmdr")
        vs = [upsert_vuln(db, a, f"CVE-2024-{6000 + i}", 7.5, "t", "qualys_vmdr", severity="high") for i in range(n)]
        db.commit()
        return a.id, [v.id for v in vs]
    finally:
        db.close()


def test_rbac_analyst_in_progress_ok_accept_forbidden_admin_ok():
    aid, (vid, _) = _api_vulns()
    analyst, ha = _client(UserRole.ANALYST)
    admin, hd = _client(UserRole.ADMIN)
    viewer, hv = _client(UserRole.VIEWER)
    url = f"/api/assets/{aid}/vulns/{vid}"
    assert viewer.patch(url, json={"assignee": "x"}, headers=hv).status_code == 403
    r = analyst.patch(url, json={"assignee": "dev-team", "workflow_status": "IN_PROGRESS"}, headers=ha)
    assert r.status_code == 200 and r.json()["workflow_status"] == "IN_PROGRESS" and r.json()["assignee"] == "dev-team"
    until = (datetime.utcnow() + timedelta(days=30)).isoformat()
    body = {"workflow_status": "RISK_ACCEPTED", "reason": "compensating control in place", "accepted_until": until}
    assert analyst.patch(url, json=body, headers=ha).status_code == 403
    assert admin.patch(url, json=body, headers=hd).status_code == 200
    fp = admin.patch(url, json={"workflow_status": "FALSE_POSITIVE", "reason": "not reachable in our build"}, headers=hd)
    assert fp.status_code == 200 and fp.json()["workflow_status"] == "FALSE_POSITIVE"
    assert analyst.patch(url, json={"workflow_status": "NEW"}, headers=ha).status_code == 403     # owner decision: ADMIN only
    assert admin.patch(url, json={"workflow_status": "NEW"}, headers=hd).status_code == 200


def test_validation_limits():
    aid, (vid, _) = _api_vulns()
    admin, hd = _client(UserRole.ADMIN)
    url = f"/api/assets/{aid}/vulns/{vid}"
    soon = (datetime.utcnow() + timedelta(days=30)).isoformat()
    acc = {"workflow_status": "RISK_ACCEPTED", "reason": "valid reason here", "accepted_until": soon}
    assert admin.patch(url, json={**acc, "reason": "short"}, headers=hd).status_code == 422
    assert admin.patch(url, json={**acc, "reason": "x" * 1001}, headers=hd).status_code == 422
    assert admin.patch(url, json={**acc, "accepted_until": None}, headers=hd).status_code == 422
    assert admin.patch(url, json={**acc, "accepted_until": "9999-01-01T00:00:00"}, headers=hd).status_code == 422
    assert admin.patch(url, json={**acc, "accepted_until": (datetime.utcnow() - timedelta(days=1)).isoformat()}, headers=hd).status_code == 422
    assert admin.patch(url, json={**acc, "accepted_until": (datetime.utcnow() + timedelta(days=366)).isoformat()}, headers=hd).status_code == 422
    assert admin.patch(url, json={"workflow_status": "BOGUS"}, headers=hd).status_code == 422
    assert admin.patch(url, json={"assignee": "a‮b"}, headers=hd).status_code == 422
    assert admin.patch(url, json={"assignee": "a\nb"}, headers=hd).status_code == 422
    assert admin.patch(url, json={"assignee": "a" * 201}, headers=hd).status_code == 422
    assert admin.patch(url, json={"due_at": "9999-01-01T00:00:00"}, headers=hd).status_code == 422
    assert admin.patch(url, json={"accepted_until": soon}, headers=hd).status_code == 422
    assert admin.patch(f"/api/assets/{aid}/vulns/nope", json={"assignee": "x"}, headers=hd).status_code == 404
    assert admin.patch(f"/api/assets/other/vulns/{vid}", json={"assignee": "x"}, headers=hd).status_code == 404


def test_bulk_across_assets_limits_and_rbac():
    a1, (v1, v2) = _api_vulns()
    a2, (v3, _) = _api_vulns()
    analyst, ha = _client(UserRole.ANALYST)
    admin, hd = _client(UserRole.ADMIN)
    r = analyst.post("/api/assets/vulns/bulk", json={"ids": [v1, v2, v3, "ghost"], "assignee": "ops"}, headers=ha)
    assert r.status_code == 200 and r.json() == {"updated": 3, "not_found": 1}
    assert analyst.post("/api/assets/vulns/bulk", json={"ids": [f"x{i}" for i in range(501)], "assignee": "o"},
                        headers=ha).status_code == 422
    assert analyst.post("/api/assets/vulns/bulk", json={"ids": []}, headers=ha).status_code == 422
    body = {"ids": [v1, v3], "workflow_status": "FALSE_POSITIVE", "reason": "scanner signature mismatch"}
    assert analyst.post("/api/assets/vulns/bulk", json=body, headers=ha).status_code == 403
    assert admin.post("/api/assets/vulns/bulk", json=body, headers=hd).json()["updated"] == 2
    db = SessionLocal()
    try:
        assert {v.workflow_status for v in db.query(AssetVuln).filter(AssetVuln.id.in_([v1, v3]))} == {"FALSE_POSITIVE"}
        assert db.get(Asset, a1).risk_factors["excluded"][0]["reason"] == "FALSE_POSITIVE"
    finally:
        db.close()


def test_auth_disabled_blocks_admin_statuses(monkeypatch):
    from fastapi import HTTPException
    from types import SimpleNamespace
    from api.routes.asset_vulns import Workflow, _check
    req = SimpleNamespace(state=SimpleNamespace())          # no user: auth disabled
    with pytest.raises(HTTPException) as e:
        _check(Workflow(workflow_status="FALSE_POSITIVE", reason="long enough reason"), req)
    assert e.value.status_code == 403
    _check(Workflow(workflow_status="IN_PROGRESS"), req)    # allowed like PATCH asset


def test_list_filters_overdue_and_assignee_and_counts():
    from scanner.assets.query import AssetFilter, asset_query
    with fresh_db() as db:
        a, b = _asset(db), _asset(db, "rm-2", "10.30.0.2")
        v1 = _vuln(db, a)
        v1.due_at, v1.assignee = datetime.utcnow() - timedelta(days=1), "zed"
        v2 = _vuln(db, b, "CVE-2024-5030")
        v2.due_at = datetime.utcnow() - timedelta(days=1)
        v2.workflow_status = "FALSE_POSITIVE"
        db.commit()
        names = lambda **k: sorted(x.hostname for x in asset_query(db, AssetFilter(**k)).all())
        assert names(overdue=True) == ["rm-1"]
        assert names(assignee="ZED") == ["rm-1"] and names(assignee="nobody") == []
        v2.workflow_status, v2.accepted_until = "RISK_ACCEPTED", datetime.utcnow() - timedelta(hours=1)
        db.commit()
        assert names(overdue=True) == ["rm-1", "rm-2"]        # an expired acceptance is overdue again


def test_asset_detail_exposes_workflow_fields():
    aid, (vid, _) = _api_vulns()
    analyst, ha = _client(UserRole.ANALYST)
    analyst.patch(f"/api/assets/{aid}/vulns/{vid}", json={"assignee": "dev"}, headers=ha)
    d = analyst.get(f"/api/assets/{aid}", headers=ha).json()
    row = next(v for v in d["vulns"] if v["id"] == vid)
    assert row["assignee"] == "dev" and row["workflow_status"] == "NEW" and "due_at" in row and "overdue" in row
    assert d["overdue_count"] == 0


# ── verify round 1 (#279) ──
def test_analyst_cannot_rewrite_the_reason_of_an_admin_decision(caplog):
    import logging
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    aid, (vid, other) = _api_vulns()
    analyst, ha = _client(UserRole.ANALYST)
    admin, hd = _client(UserRole.ADMIN)
    url = f"/api/assets/{aid}/vulns/{vid}"
    until = (datetime.utcnow() + timedelta(days=30)).isoformat()
    assert admin.patch(url, json={"workflow_status": "RISK_ACCEPTED", "reason": "approved by the CISO office",
                                  "accepted_until": until}, headers=hd).status_code == 200
    assert analyst.patch(url, json={"reason": "analyst rewrote this"}, headers=ha).status_code == 403
    assert analyst.post("/api/assets/vulns/bulk", json={"ids": [vid, other], "reason": "analyst rewrote this"},
                        headers=ha).status_code == 403
    db = SessionLocal()
    try:
        v = db.get(AssetVuln, vid)
        assert v.workflow_reason == "approved by the CISO office" and v.workflow_status == "RISK_ACCEPTED"
    finally:
        db.close()
    assert analyst.patch(url, json={"assignee": "dev-b"}, headers=ha).status_code == 200    # other fields stay open
    assert admin.patch(url, json={"reason": "renewed by the CISO office"}, headers=hd).status_code == 200
    assert any("outcome='denied'" in r.getMessage() for r in caplog.records)


def test_audit_lines_carry_old_and_new_values(caplog):
    import logging
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    aid, (vid, other) = _api_vulns()
    admin, hd = _client(UserRole.ADMIN)
    admin.patch(f"/api/assets/{aid}/vulns/{vid}", json={"assignee": "first"}, headers=hd)
    until = (datetime.utcnow() + timedelta(days=30)).isoformat()
    admin.patch(f"/api/assets/{aid}/vulns/{vid}", json={"assignee": "second", "workflow_status": "RISK_ACCEPTED",
                                                        "reason": "compensating control", "accepted_until": until}, headers=hd)
    line = [r.getMessage() for r in caplog.records
            if r.getMessage().startswith("asset.vuln.workflow") and "NEW->RISK_ACCEPTED" in r.getMessage()][-1]
    assert "'first'->'second'" in line and "NEW->RISK_ACCEPTED" in line and "'compensating control'" in line
    admin.post("/api/assets/vulns/bulk", json={"ids": [vid, other], "assignee": "bulk-owner"}, headers=hd)
    bulk = [r.getMessage() for r in caplog.records if "requested=" in r.getMessage()][-1]
    assert "old_status" in bulk and "RISK_ACCEPTED" in bulk and "second" in bulk and "bulk-owner" in bulk


def test_acceptance_without_expiry_is_not_excluded():
    with fresh_db() as db:
        a = _asset(db)
        v = _vuln(db, a, cvss=9.0, sev="critical")
        v.workflow_status, v.accepted_until = "RISK_ACCEPTED", None
        db.commit()
        recompute_asset_risk(db, a)
        assert a.risk_score > 0 and a.risk_factors["excluded"] == []


def test_m0024_applies_twice_on_a_pre_m0024_table(tmp_path):
    import importlib
    from sqlalchemy import create_engine, text
    m = importlib.import_module("api.pentest_migrations.m0024_asset_vuln_remediation")
    eng = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with eng.begin() as c:
        c.exec_driver_sql("CREATE TABLE asset_vulns (id VARCHAR PRIMARY KEY, asset_id VARCHAR, cve VARCHAR, "
                          "status VARCHAR, first_seen DATETIME, severity VARCHAR)")
        c.exec_driver_sql("INSERT INTO asset_vulns (id, asset_id, cve, status, first_seen, severity) "
                          "VALUES ('1', 'a', 'CVE-2024-1', 'OPEN', '2026-01-01 00:00:00', 'high')")
    from api.pentest_migrations import _BENIGN
    for _ in range(2):
        for stmt in m.DDL:
            try:
                with eng.begin() as c:
                    c.exec_driver_sql(stmt)
            except Exception as e:                      # the runner swallows exactly these on the second pass
                assert _BENIGN.search(str(e)), (stmt, e)
    with eng.connect() as c:
        cols = {r[1] for r in c.execute(text("PRAGMA table_info(asset_vulns)"))}
        assert {"assignee", "due_at", "workflow_status", "workflow_reason", "accepted_until", "workflow_by",
                "workflow_at", "reported_again"} <= cols
        marks = [r[0] for r in c.execute(text("SELECT name FROM pentest_schema_migrations"))]
        assert "inventory_remediation_pending" in marks and marks.count("m0024_asset_vuln_remediation") == 1


def test_renewal_racing_the_expiry_tick_is_not_reset(monkeypatch):
    """An ADMIN renews the acceptance after the tick read the expired row and before it wrote: the conditional
    UPDATE must leave the renewal alone (the earlier test renews before the read, so it proves nothing)."""
    with fresh_db() as db:
        a = _asset(db)
        v = _vuln(db, a, cvss=9.0, sev="critical")
        v.workflow_status, v.accepted_until = "RISK_ACCEPTED", datetime.utcnow() - timedelta(hours=1)
        db.commit()
        vid = v.id
        real_execute, fired = db.execute, []

        def racing_execute(stmt, *args, **kw):
            if not fired:
                fired.append(1)
                other = db.session_factory()
                row = other.get(AssetVuln, vid)
                row.accepted_until = datetime.utcnow() + timedelta(days=30)        # renewal committed in between
                other.commit()
                other.close()
            return real_execute(stmt, *args, **kw)
        monkeypatch.setattr(db, "execute", racing_execute)
        assert R.expire_acceptances(db) == 0 and fired
        monkeypatch.undo()
        db.expire_all()
        v2 = db.get(AssetVuln, vid)
        assert v2.workflow_status == "RISK_ACCEPTED" and v2.accepted_until > datetime.utcnow()


# ── owner decision: only ADMIN moves a row out of RISK_ACCEPTED / FALSE_POSITIVE ──
def _accept(admin, hd, aid, vid, fp=False):
    until = (datetime.utcnow() + timedelta(days=30)).isoformat()
    body = ({"workflow_status": "FALSE_POSITIVE", "reason": "scanner signature mismatch"} if fp else
            {"workflow_status": "RISK_ACCEPTED", "reason": "approved by the CISO office", "accepted_until": until})
    assert admin.patch(f"/api/assets/{aid}/vulns/{vid}", json=body, headers=hd).status_code == 200


@pytest.mark.parametrize("fp", [False, True])
@pytest.mark.parametrize("target", ["NEW", "IN_PROGRESS", "RISK_ACCEPTED", "FALSE_POSITIVE"])
def test_analyst_cannot_move_a_row_out_of_an_admin_state_single(fp, target, caplog):
    import logging
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    aid, (vid, _) = _api_vulns()
    analyst, ha = _client(UserRole.ANALYST)
    admin, hd = _client(UserRole.ADMIN)
    _accept(admin, hd, aid, vid, fp)
    url = f"/api/assets/{aid}/vulns/{vid}"
    r = analyst.patch(url, json={"workflow_status": target}, headers=ha)
    assert r.status_code == 403
    assert any("outcome='denied'" in m.getMessage() and "asset.vuln.workflow" in m.getMessage() for m in caplog.records)
    got = admin.get(f"/api/assets/{aid}", headers=hd).json()["vulns"]
    assert next(v for v in got if v["id"] == vid)["workflow_status"] == ("FALSE_POSITIVE" if fp else "RISK_ACCEPTED")
    assert analyst.patch(url, json={"assignee": "dev-c"}, headers=ha).status_code == 200          # other fields stay open
    assert admin.patch(url, json={"workflow_status": "IN_PROGRESS"}, headers=hd).status_code == 200
    assert analyst.patch(url, json={"workflow_status": "NEW"}, headers=ha).status_code == 200      # not an admin state any more


def test_analyst_bulk_is_refused_whole_when_one_row_is_in_an_admin_state():
    aid, (v1, v2) = _api_vulns()
    analyst, ha = _client(UserRole.ANALYST)
    admin, hd = _client(UserRole.ADMIN)
    _accept(admin, hd, aid, v1)
    r = analyst.post("/api/assets/vulns/bulk", json={"ids": [v1, v2], "workflow_status": "IN_PROGRESS"}, headers=ha)
    assert r.status_code == 403
    d = {v["id"]: v for v in admin.get(f"/api/assets/{aid}", headers=hd).json()["vulns"]}
    assert d[v1]["workflow_status"] == "RISK_ACCEPTED" and d[v2]["workflow_status"] == "NEW"        # nothing applied
    assert analyst.post("/api/assets/vulns/bulk", json={"ids": [v1, v2], "assignee": "ops"}, headers=ha).status_code == 200
    assert analyst.post("/api/assets/vulns/bulk", json={"ids": [v2], "workflow_status": "IN_PROGRESS"}, headers=ha).status_code == 200
    ok = admin.post("/api/assets/vulns/bulk", json={"ids": [v1, v2], "workflow_status": "NEW"}, headers=hd)
    assert ok.status_code == 200 and ok.json()["updated"] == 2


def test_auth_disabled_cannot_move_a_row_out_of_an_admin_state():
    from fastapi import HTTPException
    from types import SimpleNamespace
    from api.routes.asset_vulns import Workflow, _guard_reason
    req = SimpleNamespace(state=SimpleNamespace())                    # no user: auth disabled (D7: admin-only stays blocked)
    row = SimpleNamespace(workflow_status="RISK_ACCEPTED")
    for p in (Workflow(workflow_status="NEW"), Workflow(reason="a new reason text")):
        with pytest.raises(HTTPException) as e:
            _guard_reason([row], p, req)
        assert e.value.status_code == 403
    _guard_reason([row], Workflow(assignee="x"), req)                 # assignee / due date remain editable
    _guard_reason([SimpleNamespace(workflow_status=None)], Workflow(workflow_status="IN_PROGRESS"), req)
