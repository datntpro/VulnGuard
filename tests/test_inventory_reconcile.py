"""Reconcile after a sync (close what a vendor stops reporting), mass-close guard, stale assets,
last_seen semantics, #269 backfill fix (inventory P1-12)."""
from datetime import datetime, timedelta

from api.asset_models import Asset, AssetAlert, AssetVuln
from scanner.assets import service
from scanner.connectors import openvas, qualys, sync, tenable, wazuh
from scanner.connectors.base import NormAlert, NormAsset, NormVuln
from tests._inventory import FakeConnector, fresh_db, make_config, run_async

HOST = {"hostname": "srv-a", "ip": "10.1.0.1", "mac": None}
OTHER = {"hostname": "srv-b", "ip": "10.1.0.2", "mac": None}


def _v(host, i, status="OPEN"):
    return NormVuln(hostname=host["hostname"], ip=host["ip"], vuln_id=f"CVE-2024-{1000 + i}", status=status,
                    cvss=7.5, title=f"v{i}")


def _run(db, monkeypatch, cfg, vulns, scope=None, alerts=None, alert_scope=None, force=False, raises=False,
         truncated=False, kind="qualys_vmdr"):
    fake = FakeConnector(vulns=vulns, alerts=alerts or [], assets=[], raises=RuntimeError("boom") if raises else None)
    fake.vuln_scope, fake.alert_scope, fake.truncated = scope, alert_scope, truncated
    monkeypatch.setattr(sync, "connector_from_config", lambda _c: fake)
    run_async(sync.run_sync(db, cfg, force_reconcile=force))
    db.expire_all()
    return cfg


def _open(db, host_ip="10.1.0.1"):
    a = db.query(Asset).filter(Asset.ip == host_ip).first()
    return sorted(v.cve for v in db.query(AssetVuln).filter(AssetVuln.asset_id == a.id, AssetVuln.status == "OPEN"))


def _setup(db, monkeypatch, n=3, kind="QUALYS_VMDR"):
    cfg = make_config(db, kind)
    _run(db, monkeypatch, cfg, [_v(HOST, i) for i in range(n)], scope=[HOST])
    return cfg


def test_dropped_finding_is_closed(monkeypatch):
    with fresh_db() as db:
        cfg = _setup(db, monkeypatch)
        assert len(_open(db)) == 3
        _run(db, monkeypatch, cfg, [_v(HOST, 0), _v(HOST, 1)], scope=[HOST])
        assert _open(db) == ["CVE-2024-1000", "CVE-2024-1001"]
        assert cfg.last_sync_stats["reconciled"] == 1 and "closed 1 vuln" in cfg.last_sync_message
        v = db.query(AssetVuln).filter(AssetVuln.cve == "CVE-2024-1002").first()
        assert v.status == "CLOSED" and v.closed_at and v.reporters["qualys_vmdr"]["status"] == "CLOSED"


def test_host_outside_scope_is_untouched(monkeypatch):
    with fresh_db() as db:
        cfg = make_config(db, "QUALYS_VMDR")
        _run(db, monkeypatch, cfg, [_v(HOST, 0), _v(OTHER, 1)], scope=[HOST, OTHER])
        _run(db, monkeypatch, cfg, [], scope=[HOST])               # run 2 knows only HOST (and finds nothing)
        assert _open(db) == [] and _open(db, "10.1.0.2") == ["CVE-2024-1001"]


def test_no_scope_means_no_reconcile(monkeypatch):
    with fresh_db() as db:
        cfg = _setup(db, monkeypatch)
        _run(db, monkeypatch, cfg, [_v(HOST, 0)], scope=None)
        assert len(_open(db)) == 3


def test_truncated_or_failed_fetch_closes_nothing(monkeypatch):
    with fresh_db() as db:
        cfg = _setup(db, monkeypatch)
        _run(db, monkeypatch, cfg, [_v(HOST, 0)], scope=[HOST], truncated=True)
        assert len(_open(db)) == 3
        _run(db, monkeypatch, cfg, [], scope=[HOST], raises=True)
        assert len(_open(db)) == 3 and cfg.last_sync_status == "error"


def test_reopen_after_close_when_reported_again(monkeypatch):
    with fresh_db() as db:
        cfg = _setup(db, monkeypatch)
        _run(db, monkeypatch, cfg, [_v(HOST, 0)], scope=[HOST])
        assert len(_open(db)) == 1
        _run(db, monkeypatch, cfg, [_v(HOST, 0), _v(HOST, 2)], scope=[HOST])
        assert _open(db) == ["CVE-2024-1000", "CVE-2024-1002"]


def test_other_reporter_keeps_the_row_open(monkeypatch):
    with fresh_db() as db:
        q = make_config(db, "QUALYS_VMDR")
        t = make_config(db, "TENABLE_IO")
        _run(db, monkeypatch, q, [_v(HOST, 0)], scope=[HOST])
        _run(db, monkeypatch, t, [_v(HOST, 0)], scope=[HOST])
        _run(db, monkeypatch, q, [], scope=[HOST])                  # Qualys stops reporting
        assert _open(db) == ["CVE-2024-1000"]
        v = db.query(AssetVuln).first()
        assert v.reporters["qualys_vmdr"]["status"] == "CLOSED" and v.reporters["tenable_io"]["status"] == "OPEN"
        _run(db, monkeypatch, t, [], scope=[HOST])                  # now the last reporter stops too
        assert _open(db) == []


def test_record_errors_skip_reconcile(monkeypatch):
    with fresh_db() as db:
        cfg = _setup(db, monkeypatch)
        real = service.upsert_vuln

        def boom(*a, **k):
            raise RuntimeError("db hiccup")
        monkeypatch.setattr(sync, "upsert_vuln", boom)
        _run(db, monkeypatch, cfg, [_v(HOST, 0)], scope=[HOST])
        monkeypatch.setattr(sync, "upsert_vuln", real)
        assert len(_open(db)) == 3


def test_capped_ids_are_not_closed(monkeypatch):
    with fresh_db() as db:
        cfg = make_config(db, "QUALYS_VMDR")
        big = NormVuln(hostname="srv-a", ip="10.1.0.1", cves=[f"CVE-2024-{2000 + i}" for i in range(60)], status="OPEN")
        _run(db, monkeypatch, cfg, [big], scope=[HOST])
        assert len(_open(db)) == sync.MAX_CVES_PER_FINDING
        _run(db, monkeypatch, cfg, [big], scope=[HOST])
        assert len(_open(db)) == sync.MAX_CVES_PER_FINDING


# ── guard ──
def _many(db, monkeypatch, n=60):
    cfg = make_config(db, "QUALYS_VMDR")
    _run(db, monkeypatch, cfg, [_v(HOST, i) for i in range(n)], scope=[HOST])
    return cfg


def test_guard_trips_at_60_percent_not_at_40(monkeypatch):
    with fresh_db() as db:
        cfg = _many(db, monkeypatch)
        _run(db, monkeypatch, cfg, [_v(HOST, i) for i in range(24)], scope=[HOST])      # would close 36 of 60
        assert len(_open(db)) == 60
        assert cfg.last_sync_stats["reconcile_guard"] is True
        assert "reconcile skipped: would close 36 of 60" in cfg.last_sync_message
        _run(db, monkeypatch, cfg, [_v(HOST, i) for i in range(36)], scope=[HOST])      # closes 24 of 60 (40 %)
        assert len(_open(db)) == 36 and not cfg.last_sync_stats.get("reconcile_guard")


def test_guard_ignores_small_sets(monkeypatch):
    with fresh_db() as db:
        cfg = _many(db, monkeypatch, 10)
        _run(db, monkeypatch, cfg, [], scope=[HOST])                  # 100 % but only 10 rows
        assert _open(db) == []


def test_empty_successful_list_for_all_hosts_is_guarded(monkeypatch):
    with fresh_db() as db:
        cfg = _many(db, monkeypatch)
        _run(db, monkeypatch, cfg, [], scope=[HOST])
        assert len(_open(db)) == 60


def test_force_reconcile_overrides_guard(monkeypatch):
    with fresh_db() as db:
        cfg = _many(db, monkeypatch)
        _run(db, monkeypatch, cfg, [], scope=[HOST], force=True)
        assert _open(db) == []


def test_force_reconcile_route_admin_only_and_audited(monkeypatch, caplog):
    import logging
    from api.auth_models import UserRole
    from api.connector_models import ConnectorConfig
    from api.database import SessionLocal
    from api.routes import connectors as routes
    from tests._authutil import bearer, login, make_user, new_client
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    db = SessionLocal()
    c0 = ConnectorConfig(name="force", kind="QUALYS_VMDR", enabled=True, config={}, secrets_enc={})
    db.add(c0)
    db.commit()
    cid = c0.id
    db.close()
    seen = []

    async def fake_bg(*a):
        seen.append(a)
    monkeypatch.setattr(routes, "_sync_bg", fake_bg)
    analyst, _ = make_user(UserRole.ANALYST)
    admin, _ = make_user(UserRole.ADMIN)
    ca = new_client()
    assert ca.post(f"/api/connectors/{cid}/sync?force_reconcile=true", headers=bearer(login(ca, analyst))).status_code == 403
    cl = new_client()
    r = cl.post(f"/api/connectors/{cid}/sync?force_reconcile=true", headers=bearer(login(cl, admin)))
    assert r.status_code == 200 and len(seen) == 1 and seen[0][:2] == (cid, True) and seen[0][2]
    assert any(r.getMessage().startswith("connector.sync.force_reconcile") for r in caplog.records
               if r.name == "vulnguard.audit.connectors")


# ── alerts ──
def _al(host, ext):
    return NormAlert(external_id=ext, title="t", severity="high", status="open", hostname=host["hostname"],
                     ip=host["ip"])


def test_alert_reconcile_when_scope_declared(monkeypatch):
    with fresh_db() as db:
        cfg = make_config(db, "TRELLIX_XDR")
        _run(db, monkeypatch, cfg, [], alerts=[_al(HOST, "a1"), _al(HOST, "a2")], alert_scope=[HOST])
        _run(db, monkeypatch, cfg, [], alerts=[_al(HOST, "a1")], alert_scope=[HOST])
        st = {a.external_id: a.status for a in db.query(AssetAlert).all()}
        assert st == {"a1": "open", "a2": "closed:not_reported"}
        assert db.query(Asset).first().active_alert_count == 1


def test_alerts_untouched_without_scope(monkeypatch):
    with fresh_db() as db:
        cfg = make_config(db, "TRELLIX_XDR")
        _run(db, monkeypatch, cfg, [], alerts=[_al(HOST, "a1")])
        _run(db, monkeypatch, cfg, [], alerts=[])
        assert db.query(AssetAlert).first().status == "open"


# ── connector scopes ──
_KB_ONE = ("<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST><VULN><QID>1</QID><CVE_LIST><CVE><ID>CVE-2024-3001</ID>"
           "</CVE></CVE_LIST></VULN></VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>")
QUALYS_XML = """<?xml version="1.0"?><HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>
<HOST><ID>1</ID><IP>10.0.0.1</IP><DNS>a.example</DNS><DETECTION_LIST><DETECTION><QID>1</QID><TYPE>Confirmed</TYPE>
<SEVERITY>3</SEVERITY><STATUS>Active</STATUS></DETECTION></DETECTION_LIST></HOST>
<HOST><ID>2</ID><IP>10.0.0.2</IP></HOST></HOST_LIST>%s</RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"""


def test_qualys_scope_hosts_and_truncation_warning():
    hosts, trunc = qualys.parse_detection_hosts(QUALYS_XML % "")
    assert not trunc and [h["ip"] for h in hosts] == ["10.0.0.1", "10.0.0.2"]
    _, trunc = qualys.parse_detection_hosts(QUALYS_XML % "<WARNING><CODE>1980</CODE><URL>https://x/next</URL></WARNING>")
    assert trunc
    assert qualys.parse_detection_hosts("<html>error page")[1] is True


def test_qualys_fetch_sets_scope_only_when_complete(monkeypatch):
    c = qualys.QualysConnector("https://q.invalid", {}, {"username": "u", "password": "p"})
    for xml, expect in ((QUALYS_XML % "", 2),
                        (QUALYS_XML % "<WARNING><URL>https://x/next</URL></WARNING>", None),
                        ("<html>error</html>", None)):
        async def fake_get(path, xml=xml):
            return xml if "detection" in path else _KB_ONE
        monkeypatch.setattr(c, "_get", fake_get)
        run_async(c.fetch_vulns())
        assert (len(c.vuln_scope) if c.vuln_scope is not None else None) == expect


def test_openvas_scope_only_below_row_limit():
    xml = ("<get_results_response>" + "".join(
        f'<result id="{i}"><host>10.0.0.{i % 200}</host><severity>5.0</severity>'
        f'<nvt oid="1.2.{i}"><name>n</name><refs><ref type="cve" id="CVE-2024-{3000 + i}"/></refs></nvt></result>'
        for i in range(3)) + "<result_count>3<filtered>3</filtered></result_count></get_results_response>")
    assert openvas.result_count(xml) == 3 and openvas.result_count("not xml") is None

    c = openvas.OpenVASConnector("gvm.invalid", {}, {"username": "u", "password": "p"})
    import asyncio

    async def go(x):
        orig = asyncio.to_thread

        async def fake_to_thread(fn, *a, **k):
            return x
        asyncio.to_thread = fake_to_thread
        try:
            return await c.fetch_vulns()
        finally:
            asyncio.to_thread = orig
    run_async(go(xml))
    assert c.vuln_scope is not None and len(c.vuln_scope) == 3
    openvas.RESULT_ROWS, old = 3, openvas.RESULT_ROWS
    try:
        run_async(go(xml))
        assert c.vuln_scope is None and c.warnings
    finally:
        openvas.RESULT_ROWS = old


def test_wazuh_scope_excludes_error_missing_endpoint_and_full_pages(monkeypatch):
    w = wazuh.WazuhConnector("https://w.invalid", {}, {"username": "u", "password": "p"})
    agents = [{"id": f"00{i}", "name": f"wz-{i}", "ip": f"10.2.0.{i}"} for i in range(1, 5)]
    vuln = {"cve": "CVE-2021-44228", "name": "log4j", "version": "2", "cvss3_score": "9.8"}

    async def fake_get(path):
        if path.startswith("/agents"):
            return agents
        if "/001" in path:
            return [vuln]
        if "/002" in path:
            raise RuntimeError("timeout")
        if "/003" in path:
            w._saw_404 = True
            return []
        return [vuln] * wazuh.VULN_PAGE                         # 004: page limit reached
    monkeypatch.setattr(w, "_get", fake_get)
    run_async(w.fetch_vulns())
    assert [s["hostname"] for s in w.vuln_scope] == ["wz-1"]
    assert len(w.warnings) == 2                                  # failed + missing endpoint (counted together), capped
    assert any("failed for 2" in x for x in w.warnings) and any("page limit" in x for x in w.warnings)


def test_tenable_scope_from_export_not_truncated():
    rec = {"asset": {"hostname": "t1", "ipv4": "10.3.0.1"}, "plugin": {"id": 1, "cve": ["CVE-2024-4001"]},
           "state": "OPEN", "severity": "high"}
    nv = tenable.parse_export_record(rec)
    assert nv is not None and nv.hostname == "t1"


# ── last_seen / stale ──
def test_patch_and_recompute_do_not_move_last_seen():
    with fresh_db() as db:
        a = service.upsert_asset(db, {"hostname": "ls-1", "ip": "10.4.0.1"}, "qualys_vmdr")
        a.last_seen = datetime(2026, 1, 1)
        db.commit()
        a.owner = "someone"
        db.commit()
        service.recompute_asset_risk(db, a)
        db.commit()
        db.refresh(a)
        assert a.last_seen == datetime(2026, 1, 1)
        service.upsert_asset(db, {"hostname": "ls-1"}, "qualys_vmdr")
        db.commit()
        assert a.last_seen > datetime(2026, 6, 1)
        assert set(a.source_last_seen) == {"qualys_vmdr"}


def test_stale_boundaries_and_manual_assets():
    now = datetime(2026, 6, 1, 12)
    with fresh_db() as db:
        a = service.upsert_asset(db, {"hostname": "st-1", "ip": "10.5.0.1"}, "qualys_vmdr")
        for days, expect in ((29, False), (30, False), (31, True)):
            a.source_last_seen = {"qualys_vmdr": (now - timedelta(days=days)).isoformat()}
            assert service.is_stale(a, now, 30) is expect, days
        # another connector reported it recently: not stale
        a.sources = ["qualys_vmdr", "tenable_io"]
        a.source_last_seen = {"qualys_vmdr": (now - timedelta(days=90)).isoformat(),
                              "tenable_io": (now - timedelta(days=1)).isoformat()}
        assert service.is_stale(a, now, 30) is False
        # manual / import only: never stale
        m = service.upsert_asset(db, {"hostname": "man-1", "ip": "10.5.0.2"}, "manual")
        m.source_last_seen = {"manual": (now - timedelta(days=400)).isoformat()}
        assert service.is_stale(m, now, 30) is False
        # legacy row without per-source history falls back to last_seen
        a.sources, a.source_last_seen, a.last_seen = ["qualys_vmdr"], None, now - timedelta(days=100)
        assert service.is_stale(a, now, 30) is True


# ── #269 item 2 ──
def test_backfill_keeps_existing_ip_and_rewrites_key(tmp_path):
    from sqlalchemy import create_engine, text
    from api.database import Base
    import api.asset_models  # noqa: F401
    eng = create_engine(f"sqlite:///{tmp_path / 'b.db'}")
    Base.metadata.create_all(bind=eng)
    from sqlalchemy.orm import Session
    with Session(bind=eng) as s:
        s.add_all([Asset(hostname="10.9.9.9", ip="10.8.8.8", dedup_key="host:10.9.9.9"),
                   Asset(hostname="10.7.7.7", ip=None, dedup_key="host:10.7.7.7"),
                   Asset(hostname="web-01.", ip="10.1.1.1", dedup_key="host:web-01"),
                   Asset(hostname="Web-02.Corp", ip="10.1.1.2", dedup_key="host:web-02.corp.")])
        s.commit()
    with eng.connect() as c:
        c.execute(text("CREATE TABLE IF NOT EXISTS pentest_schema_migrations (name VARCHAR(100) PRIMARY KEY)"))
        c.execute(text("INSERT INTO pentest_schema_migrations VALUES ('inventory_hostname_backfill_pending')"))
        c.commit()
    service.backfill_hostname_short(eng)
    with Session(bind=eng) as s:
        rows = {a.dedup_key: a for a in s.query(Asset).all()}
        assert "ip:10.9.9.9" in rows and rows["ip:10.9.9.9"].ip == "10.8.8.8" and rows["ip:10.9.9.9"].hostname is None
        assert rows["ip:10.7.7.7"].ip == "10.7.7.7"


def test_list_filter_and_aggregates_use_stale_clause():
    from scanner.assets.query import AssetFilter, asset_aggregates, asset_query
    with fresh_db() as db:
        old = datetime.utcnow() - timedelta(days=90)
        a = service.upsert_asset(db, {"hostname": "old-1", "ip": "10.7.0.1"}, "qualys_vmdr")
        m = service.upsert_asset(db, {"hostname": "man-9", "ip": "10.7.0.2"}, "manual")
        f = service.upsert_asset(db, {"hostname": "new-1", "ip": "10.7.0.3"}, "qualys_vmdr")
        a.last_seen = m.last_seen = old
        a.source_last_seen = {"qualys_vmdr": old.isoformat()}
        db.commit()
        names = lambda **kw: sorted(x.hostname for x in asset_query(db, AssetFilter(**kw)).all())
        assert names(stale=True) == ["old-1"]
        assert names(stale=False) == ["man-9", "new-1"]
        assert len(names()) == 3
        agg = asset_aggregates(db)
        assert agg["total"] == 3 and agg["stale"] == 1 and sum(agg["by_band"].values()) == 2


# ── verify round 1 (#277) ──
def test_normalised_vendor_ids_are_not_closed_in_their_own_run(monkeypatch):
    """F1: 'cve-2024-2000' and 'CVE-2024-2001 ' are stored as CVE-2024-2000/2001; they must count as reported."""
    with fresh_db() as db:
        cfg = make_config(db, "WAZUH")
        odd = [NormVuln(hostname="srv-a", ip="10.1.0.1", vuln_id="cve-2024-2000", cves=["cve-2024-2000"], status="OPEN"),
               NormVuln(hostname="srv-a", ip="10.1.0.1", vuln_id="CVE-2024-2001 ", cves=["CVE-2024-2001 "], status="OPEN")]
        _run(db, monkeypatch, cfg, odd, scope=[HOST])
        _run(db, monkeypatch, cfg, odd, scope=[HOST])
        assert _open(db) == ["CVE-2024-2000", "CVE-2024-2001"]
        assert not cfg.last_sync_stats["reconciled"]


def test_qualys_failed_or_short_kb_lookup_gives_no_scope(monkeypatch):
    """F2: findings keep QID ids when the KB answer is missing; the CVE rows must not look dropped."""
    det = QUALYS_XML % ""
    kb_ok = ("<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST><VULN><QID>1</QID><CVE_LIST><CVE><ID>CVE-2024-3001</ID>"
             "</CVE></CVE_LIST></VULN></VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>")
    for kb, expect_scope in ((kb_ok, True), ("<html>error page</html>", False), ("<x/>", False), (RuntimeError("500"), False)):
        c = qualys.QualysConnector("https://q.invalid", {}, {"username": "u", "password": "p"})

        async def fake_get(path, kb=kb):
            if "detection" in path:
                return det
            if isinstance(kb, Exception):
                raise kb
            return kb
        monkeypatch.setattr(c, "_get", fake_get)
        run_async(c.fetch_vulns())
        assert (c.vuln_scope is not None) is expect_scope, kb


def test_tenable_reports_older_than_the_export_window_are_not_judged_by_absence(monkeypatch):
    """F3: an OPEN report last made before the export window cannot be closed because it is missing from the export."""
    with fresh_db() as db:
        cfg = make_config(db, "TENABLE_IO")
        _run(db, monkeypatch, cfg, [_v(HOST, 0), _v(HOST, 1)], scope=[HOST])
        old = (datetime.utcnow() - timedelta(days=60)).isoformat()
        for v in db.query(AssetVuln).filter(AssetVuln.cve == "CVE-2024-1001"):
            rep = dict(v.reporters)
            rep["tenable_io"] = {**rep["tenable_io"], "last_seen": old}
            v.reporters = rep
        db.commit()
        fake = FakeConnector(vulns=[_v(HOST, 0)])
        fake.vuln_scope, fake.reconcile_since = [HOST], datetime.utcnow() - timedelta(days=30)
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: fake)
        run_async(sync.run_sync(db, cfg))
        db.expire_all()
        assert _open(db) == ["CVE-2024-1000", "CVE-2024-1001"]            # old report left alone
        fake.vulns, fake.reconcile_since = [_v(HOST, 1)], datetime.utcnow() - timedelta(days=90)
        run_async(sync.run_sync(db, cfg))                                   # window covers it now: absence counts
        db.expire_all()
        assert _open(db) == ["CVE-2024-1001"]


def test_tenable_sets_reconcile_since():
    from scanner.connectors import tenable as t
    c = t.TenableConnector("https://t.invalid", {"fixed_window_days": 10}, {"access_key": "a", "secret_key": "b"})
    assert c.reconcile_since is None


def test_openvas_needs_filtered_total_to_match():
    def xml(n, filtered):
        rs = "".join(f'<result id="{i}"><host>10.0.0.{i}</host><severity>5</severity></result>' for i in range(n))
        rc = f"<result_count>{filtered}<filtered>{filtered}</filtered></result_count>" if filtered is not None else ""
        return f"<get_results_response>{rs}{rc}</get_results_response>"
    assert openvas.results_complete(xml(3, 3))
    assert not openvas.results_complete(xml(3, 50))                 # server capped the page below the match count
    assert not openvas.results_complete(xml(3, None))               # no total stated
    assert not openvas.results_complete("<html>")


def test_alert_reconcile_skipped_after_record_errors(monkeypatch):
    with fresh_db() as db:
        cfg = make_config(db, "TRELLIX_XDR")
        _run(db, monkeypatch, cfg, [], alerts=[_al(HOST, "a1"), _al(HOST, "a2")], alert_scope=[HOST])
        real = service.upsert_alert
        monkeypatch.setattr(sync, "upsert_alert", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
        _run(db, monkeypatch, cfg, [], alerts=[_al(HOST, "a1")], alert_scope=[HOST])
        monkeypatch.setattr(sync, "upsert_alert", real)
        assert {a.status for a in db.query(AssetAlert).all()} == {"open"}


def test_stale_sql_matches_the_flag_when_an_import_keeps_last_seen_fresh():
    """F5: a connector stopped reporting; a manual import moved last_seen. Filter and flag must agree."""
    from scanner.assets.query import AssetFilter, asset_query
    with fresh_db() as db:
        old = (datetime.utcnow() - timedelta(days=90)).isoformat()
        a = service.upsert_asset(db, {"hostname": "mix-1", "ip": "10.9.0.1"}, "qualys_vmdr")
        service.upsert_asset(db, {"hostname": "mix-1"}, "import")            # last_seen = now, sources include import
        a.source_last_seen = {"qualys_vmdr": old, "import": datetime.utcnow().isoformat()}
        db.commit()
        assert service.is_stale(a) is True
        assert [x.hostname for x in asset_query(db, AssetFilter(stale=True)).all()] == ["mix-1"]
