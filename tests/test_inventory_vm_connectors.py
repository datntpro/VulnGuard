"""Qualys / OpenVAS / Wazuh produce NormVuln (CVE, CVSS, status); VM connectors never create alerts;
m0015 cleans VM rows wrongly stored as alerts."""
import pytest
from sqlalchemy import create_engine, text

from api.asset_models import Asset, AssetAlert, AssetVuln
from scanner.connectors import openvas, qualys, wazuh
from scanner.connectors.base import NormAlert, NormAsset
from scanner.connectors.qualys import QualysConnector, merge_kb, parse_detections_xml, parse_kb_xml
from tests._inventory import FakeConnector, fresh_db, load_fixture, run_sync_with


# ── Qualys ──
def test_qualys_detections_status_type_and_skips():
    v = parse_detections_xml(load_fixture("qualys_detections.xml"))
    by = {(x.hostname or x.ip, x.external_id): x for x in v}
    assert ("app-01.corp.local", "QID-100004") not in by                       # TYPE=Info skipped
    assert by[("app-01.corp.local", "QID-100001")].status == "OPEN"
    assert by[("app-01.corp.local", "QID-100002")].status == "OPEN"            # New
    pot = by[("app-01.corp.local", "QID-100003")]
    assert pot.status == "OPEN" and pot.title.endswith("(potential)")          # Re-Opened + Potential
    assert by[("db-01.corp.local", "QID-100001")].status == "CLOSED"           # Fixed
    assert by[("dns-only.corp.local", "QID-100002")].ip is None                # DNS only
    assert by[("10.0.2.40", "QID-100005")].hostname is None                    # IP only
    assert by[("app-01.corp.local", "QID-100001")].asset_external_id == "1001"
    assert len(v) == 6


def test_qualys_kb_and_merge():
    kb = parse_kb_xml(load_fixture("qualys_kb.xml"))
    assert kb["100001"] == {"cves": ["CVE-2021-44228"], "cvss": 10.0, "title": "Example Remote Code Execution"}
    assert kb["100002"]["cves"] == ["CVE-2022-0778", "CVE-2020-0001"] and kb["100002"]["cvss"] == 7.2
    assert kb["100005"]["cves"] == [] and kb["100005"]["cvss"] is None
    v = merge_kb(parse_detections_xml(load_fixture("qualys_detections.xml")), kb)
    no_cve = [x for x in v if x.external_id == "QID-100005"][0]
    assert no_cve.cves == [] and no_cve.vuln_id == "QID-100005"
    pot = [x for x in v if x.external_id == "QID-100003"][0]
    assert pot.cves == ["CVE-2021-0001"] and pot.cvss == 5.3 and pot.title.endswith("(potential)")


def test_qualys_kb_requests_are_batched(monkeypatch):
    import asyncio
    xml = "<OUT>" + "".join(
        f"<HOST><IP>10.0.0.{i % 250}</IP><DNS>h{i}</DNS><DETECTION_LIST><DETECTION><QID>{200000 + i}</QID>"
        "<TYPE>Confirmed</TYPE><SEVERITY>3</SEVERITY><STATUS>Active</STATUS></DETECTION></DETECTION_LIST></HOST>"
        for i in range(25)) + "</OUT>"
    calls = []

    async def fake_get(path):
        calls.append(path)
        return xml if "detection" in path else "<X/>"
    c = QualysConnector("https://q.invalid", {"kb_batch": 10}, {"username": "u", "password": "p"})
    monkeypatch.setattr(c, "_get", fake_get)
    from tests._inventory import run_async
    out = run_async(c.fetch_vulns())
    kb_calls = [p for p in calls if "knowledge_base" in p]
    assert len(out) == 25 and len(kb_calls) == 3
    assert all(len(p.split("ids=")[1].split(",")) <= 10 for p in kb_calls)
    assert "status=New,Active,Re-Opened,Fixed" in calls[0] and "show_igs=0" in calls[0]


def test_qualys_kb_ids_are_digits_only(monkeypatch):
    from tests._inventory import run_async
    calls = []
    xml = ("<OUT><HOST><IP>10.0.0.1</IP><DETECTION_LIST><DETECTION><QID>1&amp;x=2</QID><TYPE>Confirmed</TYPE>"
           "<SEVERITY>3</SEVERITY></DETECTION></DETECTION_LIST></HOST></OUT>")

    async def fake_get(path):
        calls.append(path)
        return xml
    c = QualysConnector("https://q.invalid", {}, {"username": "u", "password": "p"})
    monkeypatch.setattr(c, "_get", fake_get)
    run_async(c.fetch_vulns())
    assert not [p for p in calls if "knowledge_base" in p]


# ── OpenVAS ──
def test_openvas_gmp22_refs():
    v = openvas.parse_results_xml(load_fixture("openvas_results_gmp22.xml"))
    assert len(v) == 2                                                        # false positive (-1) skipped
    a, b = v
    assert a.cves == ["CVE-2021-44228", "CVE-2021-45046"] and a.vuln_id == "CVE-2021-44228"
    assert a.cvss == 9.8 and a.severity == "critical" and a.hostname == "gvm-web-01" and a.ip == "10.0.3.10"
    assert a.external_id == "1.3.6.1.4.1.25623.1.0.100001" and a.status == "OPEN"
    assert b.cves == [] and b.vuln_id == "OPENVAS-1.3.6.1.4.1.25623.1.0.100002" and b.hostname is None


def test_openvas_legacy_cve_list():
    v = openvas.parse_results_xml(load_fixture("openvas_results_legacy.xml"))
    assert v[0].cves == ["CVE-2021-44228", "CVE-2022-0778"]
    assert v[1].cves == [] and v[1].vuln_id.startswith("OPENVAS-")


# ── Wazuh ──
def test_wazuh_vulns_from_fixture():
    f = load_fixture("wazuh_vulns.json")
    agents = {a["id"]: a for a in f["agents"]}
    got = [wazuh.parse_vuln(v, agents[aid]) for aid, vs in f["vulns"].items() for v in vs]
    log4j, ossl, kern = got
    assert log4j.cves == ["CVE-2021-44228"] and log4j.cvss == 10.0 and log4j.status == "OPEN"
    assert log4j.title == "CVE-2021-44228: log4j-core 2.14.1" and log4j.hostname == "wz-web-01"
    assert ossl.status == "OPEN" and ossl.cvss == 7.5 and ossl.severity == "high"
    assert kern.status == "CLOSED" and kern.cvss == 4.6                       # OBSOLETE, cvss2 fallback
    assert kern.asset_external_id == "002"


@pytest.mark.parametrize("bad", ["9.8; DROP", "NaN", "inf", "", None, {"x": 1}])
def test_wazuh_cvss_is_safe_parsed(bad):
    v = wazuh.parse_vuln({"cve": "CVE-2021-1000", "cvss3_score": bad}, {"name": "h"})
    assert v.cvss is None


# ── sync behaviour ──
def test_vm_connectors_do_not_emit_alerts():
    for cls in (qualys.QualysConnector, openvas.OpenVASConnector, wazuh.WazuhConnector):
        assert cls.emits_alerts is False
    from scanner.connectors.tenable import TenableConnector
    from scanner.connectors.trellix import TrellixConnector
    from scanner.connectors.trendmicro import TrendMicroConnector
    assert TenableConnector.emits_alerts is False
    assert TrellixConnector.emits_alerts and TrendMicroConnector.emits_alerts


def test_sync_ignores_fetch_alerts_from_vm_connector(monkeypatch):
    with fresh_db() as db:
        fake = FakeConnector(assets=[NormAsset(hostname="a")], alerts=[NormAlert(hostname="a", title="x")],
                             emits_alerts=False)
        run_sync_with(db, "QUALYS_VMDR", fake, monkeypatch)
        assert db.query(AssetAlert).count() == 0


def test_qualys_end_to_end_fixed_host_scores_zero(monkeypatch):
    det, kb = load_fixture("qualys_detections.xml"), load_fixture("qualys_kb.xml")
    c = QualysConnector("https://q.invalid", {}, {"username": "u", "password": "p"})

    async def fake_get(path):
        return kb if "knowledge_base" in path else det
    monkeypatch.setattr(c, "_get", fake_get)
    with fresh_db() as db:
        cfg = run_sync_with(db, "QUALYS_VMDR", c, monkeypatch)
        assert cfg.last_sync_status == "ok" and cfg.last_sync_stats["alerts"] == 0
        db01 = db.query(Asset).filter(Asset.hostname == "db-01.corp.local").one()
        assert db01.risk_score == 0 and db01.active_alert_count == 0
        assert [(v.cve, v.status) for v in db01.vulns] == [("CVE-2021-44228", "CLOSED")]
        app = db.query(Asset).filter(Asset.hostname == "app-01.corp.local").one()
        assert app.risk_score > 0 and app.active_alert_count == 0
        assert db.query(AssetAlert).count() == 0


def test_trellix_fixture_still_produces_alerts_and_floor(monkeypatch):
    from scanner.connectors.trellix import parse_detection
    items = load_fixture("trellix_threats.json")["data"]
    with fresh_db() as db:
        fake = FakeConnector(alerts=[parse_detection(t) for t in items])
        run_sync_with(db, "TRELLIX_XDR", fake, monkeypatch)
        a = db.query(Asset).filter(Asset.hostname == "edr-01").one()
        assert a.risk_score >= 70 and a.active_alert_count == 1
        assert db.query(Asset).filter(Asset.hostname == "edr-02").one().active_alert_count == 0


# ── m0015 ──
def _legacy_db(tmp_path):
    from api.database import Base
    import api.asset_models  # noqa: F401
    eng = create_engine(f"sqlite:///{tmp_path}/legacy.db")
    Base.metadata.create_all(bind=eng)
    with eng.begin() as c:
        for aid, key, host in (("a1", "host:web", "web"), ("a2", "host:edr", "edr"), ("j1", "unknown:?", None)):
            c.execute(text("INSERT INTO assets (id, dedup_key, hostname, risk_score) VALUES (:i,:k,:h,70)"),
                      {"i": aid, "k": key, "h": host})
        for i, (aid, src) in enumerate([("a1", "qualys_vmdr"), ("a1", "wazuh"), ("a1", "tenable_io"),
                                        ("a1", "openvas_gvm"), ("a2", "trellix_xdr"), ("j1", "trellix_xdr")]):
            c.execute(text("INSERT INTO asset_alerts (id, asset_id, source, title, status) "
                           "VALUES (:i,:a,:s,'t','open')"), {"i": f"al{i}", "a": aid, "s": src})
        c.execute(text("INSERT INTO asset_vulns (id, asset_id, cve, status) VALUES ('v1','j1','CVE-2021-1','OPEN')"))
        c.execute(text("INSERT INTO asset_software (id, asset_id, name) VALUES ('s1','j1','x')"))
    return eng


def test_m0015_cleanup_moves_vm_alerts_and_junk_assets_once(tmp_path):
    from api.pentest_migrations import run
    from scanner.assets.service import recompute_if_pending
    eng = _legacy_db(tmp_path)

    def counts():
        with eng.connect() as c:
            return tuple(c.execute(text(q)).scalar() for q in (
                "SELECT COUNT(*) FROM asset_alerts", "SELECT COUNT(*) FROM asset_alerts_vm_backup",
                "SELECT COUNT(*) FROM assets", "SELECT COUNT(*) FROM asset_vulns",
                "SELECT COUNT(*) FROM asset_software"))
    run(eng)
    assert counts() == (1, 5, 2, 0, 0)          # only the EDR alert on a2 left; 4 VM + 1 junk alert backed up
    with eng.connect() as c:
        assert c.execute(text("SELECT id FROM asset_alerts_vm_backup ORDER BY id")).fetchall()
        assert c.execute(text("SELECT source FROM asset_alerts")).scalar() == "trellix_xdr"
        assert c.execute(text("SELECT 1 FROM pentest_schema_migrations "
                              "WHERE name='inventory_recompute_pending'")).first()
    assert recompute_if_pending(eng) == 2
    with eng.connect() as c:
        rs = dict(c.execute(text("SELECT id, risk_score FROM assets")).fetchall())
        assert rs["a1"] == 0 and rs["a2"] >= 70
        assert not c.execute(text("SELECT 1 FROM pentest_schema_migrations "
                                  "WHERE name='inventory_recompute_pending'")).first()
    before = counts()
    run(eng)
    assert counts() == before                   # second boot changes nothing
    assert recompute_if_pending(eng) == 0


# ── review fixes ──
def _two_qids_one_cve(order):
    def det(qid, status):
        return (f"<DETECTION><QID>{qid}</QID><TYPE>Confirmed</TYPE><SEVERITY>5</SEVERITY>"
                f"<STATUS>{status}</STATUS></DETECTION>")
    parts = {"open": det(100, "Active"), "fixed": det(200, "Fixed")}
    body = "".join(parts[k] for k in order)
    return ("<OUT><HOST><IP>10.0.0.1</IP><DNS>dup-host</DNS><DETECTION_LIST>" + body +
            "</DETECTION_LIST></HOST></OUT>")


_KB_TWO_QIDS = ("<KB><VULN_LIST><VULN><QID>100</QID><CVE_LIST><CVE><ID>CVE-2021-44228</ID></CVE></CVE_LIST>"
                "<CVSS><BASE>9.8</BASE></CVSS></VULN><VULN><QID>200</QID><CVE_LIST><CVE><ID>CVE-2021-44228</ID>"
                "</CVE></CVE_LIST><CVSS><BASE>9.8</BASE></CVSS></VULN></VULN_LIST></KB>")


@pytest.mark.parametrize("order", [("open", "fixed"), ("fixed", "open")])
def test_qualys_open_finding_wins_over_fixed_for_the_same_cve(monkeypatch, order):
    det = _two_qids_one_cve(order)
    c = QualysConnector("https://q.invalid", {}, {"username": "u", "password": "p"})

    async def fake_get(path):
        return _KB_TWO_QIDS if "knowledge_base" in path else det
    monkeypatch.setattr(c, "_get", fake_get)
    with fresh_db() as db:
        run_sync_with(db, "QUALYS_VMDR", c, monkeypatch)
        a = db.query(Asset).filter(Asset.hostname == "dup-host").one()
        assert [(v.cve, v.status) for v in a.vulns] == [("CVE-2021-44228", "OPEN")] and a.risk_score > 0


@pytest.mark.parametrize("order", [("VALID", "OBSOLETE"), ("OBSOLETE", "VALID")])
def test_wazuh_open_finding_wins_over_obsolete_for_the_same_cve(monkeypatch, order):
    agent = {"id": "001", "name": "wz-dup", "ip": "10.0.0.2"}
    items = [{"cve": "CVE-2021-44228", "name": f"pkg-{i}", "version": "1", "severity": "Critical",
              "cvss3_score": "10", "status": st} for i, st in enumerate(order)]
    with fresh_db() as db:
        run_sync_with(db, "WAZUH", FakeConnector(vulns=[wazuh.parse_vuln(v, agent) for v in items],
                                                 emits_alerts=False), monkeypatch)
        a = db.query(Asset).filter(Asset.hostname == "wz-dup").one()
        assert [(v.cve, v.status) for v in a.vulns] == [("CVE-2021-44228", "OPEN")]


def test_qualys_kb_failure_keeps_the_findings(monkeypatch):
    det = load_fixture("qualys_detections.xml")
    c = QualysConnector("https://q.invalid", {}, {"username": "u", "password": "p"})

    async def fake_get(path):
        if "knowledge_base" in path:
            raise RuntimeError("403 KnowledgeBase API not enabled")
        return det
    monkeypatch.setattr(c, "_get", fake_get)
    with fresh_db() as db:
        cfg = run_sync_with(db, "QUALYS_VMDR", c, monkeypatch)
        assert cfg.last_sync_status == "ok" and cfg.last_sync_stats["vulns"] > 0
        assert "knowledge base lookup failed" in cfg.last_sync_message
        db01 = db.query(Asset).filter(Asset.hostname == "db-01.corp.local").one()
        assert [(v.cve, v.status) for v in db01.vulns] == [("QID-100001", "CLOSED")]     # Fixed still closes


def test_qualys_kb_ids_ascii_digits_only(monkeypatch):
    from tests._inventory import run_async
    calls = []
    xml = ("<OUT><HOST><IP>10.0.0.1</IP><DETECTION_LIST><DETECTION><QID>١٢٣</QID><TYPE>Confirmed</TYPE>"
           "<SEVERITY>3</SEVERITY></DETECTION></DETECTION_LIST></HOST></OUT>")

    async def fake_get(path):
        calls.append(path)
        return xml
    c = QualysConnector("https://q.invalid", {}, {"username": "u", "password": "p"})
    monkeypatch.setattr(c, "_get", fake_get)
    run_async(c.fetch_vulns())
    assert not [p for p in calls if "knowledge_base" in p]


def test_wazuh_malformed_item_does_not_drop_the_agent(monkeypatch):
    from tests._inventory import run_async
    w = wazuh.WazuhConnector("https://w.invalid", {}, {"username": "u", "password": "p"})

    async def fake_get(path):
        if path.startswith("/agents"):
            return [{"id": "001", "name": "wz-1", "ip": "10.0.0.1"}]
        return ["junk", {"cve": ["CVE-1"], "name": "x"}, {"cve": "CVE-2021-44228", "name": "log4j", "version": "2",
                                                          "cvss3_score": "9.8", "detection_time": "2026-01-01T00:00:00Z",
                                                          "published": "2021-12-10T00:00:00Z"}]
    monkeypatch.setattr(w, "_get", fake_get)
    out = run_async(w.fetch_vulns())
    good = [v for v in out if v.vuln_id == "CVE-2021-44228"]
    assert len(good) == 1 and good[0].last_found is None and good[0].first_found == "2026-01-01T00:00:00Z"
    assert all(isinstance(v.vuln_id, (str, type(None))) for v in out)


def test_m0015_failed_backup_copy_loses_nothing_and_retries(tmp_path, monkeypatch):
    from api.pentest_migrations import m0015_inventory_vm_alerts_cleanup as m, run
    eng = _legacy_db(tmp_path)
    good = list(m.DDL)
    idx = next(i for i, d in enumerate(good) if d.startswith("INSERT INTO asset_alerts_vm_backup"))
    broken = list(good)
    broken[idx] = "INSERT INTO asset_alerts_vm_backup SELECT * FROM no_such_table"
    monkeypatch.setattr(m, "DDL", broken)
    run(eng)                                                  # the copy fails (error is logged, boot continues)
    with eng.connect() as c:
        assert c.execute(text("SELECT COUNT(*) FROM asset_alerts")).scalar() == 6          # nothing deleted
        assert c.execute(text("SELECT COUNT(*) FROM assets")).scalar() == 3
        assert not c.execute(text("SELECT 1 FROM pentest_schema_migrations WHERE name LIKE 'm0015%' "
                                  "OR name = 'inventory_recompute_pending'")).first()      # not marked done
    monkeypatch.setattr(m, "DDL", good)
    run(eng)                                                  # next boot completes the job
    with eng.connect() as c:
        assert c.execute(text("SELECT COUNT(*) FROM asset_alerts_vm_backup")).scalar() == 5
        assert c.execute(text("SELECT COUNT(*) FROM asset_alerts")).scalar() == 1
        assert c.execute(text("SELECT COUNT(*) FROM pentest_schema_migrations WHERE name = 'm0015_vm_alerts_cleanup'")).scalar() == 1
