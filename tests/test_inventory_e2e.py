"""End-to-end: every inventory P0 fix together. Five vendors synced into one database, then a legacy
(pre-fix) database booted twice through the real application start-up."""
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from api.asset_models import Asset, AssetAlert, AssetVuln
from api.connector_models import ConnectorConfig
from scanner.assets.scoring import band
from scanner.connectors import openvas, wazuh
from scanner.connectors.base import NormAsset, NormVuln, norm_status
from scanner.connectors.qualys import QualysConnector
from scanner.connectors.trellix import parse_detection
from tests._inventory import FakeConnector, fresh_db, load_fixture, run_sync_with

ROOT = Path(__file__).resolve().parents[1]


def _first(v):
    return (v[0] if v else None) if isinstance(v, list) else v


def _tenable_vuln(r):
    """Tenable export record (fixture, written from public API docs) → NormVuln; None without asset keys."""
    a, p = r.get("asset") or {}, r.get("plugin") or {}
    host = _first(a.get("fqdn")) or _first(a.get("hostname"))
    ip, mac = _first(a.get("ipv4")), _first(a.get("mac_address"))
    if not (host or ip or mac):
        return None
    cves = list(p.get("cve") or [])
    return NormVuln(hostname=host, ip=ip, mac=mac, cves=cves, vuln_id=cves[0] if cves else f"TENABLE-{p.get('id')}",
                    cvss=p.get("cvss3_base_score") or p.get("cvss_base_score"), severity=r.get("severity"),
                    status=norm_status(r.get("state"), ("fixed",)), title=p.get("name"),
                    external_id=str(p.get("id")))


def _sync_all(db, monkeypatch, extra_assets=()):
    from scanner.connectors.fortinac import FortiNACConnector  # noqa: F401  (kind exists)
    wz = load_fixture("wazuh_vulns.json")
    agents = {a["id"]: a for a in wz["agents"]}
    qd, qk = load_fixture("qualys_detections.xml"), load_fixture("qualys_kb.xml")
    q = QualysConnector("https://q.invalid", {}, {"username": "u", "password": "p"})

    async def qget(path):
        return qk if "knowledge_base" in path else qd
    monkeypatch.setattr(q, "_get", qget)
    tenable = [v for v in (_tenable_vuln(r) for r in load_fixture("tenable_vulns_export_chunk.json")) if v]
    plan = [
        ("TENABLE_IO", FakeConnector(vulns=tenable, emits_alerts=False)),
        ("QUALYS_VMDR", q),
        ("OPENVAS_GVM", FakeConnector(vulns=openvas.parse_results_xml(load_fixture("openvas_results_gmp22.xml")),
                                      emits_alerts=False)),
        ("WAZUH", FakeConnector(assets=[wazuh.parse_agent(a) for a in wz["agents"]],
                                vulns=[wazuh.parse_vuln(v, agents[aid]) for aid, vs in wz["vulns"].items()
                                       for v in vs], emits_alerts=False)),
        ("TRELLIX_XDR", FakeConnector(alerts=[parse_detection(t) for t in load_fixture("trellix_threats.json")["data"]])),
        ("FORTINAC", FakeConnector(assets=[NormAsset(hostname="laptop-a", ip="10.9.0.5"),
                                           NormAsset(hostname="laptop-b", ip="10.9.0.5"), *extra_assets])),
    ]
    return [run_sync_with(db, kind, conn, monkeypatch) for kind, conn in plan]


def _asset(db, host):
    return db.query(Asset).filter(Asset.hostname == host).one()


def test_five_vendors_one_inventory(monkeypatch):
    with fresh_db() as db:
        cfgs = _sync_all(db, monkeypatch)
        assert [c.last_sync_status for c in cfgs] == ["ok"] * 6, [c.last_sync_message for c in cfgs]
        names = sorted(a.hostname or a.dedup_key for a in db.query(Asset).all())
        assert names == sorted([
            "web-01.corp.local", "db-01.corp.local", "ip:10.0.1.30",            # tenable (+ qualys FQDN upgrade)
            "app-01.corp.local", "dns-only.corp.local", "ip:10.0.2.40",          # qualys
            "gvm-web-01", "ip:10.0.3.20",                                       # openvas (false positive skipped)
            "wz-web-01", "wz-db-01",                                            # wazuh
            "edr-01", "edr-02",                                                 # trellix
            "laptop-a", "laptop-b",                                             # DHCP pair stays two assets
        ])
        # only the EDR connector produced alerts
        assert {a.source for a in db.query(AssetAlert).all()} == {"trellix_xdr"}
        # db-01 (tenable short name, qualys FQDN) is one asset whose vulns are all closed
        db01 = _asset(db, "db-01.corp.local")
        assert sorted((v.cve, v.status) for v in db01.vulns) == [("CVE-2020-0001", "CLOSED"),
                                                                  ("CVE-2021-44228", "CLOSED")]
        assert db01.risk_score == 0 and band(db01.risk_score) == "INFO"
        # open KEV vulnerability from Tenable drives the web-01 score; still only vulns, no alert floor
        web = _asset(db, "web-01.corp.local")
        assert {v.cve: v.status for v in web.vulns} == {"CVE-2021-44228": "OPEN", "CVE-2022-0778": "OPEN"}
        assert web.active_alert_count == 0 and band(web.risk_score) == "HIGH"
        assert db.query(Asset).filter(Asset.dedup_key == "ip:10.0.1.30").one().vulns[0].cve == "TENABLE-10003"
        # OpenVAS / Wazuh
        assert sorted(v.cve for v in _asset(db, "gvm-web-01").vulns) == ["CVE-2021-44228", "CVE-2021-45046"]
        assert {v.cve: v.status for v in _asset(db, "wz-db-01").vulns} == {"CVE-2020-0001": "CLOSED"}
        assert _asset(db, "wz-db-01").risk_score == 0
        # EDR floor only where an alert is active
        assert _asset(db, "edr-01").risk_score >= 70 and _asset(db, "edr-02").risk_score == 0
        # a Qualys host seen only by IP never took another host's name
        assert db.query(Asset).filter(Asset.ip == "10.9.0.5").count() == 2


def test_user_locked_field_survives_a_second_full_sync(monkeypatch):
    with fresh_db() as db:
        _sync_all(db, monkeypatch)
        web = _asset(db, "web-01.corp.local")
        web.criticality, web.user_set_fields = "LOW", ["criticality"]
        db.commit()
        before = db.query(Asset).count()
        _sync_all(db, monkeypatch, extra_assets=[NormAsset(hostname="web-01.corp.local", criticality="CRITICAL",
                                                           vlan="dmz")])
        db.expire_all()
        web = _asset(db, "web-01.corp.local")
        assert web.criticality.value == "LOW" and web.vlan == "dmz"
        assert db.query(Asset).count() == before                      # nothing duplicated by the second pass
        assert db.query(AssetVuln).filter(AssetVuln.asset_id == web.id).count() == 2


# ── legacy database booted twice ──
def _boot(db_path: Path):
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{db_path}", "AUTH_ENABLED": "true", "APP_ENV": "development",
           "AI_CONFIG_FILE": str(db_path.parent / "ai.json"), "VULNGUARD_SETUP_TOKEN": "t",
           "PYTHONPATH": str(ROOT)}
    r = subprocess.run([sys.executable, "-c", "import api.main"], cwd=str(ROOT), env=env,
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr[-2000:]


def _snapshot(db_path: Path):
    c = sqlite3.connect(db_path)
    out = {}
    for t in ("assets", "asset_alerts", "asset_alerts_vm_backup", "asset_vulns", "asset_software", "connectors",
              "pentest_schema_migrations"):
        out[t] = sorted(map(repr, c.execute(f"SELECT * FROM {t}").fetchall()))     # nosec B608 (constant names)
    c.close()
    return out


def test_legacy_database_boots_twice_and_second_boot_changes_nothing(tmp_path):
    db_path = tmp_path / "legacy.db"
    c = sqlite3.connect(db_path)
    c.executescript((ROOT / "tests" / "fixtures" / "inventory" / "legacy_c819287_schema.sql").read_text())
    c.executescript("""
    INSERT INTO assets (id, dedup_key, hostname, ip, risk_score, active_alert_count, criticality, exposure) VALUES
      ('a-vm',  'host:app-01', 'app-01', '10.0.0.1', 70, 3, 'MEDIUM', 'UNKNOWN'),
      ('a-edr', 'host:edr-01', 'edr-01', '10.0.0.2', 75, 1, 'MEDIUM', 'UNKNOWN'),
      ('a-short', 'host:web-01', 'web-01', '10.0.0.3', 0, 0, 'MEDIUM', 'UNKNOWN'),
      ('a-fqdn',  'host:web-01.corp.local', 'WEB-01.corp.local', '10.0.0.4', 0, 0, 'MEDIUM', 'UNKNOWN'),
      ('a-junk', 'unknown:?', NULL, NULL, 70, 2, 'MEDIUM', 'UNKNOWN');
    INSERT INTO asset_alerts (id, asset_id, source, title, status) VALUES
      ('al1','a-vm','qualys_vmdr','QID 1','Active'), ('al2','a-vm','tenable_io','p','OPEN'),
      ('al3','a-vm','wazuh','CVE-2021-1','VALID'), ('al4','a-edr','trellix_xdr','Ransomware','open'),
      ('al5','a-junk','tenable_io','x','OPEN');
    INSERT INTO asset_vulns (id, asset_id, cve, status) VALUES ('v1','a-junk','CVE-2021-2','OPEN'),
      ('v2','a-vm','CVE-2021-3',NULL);
    INSERT INTO asset_software (id, asset_id, name) VALUES ('s1','a-junk','x');
    INSERT INTO connectors (id, name, kind, enabled, last_sync_status) VALUES
      ('c1','stuck','QUALYS_VMDR',1,'running');
    """)
    c.commit()
    c.close()
    _boot(db_path)
    c = sqlite3.connect(db_path)
    cols = lambda t: {r[1] for r in c.execute(f"PRAGMA table_info({t})")}               # noqa: E731  # nosec B608
    assert {"external_id", "first_seen", "last_seen", "closed_at"} <= cols("asset_vulns")
    assert {"hostname_short", "user_set_fields"} <= cols("assets")
    assert c.execute("SELECT COUNT(*) FROM asset_alerts_vm_backup").fetchone()[0] == 4
    assert [r[0] for r in c.execute("SELECT id FROM asset_alerts")] == ["al4"]
    assert c.execute("SELECT COUNT(*) FROM assets WHERE dedup_key LIKE 'unknown:%'").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM asset_vulns WHERE asset_id='a-junk'").fetchone()[0] == 0
    assert c.execute("SELECT last_sync_status FROM connectors").fetchone()[0] == "error"
    assert dict(c.execute("SELECT id, hostname_short FROM assets")) == {
        "a-vm": "app-01", "a-edr": "edr-01", "a-short": "web-01", "a-fqdn": "web-01"}
    risk = dict(c.execute("SELECT id, risk_score FROM assets"))
    assert risk["a-vm"] < 35 and risk["a-edr"] >= 70   # VM alerts gone: only the open vuln scores
    assert c.execute("SELECT status FROM asset_vulns WHERE id='v2'").fetchone()[0] == "OPEN"
    c.close()
    first = _snapshot(db_path)
    _boot(db_path)
    assert _snapshot(db_path) == first
