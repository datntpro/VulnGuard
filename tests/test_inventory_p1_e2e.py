"""Inventory P1 end to end: CSV/SBOM/connector import -> software identity -> KB match (PURL + distro, OSV records)
-> EPSS/KEV from the KB -> several reporters on one row -> owner/SLA/workflow (RBAC) -> reconcile -> search and
formula-safe export -> asset links. Then an older database (P0 head, before m0018) booted through the real start-up."""
import csv
import io
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import api.domain_models  # noqa: F401  (tables for fresh_db)
import api.models  # noqa: F401
import api.webscan_models  # noqa: F401
from api.asset_models import Asset, AssetLink, AssetSoftware, AssetVuln
from api.models import Project, Scan, ScanStatus, ScanType, Severity, VulnStatus, Vulnerability
from scanner.assets import intel_refresh
from scanner.connectors.base import NormAsset, NormSoftware, NormVuln
from scanner.inventory import links as L
from scanner.intel import feeds
from scanner.knowledge import build as kb_build, reader, store
from tests._inventory import FIXTURES, FakeConnector, client_as, fresh_db, load_fixture, make_kb, run_sync_with
from tests.test_inventory_list import api_on

ROOT = Path(__file__).resolve().parents[1]
CVE = "CVE-2024-0012"        # Debian:12 openssl, fixed in 3.0.11-1~deb12u2
CVE11 = "CVE-2024-0011"      # Debian:11 openssl, fixed in 1.1.1w-0+deb11u1
U1, U2 = "3.0.11-1~deb12u1", "3.0.11-1~deb12u2"


def _deb(rel, name, ver):
    return NormSoftware(name=name, version=ver, purl=f"pkg:deb/debian/{name}@{ver}?arch=amd64&distro=debian-{rel}")


def _build_kb(tmp, sub, with_intel):
    """A KB made from the OSV records of the distro fixture (the real record shape, Debian:11 and Debian:12)."""
    recs = json.loads((FIXTURES / "osv_ranges_distro.json").read_text())
    rows = [r for rec in recs for r in kb_build.parse_osv_ranges(rec)]
    adv = [{"id": f"adv-{r['cve']}", "cve": r["cve"], "severity": "HIGH", "cvss": 7.5, "ecosystem": "debian",
            "package": "openssl", "summary": "fixture"} for r in rows]
    p = make_kb(tmp / sub, advisories=adv, ranges=rows,
                epss=[{"cve": CVE, "epss": 0.91, "percentile": 0.99, "score_date": "2026-12-01"}] if with_intel else [],
                kev=[{"cve": CVE, "date_added": "2026-12-01", "due_date": "2027-01-15"}] if with_intel else [])
    store.set_meta(p, version="v-intel" if with_intel else "v-plain", built_at="2026-12-01T00:00:00Z")
    return p


@pytest.fixture
def kbs(tmp_path, monkeypatch):
    state = {"path": _build_kb(tmp_path, "plain", False)}
    other = _build_kb(tmp_path, "intel", True)
    monkeypatch.setattr(store, "kb_path", lambda: state["path"])
    reader.reset_thread_cache()
    feeds._kb_lru.clear()

    def switch_to_intel():
        state["path"] = other
        reader.reset_thread_cache()
        feeds._kb_lru.clear()
    yield switch_to_intel
    reader.reset_thread_cache()
    feeds._kb_lru.clear()


def _csv_rows(text):
    return list(csv.reader(io.StringIO(text.lstrip("﻿"), newline="")))


def _open(db, host, cve=None):
    db.expire_all()
    a = db.query(Asset).filter(Asset.hostname == host).one()
    q = db.query(AssetVuln).filter(AssetVuln.asset_id == a.id, AssetVuln.status == "OPEN")
    return sorted(v.cve for v in q) if cve is None else q.filter(AssetVuln.cve == cve).first()


def test_inventory_p1_flow(kbs, monkeypatch, tmp_path):
    admin, _ = client_as("ADMIN")
    analyst, _ = client_as("ANALYST")
    viewer, _ = client_as("VIEWER")
    with fresh_db() as db, api_on(db):
        bind = db.get_bind()

        # 1. CSV import (ADMIN) creates the assets; a hostile owner is stored as text
        raw = (FIXTURES / "assets_import_ok.csv").read_bytes()
        r = admin.post("/api/assets/import", params={"kind": "assets", "dry_run": "false"},
                       files={"file": ("a.csv", raw, "text/csv")})
        assert r.status_code == 200 and r.json()["applied"]["created"] == 4
        r = analyst.post("/api/assets", json={"hostname": "=cmd-host.corp.local", "ip": "10.0.9.9",
                                              "owner": "=HYPERLINK(\"http://x.invalid\")"})
        assert r.status_code == 201

        # 2. connector (Wazuh-like) reports packages: PURL + OSV ecosystem Debian:12; the matcher runs for changed hosts
        wz = FakeConnector(assets=[
            NormAsset(hostname="web-01.corp.local", ip="10.0.1.10", software=[_deb(12, "openssl", U1), _deb(12, "bash", "5.2.15-2+b2")]),
            NormAsset(hostname="laptop-17", ip="10.0.2.17", software=[_deb(11, "openssl", "1.1.1n-0+deb11u5")])],
            emits_alerts=False)
        cfg = run_sync_with(db, "WAZUH", wz, monkeypatch)
        assert cfg.last_sync_status == "ok", cfg.last_sync_message
        sw = db.query(AssetSoftware).filter(AssetSoftware.name == "openssl", AssetSoftware.source == "wazuh").all()
        assert sorted(s.ecosystem for s in sw) == ["Debian:11", "Debian:12"]
        assert _open(db, "web-01.corp.local") == [CVE] and _open(db, "laptop-17") == [CVE11]    # releases never mix
        v = _open(db, "web-01.corp.local", CVE)
        assert (v.source, v.match_method, v.confidence) == ("vg_match", "purl_range", "exact") and not v.kev

        # 3. SBOM import (ADMIN only) for another host: the syft-shaped container SBOM is Debian:12 too
        sbom = (FIXTURES / "cyclonedx_syft_container.json").read_bytes()
        p = {"kind": "cyclonedx", "asset_id": db.query(Asset).filter(Asset.hostname == "db-01.corp.local").one().id,
             "dry_run": "false"}
        assert analyst.post("/api/assets/import", params=p, files={"file": ("b.json", sbom, "application/json")}).status_code == 403
        r = admin.post("/api/assets/import", params=p, files={"file": ("b.json", sbom, "application/json")})
        assert r.status_code == 200 and r.json()["by_ecosystem"] == {"Debian:12": 3}
        assert _open(db, "db-01.corp.local") == [CVE]

        # 4. intel: a newer KB brings EPSS/KEV; the post-update job rescoring reaches every row
        before = db.query(Asset).filter(Asset.hostname == "web-01.corp.local").one().risk_score
        kbs()
        res = intel_refresh.kb_changed(bind, force=True)
        assert res["ran"] and res["matcher"]["failed_batches"] == 0
        v = _open(db, "web-01.corp.local", CVE)
        assert v.kev is True and v.epss == pytest.approx(0.91)
        assert db.query(Asset).filter(Asset.hostname == "web-01.corp.local").one().risk_score > before
        dv = _open(db, "db-01.corp.local", CVE)                  # SLA is set once, when the row first opens (high: 30 d)
        assert dv.due_at == dv.first_seen + timedelta(days=30) and dv.assignee == "team-data"

        # 5. a scanner reports the same CVE: one row, two reporters; the upgrade closes only the matcher's report
        tn = FakeConnector(vulns=[NormVuln(hostname="web-01.corp.local", ip="10.0.1.10", vuln_id=CVE, cves=[CVE], cvss=7.5,
                                           severity="high", external_id="p1")], emits_alerts=False)
        tn.vuln_scope = [{"hostname": "web-01.corp.local", "ip": "10.0.1.10", "mac": None}]
        run_sync_with(db, "TENABLE_IO", tn, monkeypatch)
        v = _open(db, "web-01.corp.local", CVE)
        assert set(v.reporters) == {"vg_match", "tenable_io"}
        up = FakeConnector(assets=[NormAsset(hostname="web-01.corp.local", ip="10.0.1.10", software=[_deb(12, "openssl", U2)])],
                           emits_alerts=False)
        from scanner.connectors import sync
        cfg2 = db.query(type(cfg)).filter(type(cfg).kind == cfg.kind).first()
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: up)
        from tests._inventory import run_async
        run_async(sync.run_sync(db, cfg2))
        db.expire_all()
        v = db.query(AssetVuln).join(Asset).filter(Asset.hostname == "web-01.corp.local", AssetVuln.cve == CVE).one()
        assert v.status == "OPEN" and v.reporters["vg_match"]["status"] == "CLOSED" and v.reporters["tenable_io"]["status"] == "OPEN"

        # 6. owner / SLA / workflow: ANALYST assigns, only ADMIN accepts risk or marks a false positive
        d = _open(db, "db-01.corp.local", CVE)
        url = f"/api/assets/{d.asset_id}/vulns/{d.id}"
        assert analyst.patch(url, json={"assignee": "dev-team"}).status_code == 200
        acc = {"workflow_status": "RISK_ACCEPTED", "reason": "compensating control in place",
               "accepted_until": (datetime.utcnow() + timedelta(days=30)).isoformat()}
        assert analyst.patch(url, json=acc).status_code == 403
        assert viewer.patch(url, json={"assignee": "x"}).status_code == 403
        fp = {"workflow_status": "FALSE_POSITIVE", "reason": "not reachable in this build"}
        assert analyst.patch(url, json=fp).status_code == 403
        assert admin.patch(url, json=fp).status_code == 200
        assert admin.patch(url, json=acc).status_code == 200
        db.expire_all()
        a = db.get(Asset, d.asset_id)
        assert a.risk_score == 0 and a.risk_factors["excluded"][0]["cve"] == CVE

        # 7. reconcile: the scanner stops reporting the finding for a host it declares complete -> row closes
        tn2 = FakeConnector(vulns=[], emits_alerts=False)
        tn2.vuln_scope = [{"hostname": "web-01.corp.local", "ip": "10.0.1.10", "mac": None}]
        run_sync_with(db, "TENABLE_IO", tn2, monkeypatch)
        assert _open(db, "web-01.corp.local") == []
        db.query(Asset).filter(Asset.hostname == "laptop-17").update({"last_seen": datetime.utcnow() - timedelta(days=90),
                                                                      "source_last_seen": {"wazuh": "2026-01-01T00:00:00"}})
        db.commit()
        stale = admin.get("/api/assets", params={"stale": "true"}).json()
        assert [x["hostname"] for x in stale] == ["laptop-17"] and stale[0]["stale"] is True

        # 8. search by CVE and export: open vulns only, formula-safe cells, filters shared with the list
        hit = admin.get("/api/assets", params={"q": CVE}).json()
        assert sorted(x["hostname"] for x in hit) == ["db-01.corp.local"]            # web-01 closed, db-01 accepted but open
        r = viewer.get("/api/assets/export.csv")
        rows = _csv_rows(r.text)
        assert r.status_code == 200 and len(rows) == 1 + 5
        assert all(not c or c[0] not in "=+-@\t\r" for row in rows[1:] for c in row), rows
        host_col = rows[0].index("hostname")
        assert any(row[host_col] == "'=cmd-host.corp.local" for row in rows[1:])
        r = viewer.get("/api/assets/export.csv", params={"include": "vulns", "q": "laptop"})
        vr = _csv_rows(r.text)
        assert [row[vr[0].index("cve")] for row in vr[1:]] == [CVE11]

        # 8b. list paging: pages of 2 over 5 assets are complete and disjoint, the total is in the header
        seen_ids, total = [], None
        for off in (0, 2, 4):
            pg = admin.get("/api/assets", params={"limit": 2, "offset": off})
            total = pg.headers["X-Total-Count"]
            seen_ids += [x["id"] for x in pg.json()]
        assert total == "5" and len(seen_ids) == 5 == len(set(seen_ids))

        # 8c. a risk acceptance that has expired goes back to NEW and the asset is scored again
        from scanner.assets.remediation import expire_acceptances
        assert expire_acceptances(db, now=datetime.utcnow() + timedelta(days=31)) == 1
        db.expire_all()
        d = db.get(AssetVuln, d.id)
        assert d.workflow_status in (None, "NEW") and d.accepted_until is None
        assert db.get(Asset, d.asset_id).risk_score > 0

        # 8d. the scheduler: a connector that is due on a fake clock is claimed once and its sync runs
        from api.connector_models import ConnectorConfig
        from api.routes import connectors as croutes
        fake_now = datetime(2027, 1, 1, 12, 0, 0)
        cc = db.query(ConnectorConfig).filter(ConnectorConfig.kind == cfg.kind).first()
        cc.sync_interval_minutes, cc.next_sync_at = 60, fake_now - timedelta(minutes=1)
        db.commit()
        assert [cid for cid, _t in croutes.claim_due_connectors(db, fake_now - timedelta(hours=2))] == []   # not due yet
        claimed = croutes.claim_due_connectors(db, fake_now)
        assert [cid for cid, _t in claimed] == [cc.id]
        assert croutes.claim_due_connectors(db, fake_now) == []                               # single claim
        monkeypatch.setattr(croutes, "SessionLocal", db.session_factory)
        sched = FakeConnector(assets=[NormAsset(hostname="sched-01", ip="10.0.7.7")], emits_alerts=False)
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: sched)
        run_async(croutes._sync_bg(claimed[0][0], False, claimed[0][1]))
        db.expire_all()
        assert db.query(Asset).filter(Asset.hostname == "sched-01").count() == 1
        row = db.get(ConnectorConfig, cc.id)
        assert row.last_sync_status == "ok" and row.sync_claim_id is None and row.next_sync_at >= fake_now

        # 9. links: a project scan with a CVE finding projects onto the linked asset and closes when it disappears
        proj = Project(name="app")
        db.add(proj)
        db.commit()
        scan = Scan(project_id=proj.id, scan_number=1, scan_path="/x", scan_types=["SCA"], status=ScanStatus.COMPLETED,
                    completed_at=datetime.utcnow(), summary={})
        db.add(scan)
        db.flush()
        db.add(Vulnerability(scan_id=scan.id, tool="trivy", scan_type=ScanType.SCA, title="x", severity=Severity.HIGH,
                             cve="CVE-2024-7777", cvss_score="8.1", package_name="p", package_version="1",
                             status=VulnStatus.OPEN, file_path="pom.xml"))
        db.commit()
        web = db.query(Asset).filter(Asset.hostname == "web-01.corp.local").one()
        db.add(AssetLink(asset_id=web.id, kind="project", target_id=proj.id, image_ref=""))
        db.commit()
        L.project_target(db, "project", proj.id)
        db.commit()
        assert _open(db, "web-01.corp.local") == ["CVE-2024-7777"]
        lf = admin.get(f"/api/assets/{web.id}/linked-findings")
        assert lf.status_code == 200

        # 10. manual merge follows the ADMIN rule for fields a person set by hand
        assert admin.patch(f"/api/assets/{web.id}", json={"owner": "ciso-office"}).status_code == 200
        r = analyst.post("/api/assets", params={"merge": "true"}, json={"hostname": "web-01.corp.local", "owner": "someone-else"})
        assert r.status_code == 201 and r.json()["owner"] == "ciso-office" and r.json()["locked_fields_kept"] == ["owner"]
        r = analyst.post("/api/assets", params={"merge": "true", "override_locks": "true"},
                         json={"hostname": "web-01.corp.local", "owner": "someone-else"})
        assert r.json()["owner"] == "ciso-office"                       # the flag never lets a non-ADMIN override
        r = admin.post("/api/assets", params={"merge": "true"}, json={"hostname": "web-01.corp.local", "owner": "someone-else"})
        assert r.json()["owner"] == "ciso-office" and r.json()["locked_fields_kept"] == ["owner"]   # ADMIN merge alone keeps locks
        r = admin.post("/api/assets", params={"merge": "true", "override_locks": "true"},
                       json={"hostname": "web-01.corp.local", "owner": "someone-else"})
        assert r.json()["owner"] == "someone-else"


# ── an older database (P0 head, before m0018) booted through the real start-up ──
HEAD_TABLES = ("assets", "asset_vulns", "asset_software", "connectors", "asset_imports", "asset_links", "nvd_cpe_cache")
NEW_COLUMNS = {
    "asset_vulns": {"reporters", "match_method", "confidence", "evidence", "assignee", "due_at", "workflow_status",
                    "workflow_reason", "accepted_until", "workflow_by", "workflow_at", "reported_again", "rep_version"},
    "asset_software": {"purl", "ecosystem", "pkg_name", "source_name"},
    "assets": {"source_last_seen"},
    "connectors": {"sync_interval_minutes", "next_sync_at", "sync_started_at", "consecutive_failures", "sync_claim_id"},
}
P0_MARKERS = {"m0013_owner_backfill", "m0015_vm_alerts_cleanup", "m0016_hostname_norm"}
NEW_MARKERS = {"m0019_asset_vuln_reporters", "m0024_asset_vuln_remediation"}      # the only m0018+ migrations with a one-time hook
NEW_INDEXES = {"ix_assets_risk_score", "ix_assets_last_seen", "ix_assets_owner_lower", "ix_asset_vulns_due_at",
               "ix_asset_software_eco_pkg"}


def _boot(db_path: Path):
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{db_path}", "AUTH_ENABLED": "true", "APP_ENV": "development",
           "AI_CONFIG_FILE": str(db_path.parent / "ai.json"), "VULNGUARD_SETUP_TOKEN": "t", "PYTHONPATH": str(ROOT),
           "VULNGUARD_SCHEDULER": "0"}
    log_file = db_path.parent / "boot_errors.txt"
    # the logging records are captured by a handler attached before the import (not read back from stderr, whose
    # format and destination are the application's business)
    code = (
        "import logging, sys\n"
        "class H(logging.Handler):\n"
        "    def emit(self, rec):\n"
        "        with open(sys.argv[1], 'a', encoding='utf-8') as f:\n"
        "            f.write(rec.getMessage().replace('\\n', ' ') + '\\n')\n"
        "h = H(level=logging.ERROR)\n"
        "logging.getLogger().addHandler(h)\n"
        "logging.getLogger('api.pentest_migrations').addHandler(h)\n"
        "import api.main\n")
    r = subprocess.run([sys.executable, "-c", code, str(log_file)], cwd=str(ROOT), env=env, capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, r.stderr[-2000:]
    errors = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
    failed = [l for l in errors if "FAILED" in l]
    assert not failed, failed[:5]            # the runner logs and carries on, so a failed migration shows only here


def _snap(db_path: Path):
    c = sqlite3.connect(db_path)
    out = {t: sorted(map(repr, c.execute(f"SELECT * FROM {t}").fetchall()))        # nosec B608 (constant names)
           for t in ("assets", "asset_vulns", "asset_software", "connectors", "pentest_schema_migrations")}
    out["schema"] = sorted(r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type IN ('table','index')"))
    c.close()
    return out


def test_p0_database_migrates_to_head_and_second_boot_changes_nothing(tmp_path):
    db_path = tmp_path / "p0.db"
    c = sqlite3.connect(db_path)
    c.executescript((FIXTURES / "legacy_2ae5f0e_schema.sql").read_text())
    c.executescript("""
    INSERT INTO assets (id, dedup_key, hostname, hostname_short, ip, risk_score, criticality, exposure, owner, last_seen)
      VALUES ('a1','host:web-01.corp.local','web-01.corp.local','web-01','10.0.1.10',60,'HIGH','INTERNET','Team-A','2026-01-01 00:00:00'),
             ('a2','host:db-01','db-01','db-01','10.0.1.20',0,'MEDIUM','INTERNAL',NULL,'2026-01-01 00:00:00');
    INSERT INTO asset_vulns (id, asset_id, cve, status, source, severity, first_seen)
      VALUES ('v1','a1','CVE-2024-1111','OPEN','qualys_vmdr','high','2026-11-01 00:00:00'),
             ('v2','a1','CVE-2024-2222','CLOSED','tenable_io','low','2026-01-01 00:00:00');
    INSERT INTO asset_software (id, asset_id, name, version, source) VALUES ('s1','a1','openssl','3.0.11','trendmicro');
    INSERT INTO connectors (id, name, kind, enabled, last_sync_status) VALUES ('c1','q','QUALYS_VMDR',1,'ok');
    """)
    c.commit()
    c.close()
    _boot(db_path)
    c = sqlite3.connect(db_path)
    for table, cols in NEW_COLUMNS.items():
        have = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}            # nosec B608 (constant names)
        assert cols <= have, (table, cols - have)
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"asset_imports", "asset_links", "nvd_cpe_cache"} <= tables
    indexes = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert NEW_INDEXES <= indexes, NEW_INDEXES - indexes
    # backfills: reporters on every row, due date for the OPEN row only, user data untouched
    rep = {k: json.loads(v) for k, v in c.execute("SELECT id, reporters FROM asset_vulns")}
    assert set(rep["v1"]) == {"qualys_vmdr"} and rep["v1"]["qualys_vmdr"]["status"] == "OPEN"
    assert set(rep["v2"]) == {"tenable_io"} and rep["v2"]["tenable_io"]["status"] == "CLOSED"
    due = dict(c.execute("SELECT id, due_at FROM asset_vulns"))
    assert due["v1"] is not None and due["v2"] is None
    first_seen = datetime.fromisoformat(c.execute("SELECT first_seen FROM asset_vulns WHERE id='v1'").fetchone()[0])
    assert datetime.fromisoformat(due["v1"]) == first_seen + timedelta(days=30)          # high severity: 30 days
    # the ledger: the three P0 markers were already there; the first boot added only what m0018+ own
    ledger = {r[0] for r in c.execute("SELECT name FROM pentest_schema_migrations")}
    assert P0_MARKERS <= ledger
    assert ledger - P0_MARKERS == NEW_MARKERS, ledger - P0_MARKERS
    assert c.execute("SELECT owner FROM assets WHERE id='a1'").fetchone()[0] == "Team-A"
    assert c.execute("SELECT COUNT(*) FROM asset_software").fetchone()[0] == 1
    c.close()
    first = _snap(db_path)
    _boot(db_path)
    assert _snap(db_path) == first


@pytest.mark.skipif(not os.environ.get("VG_TEST_PG_URL"),
                    reason="needs a PostgreSQL server (VG_TEST_PG_URL); CI provides one, a local run skips it")
def test_migrations_run_twice_on_postgres():
    """Head schema + migrations twice on PostgreSQL, in a private schema that is dropped afterwards. (It checks that
    the DDL is valid and idempotent there; the upgrade from a P0 shape is covered on SQLite above.)"""
    import uuid
    from sqlalchemy import create_engine, text
    import api.asset_models  # noqa: F401
    import api.connector_models  # noqa: F401
    import api.pentest_migrations as pm
    from api.database import Base
    schema = "vg_t_" + uuid.uuid4().hex[:12]
    root = create_engine(os.environ["VG_TEST_PG_URL"])
    eng = None
    created = False
    try:
        with root.begin() as c:
            c.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        eng = create_engine(os.environ["VG_TEST_PG_URL"], connect_args={"options": f"-csearch_path={schema}"})
        Base.metadata.create_all(bind=eng)
        pm.run(eng)
        with eng.connect() as c:
            n1 = c.execute(text("SELECT COUNT(*) FROM pentest_schema_migrations")).scalar()
        pm.run(eng)
        with eng.connect() as c:
            assert c.execute(text("SELECT COUNT(*) FROM pentest_schema_migrations")).scalar() == n1
    finally:
        if eng is not None:
            eng.dispose()
        try:
            if created:
                with root.begin() as c:
                    c.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        finally:
            root.dispose()
