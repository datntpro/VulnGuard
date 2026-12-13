"""Characterization of the inventory P1 behaviour that does not exist yet.

Every test here is ``xfail(strict=True)``: it fails today and describes the wanted behaviour. The PR that delivers
the behaviour removes the marker (a strict xfail that starts passing fails the suite, so the marker cannot be
forgotten). P1-15 deletes this file when it is empty.
"""
import pytest

from api.asset_models import Asset, AssetVuln
from scanner.assets.service import recompute_all, upsert_asset
from scanner.connectors.base import NormAsset, NormVuln
from tests._inventory import FakeConnector, client_as, fresh_db, run_sync_with

strict = pytest.mark.xfail(strict=True, reason="inventory P1: not implemented yet")


@strict
def test_post_assets_creates_a_manual_asset():
    c, _ = client_as("ANALYST")
    r = c.post("/api/assets", json={"hostname": "manual-char-01", "ip": "10.66.0.1"})
    assert r.status_code == 201


@strict
def test_assets_list_supports_search_and_total_header():
    c, _ = client_as("VIEWER")
    r = c.get("/api/assets", params={"q": "zzz-no-such-host", "limit": 5})
    assert r.status_code == 200 and r.json() == [] and r.headers.get("X-Total-Count") == "0"


@strict
def test_assets_export_csv_exists():
    c, _ = client_as("VIEWER")
    r = c.get("/api/assets/export.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")


@strict
def test_recompute_does_not_move_last_seen():
    with fresh_db() as db:
        a = upsert_asset(db, {"hostname": "seen-01", "ip": "10.66.1.1"}, "wazuh")
        db.commit()
        db.query(Asset).filter(Asset.id == a.id).update({"last_seen": __import__("datetime").datetime(2020, 1, 1)})
        db.commit()
        recompute_all(db)
        db.expire_all()
        assert db.get(Asset, a.id).last_seen.year == 2020


@strict
def test_host_scanned_without_a_previously_open_finding_closes_it(monkeypatch):
    host = NormAsset(hostname="rec-01", ip="10.66.2.1")
    v = NormVuln(hostname="rec-01", ip="10.66.2.1", vuln_id="CVE-2024-0001", cves=["CVE-2024-0001"], cvss=9.0,
                 severity="critical", external_id="1001")
    with fresh_db() as db:
        run_sync_with(db, "QUALYS_VMDR", FakeConnector(assets=[host], vulns=[v], emits_alerts=False), monkeypatch)
        run_sync_with(db, "QUALYS_VMDR", FakeConnector(assets=[host], vulns=[], emits_alerts=False), monkeypatch)
        assert db.query(AssetVuln).filter(AssetVuln.status == "OPEN").count() == 0
