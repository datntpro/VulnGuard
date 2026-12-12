"""Characterization tests for the asset-inventory P0 bugs.

Each test states the DESIRED behaviour and is ``xfail(strict=True)`` because the code does not do it yet.
The pull request that fixes the bug must remove its marker (strict mode turns an unexpected pass into a
failure, so nothing is silently left behind).
"""
import asyncio

import pytest

from api.asset_models import Asset
from scanner.assets.service import upsert_asset
from scanner.connectors.base import NormAlert, NormAsset
from tests._inventory import FakeConnector, fresh_db, load_fixture, make_config, run_async, run_sync_with


def _bug(label, fixed_by):
    return pytest.mark.xfail(strict=True, reason=f"{label}: fixed by {fixed_by}")


def test_sync_status_never_stays_running_after_exception(monkeypatch):
    import api.routes.connectors as routes
    from scanner.connectors import sync
    with fresh_db() as db:
        cfg = make_config(db)
        cid = cfg.id
        # two records without any host key collide on the same dedup key and poison the session
        fake = FakeConnector(alerts=[NormAlert(external_id="1", title="a"), NormAlert(external_id="2", title="b")])
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: fake)
        monkeypatch.setattr(routes, "SessionLocal", db.session_factory)
        run_async(routes._sync_bg(cid))
        db.expire_all()
        assert db.get(type(cfg), cid).last_sync_status in ("ok", "error")


def test_records_without_host_key_are_skipped(monkeypatch):
    with fresh_db() as db:
        fake = FakeConnector(alerts=[NormAlert(external_id="1", title="no host")])
        run_sync_with(db, "TRELLIX_XDR", fake, monkeypatch)
        assert db.query(Asset).filter(Asset.dedup_key.like("unknown:%")).count() == 0


@_bug("B2", "PR-3")
def test_qualys_fixed_detection_does_not_raise_risk(monkeypatch):
    from scanner.connectors.qualys import QualysConnector
    det, kb = load_fixture("qualys_detections.xml"), load_fixture("qualys_kb.xml")
    conn = QualysConnector("https://qualys.invalid", {}, {"username": "u", "password": "p"})

    async def fake_get(path):
        return kb if "knowledge_base" in path else det
    monkeypatch.setattr(conn, "_get", fake_get)
    with fresh_db() as db:
        run_sync_with(db, "QUALYS_VMDR", conn, monkeypatch)
        a = db.query(Asset).filter(Asset.hostname == "db-01.corp.local").one()
        assert a.risk_score == 0 and a.active_alert_count == 0
        # active VM findings are vulnerabilities, not EDR alerts: no alert floor on the asset
        b = db.query(Asset).filter(Asset.hostname == "app-01.corp.local").one()
        assert b.active_alert_count == 0


@_bug("B3", "PR-5")
def test_dhcp_ip_collision_keeps_two_assets():
    with fresh_db() as db:
        upsert_asset(db, {"hostname": "laptop-a", "ip": "10.9.0.5"}, "fortinac")
        upsert_asset(db, {"hostname": "laptop-b", "ip": "10.9.0.5"}, "fortinac")
        db.commit()
        assert {a.hostname for a in db.query(Asset).all()} == {"laptop-a", "laptop-b"}


@_bug("B3", "PR-5")
def test_short_name_and_fqdn_are_one_asset():
    with fresh_db() as db:
        upsert_asset(db, {"hostname": "web-01", "ip": "10.9.1.5"}, "wazuh")
        upsert_asset(db, {"hostname": "web-01.corp.local"}, "qualys_vmdr")
        db.commit()
        assert db.query(Asset).count() == 1


@_bug("B4", "PR-6")
def test_user_set_criticality_survives_resync():
    from api.asset_models import Criticality
    from tests._authutil import bearer, login, make_user, new_client
    from api.database import SessionLocal
    host = "char-user-field-01"
    db = SessionLocal()
    try:
        a = upsert_asset(db, {"hostname": host, "ip": "10.9.2.5"}, "fortinac")
        db.commit()
        aid = a.id
    finally:
        db.close()
    email, _ = make_user()
    c = new_client()
    h = bearer(login(c, email))
    assert c.patch(f"/api/assets/{aid}", json={"criticality": "LOW"}, headers=h).status_code == 200
    db = SessionLocal()
    try:
        upsert_asset(db, {"hostname": host, "criticality": "CRITICAL"}, "fortinac")
        db.commit()
        assert db.get(Asset, aid).criticality == Criticality.LOW
    finally:
        db.close()


@_bug("B5", "PR-7")
def test_analyst_cannot_delete_asset():
    from api.asset_models import Asset as A
    from api.auth_models import UserRole
    from api.database import SessionLocal
    from tests._authutil import bearer, login, make_user, new_client
    db = SessionLocal()
    try:
        a = upsert_asset(db, {"hostname": "char-rbac-01", "ip": "10.9.3.5"}, "fortinac")
        db.commit()
        aid = a.id
    finally:
        db.close()
    email, _ = make_user(UserRole.ANALYST)
    c = new_client()
    r = c.delete(f"/api/assets/{aid}", headers=bearer(login(c, email)))
    assert r.status_code == 403
