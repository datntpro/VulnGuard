"""User-set fields (criticality, exposure, owner, tags) are not overwritten by connector syncs."""
from uuid import uuid4

import pytest

from api.asset_models import Asset, Criticality, Exposure
from api.database import SessionLocal
from scanner.assets.service import upsert_asset
from tests._authutil import bearer, login, make_user, new_client


@pytest.fixture()
def admin():
    email, _ = make_user()
    c = new_client()
    return c, bearer(login(c, email))


def _new_asset(source="fortinac", **kw):
    host = "uf-" + uuid4().hex[:10]
    db = SessionLocal()
    try:
        a = upsert_asset(db, {"hostname": host, "ip": "10.77.0.1", "criticality": "MEDIUM", "exposure": "INTERNAL",
                              "owner": "nac-user", "tags": ["nac"], **kw}, source)
        db.commit()
        return host, a.id
    finally:
        db.close()


def _resync(host, **kw):
    db = SessionLocal()
    try:
        upsert_asset(db, {"hostname": host, "criticality": "CRITICAL", "exposure": "INTERNET", "owner": "vlan-user",
                          "tags": ["from-source"], "vlan": "dmz", **kw}, "fortinac")
        db.commit()
    finally:
        db.close()


def _get(aid):
    db = SessionLocal()
    try:
        a = db.get(Asset, aid)
        return a.criticality, a.exposure, a.owner, a.tags, a.vlan, a.sources, a.user_set_fields
    finally:
        db.close()


def test_unlocked_fields_follow_the_connector():
    host, aid = _new_asset()
    _resync(host)
    crit, expo, owner, tags, vlan, _, locked = _get(aid)
    assert (crit, expo, owner, vlan) == (Criticality.CRITICAL, Exposure.INTERNET, "vlan-user", "dmz")
    assert tags == ["from-source", "nac"] and not locked


def test_patched_fields_survive_resync(admin):
    c, h = admin
    host, aid = _new_asset()
    r = c.patch(f"/api/assets/{aid}", json={"criticality": "LOW", "exposure": "ISOLATED", "owner": "alice",
                                            "tags": ["pci"]}, headers=h)
    assert r.status_code == 200 and r.json()["user_set_fields"] == ["criticality", "exposure", "owner", "tags"]
    _resync(host)
    crit, expo, owner, tags, vlan, sources, _ = _get(aid)
    assert (crit, expo, owner, tags) == (Criticality.LOW, Exposure.ISOLATED, "alice", ["pci"])
    assert vlan == "dmz" and sources == ["fortinac"]          # unlocked data still updates


def test_only_patched_fields_are_locked(admin):
    c, h = admin
    host, aid = _new_asset()
    c.patch(f"/api/assets/{aid}", json={"criticality": "LOW"}, headers=h)
    _resync(host)
    crit, expo, owner, *_ = _get(aid)
    assert crit == Criticality.LOW and expo == Exposure.INTERNET and owner == "vlan-user"


def test_null_values_do_not_lock_a_field(admin):
    c, h = admin
    host, aid = _new_asset()
    r = c.patch(f"/api/assets/{aid}", json={"owner": None, "criticality": None, "exposure": None, "tags": None},
                headers=h)
    assert r.status_code == 200 and r.json()["owner"] is None and r.json()["user_set_fields"] == []
    assert r.json()["criticality"] == "MEDIUM" and r.json()["exposure"] == "INTERNAL" and r.json()["tags"] == ["nac"]
    _resync(host)                                        # nothing is locked: the connector fills every field again
    crit, expo, owner, *_ = _get(aid)
    assert (crit, expo, owner) == (Criticality.CRITICAL, Exposure.INTERNET, "vlan-user")


def test_release_fields_hands_value_back_on_next_sync(admin):
    c, h = admin
    host, aid = _new_asset()
    c.patch(f"/api/assets/{aid}", json={"criticality": "LOW", "owner": "alice"}, headers=h)
    r = c.patch(f"/api/assets/{aid}", json={"release_fields": ["criticality"]}, headers=h)
    assert r.json()["user_set_fields"] == ["owner"] and r.json()["criticality"] == "LOW"   # value stays until sync
    _resync(host)
    crit, _, owner, *_ = _get(aid)
    assert crit == Criticality.CRITICAL and owner == "alice"


def test_release_unknown_field_is_422(admin):
    c, h = admin
    _, aid = _new_asset()
    assert c.patch(f"/api/assets/{aid}", json={"release_fields": ["hostname"]}, headers=h).status_code == 422


def test_patch_that_changes_nothing_still_returns_the_asset(admin):
    c, h = admin
    _, aid = _new_asset()
    r = c.patch(f"/api/assets/{aid}", json={}, headers=h)
    assert r.status_code == 200 and r.json()["user_set_fields"] == []


def test_patch_committed_after_load_wins_over_a_stale_session():
    """The connector session loaded the asset before the PATCH committed: the lock is re-read."""
    host, aid = _new_asset()
    stale = SessionLocal()
    patcher = SessionLocal()
    try:
        a = stale.get(Asset, aid)
        assert not a.user_set_fields
        p = patcher.get(Asset, aid)
        p.criticality = Criticality.LOW
        p.user_set_fields = ["criticality"]
        patcher.commit()
        upsert_asset(stale, {"hostname": host, "criticality": "CRITICAL"}, "fortinac")
        stale.commit()
    finally:
        stale.close()
        patcher.close()
    assert _get(aid)[0] == Criticality.LOW
