"""Asset routes: RBAC, audit events, input limits (inventory P0 PR-7)."""
import logging
import time

import pytest
from fastapi.testclient import TestClient

from api.asset_models import Asset
from api.auth_models import UserRole
from api.config import settings
from api.database import SessionLocal
from api.main import app
from scanner.assets.service import cap_owner, cap_tags, upsert_asset
from tests._authutil import bearer, login, make_user, new_client

AUDIT = "vulnguard.audit.assets"


def _asset(host):
    db = SessionLocal()
    try:
        a = upsert_asset(db, {"hostname": host, "ip": "10.77.%d.%d" % (len(host) % 200, hash(host) % 200)}, "fortinac")
        db.commit()
        return a.id
    finally:
        db.close()


def _client(role):
    email, _ = make_user(role)
    c = new_client()
    return c, bearer(login(c, email)), email


def _audit_lines(caplog):
    return [r.getMessage() for r in caplog.records if r.name == AUDIT]


def test_analyst_patch_ok_and_audited(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    aid = _asset("rt-patch-01")
    c, h, email = _client(UserRole.ANALYST)
    r = c.patch(f"/api/assets/{aid}", json={"criticality": "HIGH", "owner": "team-a", "tags": ["PCI", "pci", "db"]},
                headers=h)
    assert r.status_code == 200
    assert r.json()["tags"] == ["PCI", "db"]
    lines = _audit_lines(caplog)
    assert len(lines) == 1
    assert lines[0].startswith("asset.patch ") and email in lines[0] and "criticality='MEDIUM->HIGH'" in lines[0]
    assert f"asset_id='{aid}'" in lines[0] and "outcome='ok'" in lines[0]


def test_audit_lists_every_changed_field_even_with_long_owner(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    aid = _asset("rt-longaudit-01")
    c, h, _ = _client(UserRole.ANALYST)
    r = c.patch(f"/api/assets/{aid}", json={"owner": "o" * 200, "tags": [f"tag{i}" for i in range(50)]}, headers=h)
    assert r.status_code == 200
    line = _audit_lines(caplog)[0]
    assert "fields='owner,tags'" in line and "tags_added=" in line and "owner_new=" in line


def test_viewer_patch_forbidden():
    aid = _asset("rt-viewer-01")
    c, h, _ = _client(UserRole.VIEWER)
    assert c.patch(f"/api/assets/{aid}", json={"owner": "x"}, headers=h).status_code == 403


def test_admin_delete_audited_with_counts(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    aid = _asset("rt-del-01")
    c, h, _ = _client(UserRole.ADMIN)
    assert c.delete(f"/api/assets/{aid}", headers=h).status_code == 204
    db = SessionLocal()
    try:
        assert db.get(Asset, aid) is None
    finally:
        db.close()
    lines = _audit_lines(caplog)
    assert len(lines) == 1 and lines[0].startswith("asset.delete ")
    assert "vulns=" in lines[0] and "alerts=" in lines[0] and "software=" in lines[0] and "hostname='rt-del-01'" in lines[0]


def test_analyst_delete_and_recompute_forbidden(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    aid = _asset("rt-analyst-del-01")
    c, h, _ = _client(UserRole.ANALYST)
    assert c.delete(f"/api/assets/{aid}", headers=h).status_code == 403
    assert c.post("/api/assets/recompute", headers=h).status_code == 403
    assert _audit_lines(caplog) == []
    db = SessionLocal()
    try:
        assert db.get(Asset, aid) is not None
    finally:
        db.close()


def test_admin_recompute_audited(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    _asset("rt-recompute-01")
    c, h, _ = _client(UserRole.ADMIN)
    r = c.post("/api/assets/recompute", headers=h)
    assert r.status_code == 202 and r.json()["started"] is True
    lines = _audit_lines(caplog)
    assert lines[0].startswith("asset.recompute ") and "outcome='started'" in lines[0]


@pytest.mark.parametrize("body", [
    {"owner": "x" * 201},
    {"owner": "x\noutcome=ok"},
    {"owner": "a\x00b"},
    {"tags": ["t" * 65]},
    {"tags": [f"t{i}" for i in range(51)]},
    {"tags": ["\n"]},
    {"tags": ["a\nb"]},
    {"tags": [""]},
    {"owner": "a\u0085b"},
    {"owner": "evil\u202etxt"},
    {"tags": ["a\u2028b"]},
])
def test_patch_validation_422(body):
    aid = _asset("rt-valid-01")
    c, h, _ = _client(UserRole.ANALYST)
    assert c.patch(f"/api/assets/{aid}", json=body, headers=h).status_code == 422


def test_patch_limits_accept_boundary():
    aid = _asset("rt-valid-02")
    c, h, _ = _client(UserRole.ANALYST)
    r = c.patch(f"/api/assets/{aid}", json={"owner": " " + "x" * 200 + " ", "tags": ["t" * 64] + [f"t{i}" for i in range(49)]},
                headers=h)
    assert r.status_code == 200 and len(r.json()["owner"]) == 200 and len(r.json()["tags"]) == 50


def test_method_override_and_path_tricks_do_not_bypass():
    aid = _asset("rt-bypass-01")
    c, h, _ = _client(UserRole.ANALYST)
    assert c.post(f"/api/assets/{aid}", headers={**h, "X-HTTP-Method-Override": "DELETE"}).status_code in (404, 405)
    for path in (f"/api/assets/{aid}/", f"/api/assets/../assets/{aid}", f"/api/assets/%2e%2e/assets/{aid}",
                 f"/API/assets/{aid}"):
        assert c.delete(path, headers=h).status_code != 204, path
    db = SessionLocal()
    try:
        assert db.get(Asset, aid) is not None
    finally:
        db.close()


def test_auth_disabled_delete_and_recompute_blocked(monkeypatch):
    aid = _asset("rt-authoff-01")
    monkeypatch.setattr(settings, "auth_enabled", False)
    off = TestClient(app)
    local = {"Host": "localhost:8080"}
    assert off.delete(f"/api/assets/{aid}", headers=local).status_code == 403
    assert off.post("/api/assets/recompute", headers=local).status_code == 403


def test_pdf_export_audit_still_emits(caplog):
    from api.services import pdf_export
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    pdf_export.audit(None, "report", "rid-1", "ok")
    assert any("pdf_export" in r.getMessage() for r in caplog.records)


def test_audit_event_escapes_newlines(caplog):
    from api.services.audit_log import audit_event
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    audit_event("assets", "asset.patch", "u", "ok", changes="a\nWARN fake=1 " + "z" * 500)
    msg = [r.getMessage() for r in caplog.records if r.name == AUDIT][0]
    assert "\n" not in msg and "\\n" in msg and len(msg) < 400


def test_connector_values_are_capped_not_rejected():
    assert cap_owner("o" * 500) == "o" * 200
    assert cap_owner("a\nb") == "a b"
    assert cap_owner("  ") is None
    assert cap_owner("a\u202eb") == "a b"
    user = [f"u{i:02d}" for i in range(30)]
    kept = cap_tags(user, [f"a{i:02d}" for i in range(60)])
    assert len(kept) == 50 and all(t in kept for t in user)
    tags = cap_tags(["x" * 100, "Db", "db", "\n", *[f"t{i}" for i in range(80)]])
    assert len(tags) == 50 and all(len(t) <= 64 for t in tags)
    db = SessionLocal()
    try:
        a = upsert_asset(db, {"hostname": "rt-cap-01", "owner": "o" * 500, "tags": ["y" * 100]}, "fortinac")
        assert len(a.owner) == 200 and len(a.tags[0]) == 64
    finally:
        db.rollback()
        db.close()


def test_audit_covers_release_fields_and_locks(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    aid = _asset("rt-release-01")
    c, h, _ = _client(UserRole.ANALYST)
    assert c.patch(f"/api/assets/{aid}", json={"criticality": "HIGH"}, headers=h).status_code == 200
    assert c.patch(f"/api/assets/{aid}", json={"release_fields": ["criticality"]}, headers=h).status_code == 200
    first, second = _audit_lines(caplog)[-2:]
    assert "locked='criticality'" in first
    assert "fields='criticality'" in second and "release_fields='criticality'" in second and "locked='-'" in second
