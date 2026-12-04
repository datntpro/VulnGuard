"""#172: owner_email authorization, gitleaks oversized-file reporting, path-scan deny list."""
import asyncio
import os
import tempfile
from uuid import uuid4

import pytest

from api.auth_models import UserRole
from api.config import settings
from api.services import path_policy
from api.services.path_policy import PathNotAllowed, resolve_under_roots
from scanner import orchestrator
from scanner.scanners import secrets
from scanner.scanners.base import count_files_over
from tests._authutil import bearer, login, make_user, new_client

LOCAL = {"Host": "localhost:8080"}
BIG = 26_000_000          # smallest size gitleaks 8.18.4 skips with --max-target-megabytes 25
WARNING_TAIL = "file(s) over 25 MB were not scanned"


# ── owner_email ──
def _connection(client, headers):
    r = client.post("/api/scm/connections", headers=headers,
                    json={"name": f"c{uuid4().hex[:6]}", "provider": "GITHUB", "base_url": "", "token": ""})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _admin():
    email, _ = make_user(role=UserRole.ADMIN)
    c = new_client()
    return c, bearer(login(c, email))


def _repo_body(conn_id, **kw):
    return {"connection_id": conn_id, "repo_full_name": f"acme/{uuid4().hex[:8]}", "scan_types": [], **kw}


@pytest.fixture
def auth_off_repo(monkeypatch):
    """(client, connection_id) with the connection seeded while auth was still on."""
    c, h = _admin()
    conn_id = _connection(c, h)
    monkeypatch.setattr(settings, "auth_enabled", False)
    return new_client(), conn_id


@pytest.mark.parametrize("email", ["someone@example.com", "  someone@example.com  ", "not-an-email"])
def test_auth_off_rejects_any_owner_email(auth_off_repo, email):
    c, conn_id = auth_off_repo
    body = _repo_body(conn_id, owner_email=email)
    r = c.post("/api/scm/repos", headers=LOCAL, json=body)
    assert r.status_code == 403, r.text
    assert r.json()["detail"]["code"] == "owner_email_requires_auth"
    names = [x["repo_full_name"] for x in c.get("/api/scm/repos", headers=LOCAL).json()]
    assert body["repo_full_name"] not in names


@pytest.mark.parametrize("extra", [{}, {"owner_email": ""}, {"owner_email": "   "}, {"owner_email": None}])
def test_auth_off_allows_empty_owner_email(auth_off_repo, extra):
    c, conn_id = auth_off_repo
    r = c.post("/api/scm/repos", headers=LOCAL, json=_repo_body(conn_id, **extra))
    assert r.status_code == 201, r.text
    assert r.json()["owner_email"] == ""


def test_auth_on_matrix_unchanged():
    ac, ah = _admin()
    conn_id = _connection(ac, ah)
    me, _ = make_user(role=UserRole.ANALYST)
    c = new_client()
    h = bearer(login(c, me))

    def post(client, headers, email):
        return client.post("/api/scm/repos", headers=headers, json=_repo_body(conn_id, owner_email=email))

    assert post(c, h, me).status_code == 201
    assert post(c, h, "").status_code == 201
    assert post(c, h, "other@example.com").status_code == 403
    assert post(c, h, "not-an-email").status_code == 422
    assert post(ac, ah, "other@example.com").status_code == 201


# ── gitleaks size pre-check ──
def _sparse(path, size):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(size)


@pytest.fixture
def clean_gitleaks(monkeypatch):
    """gitleaks present and clean: rc 0, empty report."""
    calls = []

    async def fake(cmd, *a, **k):
        calls.append(cmd)
        return 0, "", ""

    monkeypatch.setattr(secrets, "run_command", fake)
    return calls


def _scan(path):
    s = secrets.GitleaksScanner(str(path))
    assert asyncio.run(s.scan()) == []
    return s


def test_count_files_over_walks_what_gitleaks_walks(tmp_path):
    _sparse(str(tmp_path / "node_modules" / "a.bin"), 11)
    _sparse(str(tmp_path / "venv" / "b.bin"), 11)
    _sparse(str(tmp_path / "at_limit"), 10)
    _sparse(str(tmp_path / ".git" / "objects" / "pack"), 11)   # gitleaks skips .git
    assert count_files_over(str(tmp_path), 10) == (2, False)


def test_count_files_over_ignores_symlinks(tmp_path, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    _sparse(str(outside / "big"), 11)
    os.symlink(str(outside / "big"), str(tmp_path / "file_link"))
    os.symlink(str(outside), str(tmp_path / "dir_link"))
    assert count_files_over(str(tmp_path), 10) == (0, False)


def test_count_files_over_is_bounded(tmp_path):
    for i in range(5):
        _sparse(str(tmp_path / f"f{i}"), 11)
    count, truncated = count_files_over(str(tmp_path), 10, max_entries=3)
    assert truncated and count == 3
    assert count_files_over(str(tmp_path), 10, max_entries=5) == (5, False)


@pytest.mark.parametrize("size,warned", [(BIG - 1, False), (BIG, True)])
def test_gitleaks_threshold_matches_pinned_tool(clean_gitleaks, tmp_path, size, warned):
    _sparse(str(tmp_path / "blob.txt"), size)
    s = _scan(tmp_path)
    assert s.warnings == ([f"gitleaks: 1 {WARNING_TAIL}"] if warned else [])
    argv = clean_gitleaks[0]
    assert argv[argv.index("--max-target-megabytes") + 1] == "25"


def test_gitleaks_small_tree_and_symlink_have_no_warning(clean_gitleaks, tmp_path, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    _sparse(str(outside / "big"), BIG)
    (tmp_path / "a.py").write_text("x = 1\n")
    os.symlink(str(outside / "big"), str(tmp_path / "link"))
    assert _scan(tmp_path).warnings == []


def test_gitleaks_truncated_precheck_warns(clean_gitleaks, monkeypatch, tmp_path):
    for i in range(3):
        (tmp_path / f"f{i}").write_text("x")
    monkeypatch.setattr(secrets, "_PRECHECK_MAX_ENTRIES", 1)
    assert _scan(tmp_path).warnings == [
        "gitleaks: size pre-check stopped early; large files may have been skipped"]


def test_gitleaks_missing_tool_adds_no_warning(monkeypatch, tmp_path):
    async def missing(cmd, *a, **k):
        return -1, "", "Tool not found: gitleaks"

    monkeypatch.setattr(secrets, "run_command", missing)
    _sparse(str(tmp_path / "blob.txt"), BIG)
    assert _scan(tmp_path).warnings == []


def test_gitleaks_oversized_file_marks_scan_partial(clean_gitleaks, monkeypatch, tmp_path):
    _sparse(str(tmp_path / "private-name.dat"), BIG)
    monkeypatch.setattr(orchestrator, "SCANNER_MAP", {"SECRETS": [secrets.GitleaksScanner]})
    monkeypatch.setattr(orchestrator, "_load_enabled_tools", lambda: {})
    monkeypatch.setattr(secrets.GitleaksScanner, "is_available", lambda self: True)
    _, logs = asyncio.run(orchestrator.Orchestrator(str(tmp_path), scan_types=["SECRETS"]).run())
    assert logs["gitleaks"]["status"] == "partial"
    assert logs["gitleaks"]["error"] == f"gitleaks: 1 {WARNING_TAIL}"   # count only, no paths


# ── path policy ──
def _real_tmp(prefix):
    return os.path.realpath(tempfile.mkdtemp(prefix=prefix))


def _denied(path, root):
    with pytest.raises(PathNotAllowed):
        resolve_under_roots(path, [root], "dir")


def test_scan_upload_dir_denied_even_with_parent_root(monkeypatch):
    st = os.path.join(_real_tmp("vgw4root_"), "storage")
    up = os.path.join(st, "scan_uploads", uuid4().hex, uuid4().hex)
    os.makedirs(up)
    # storage_dir is derived from database_url; the engine already exists, so this only moves it
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{st}/db/x.db")
    assert settings.storage_dir == st
    monkeypatch.setattr(settings, "scan_allowed_roots", os.path.dirname(st))
    for root in path_policy.allowed_scan_roots():
        _denied(up, root)


def test_scm_workdir_denied(monkeypatch):
    base = _real_tmp("vgw4ws_")
    monkeypatch.setenv("SCAN_WORKSPACE", base)
    workdir = os.path.join(base, "vgscm_abc123")
    repo = os.path.join(workdir, "repo")
    os.makedirs(os.path.join(repo, ".git"))
    other = os.path.join(base, "other", "vgscm_named_subdir")   # only direct children count
    os.makedirs(other)
    link = os.path.join(base, "other", "link")
    os.symlink(repo, link)
    for bad in (workdir, repo, os.path.join(repo, ".git"), link):
        _denied(bad, base)
    # unrelated siblings stay selectable
    assert resolve_under_roots(other, [base], "dir") == other
    config = os.path.join(repo, ".git", "config")
    open(config, "w").close()
    with pytest.raises(PathNotAllowed):
        resolve_under_roots(config, [base], "file")


def test_scm_workdir_denied_case_variant(monkeypatch):
    base = _real_tmp("vgw4ws_")
    monkeypatch.setenv("SCAN_WORKSPACE", base)
    variant = os.path.join(base, "VGSCM_abc", "repo")
    os.makedirs(variant)   # a real dir on both case-sensitive and case-insensitive filesystems
    _denied(variant, base)


def test_scm_leftover_default_base_is_system_tmp(monkeypatch):
    monkeypatch.delenv("SCAN_WORKSPACE", raising=False)
    base = _real_tmp("vgw4tmp_")
    monkeypatch.setattr(tempfile, "tempdir", base)
    repo = os.path.join(base, "vgscm_abc", "repo")
    os.makedirs(repo)
    _denied(repo, base)
    _denied(base, base)


def _analyst_scan():
    """post(scan_path) as ANALYST on a fresh project."""
    email, _ = make_user(role=UserRole.ANALYST)
    c = new_client()
    h = bearer(login(c, email))
    pid = c.post("/api/projects", json={"name": f"p{uuid4().hex[:6]}"}, headers=h).json()["id"]

    def post(path):
        return c.post(f"/api/projects/{pid}/scans", headers=h,
                      json={"scan_path": path, "scan_types": ["SECRETS"]}).status_code

    return post


@pytest.fixture
def no_bg_scan(monkeypatch):
    from api.routes import scans

    async def noop(*a, **k):
        return None

    monkeypatch.setattr(scans, "_run_scan_background", noop)


def _fake_clone(base):
    repo = os.path.join(base, f"vgscm_{uuid4().hex[:8]}", "repo")
    os.makedirs(os.path.join(repo, "config"))
    with open(os.path.join(repo, "config", "settings.cfg"), "w") as f:
        f.write(f"token = {uuid4().hex}\n")
    return repo


def test_scan_api_workspace_base_and_parent_exclude_leftover_clones(monkeypatch, no_bg_scan):
    lab = _real_tmp("vgw4lab_")
    ws = os.path.join(lab, "ws")
    mine = os.path.join(ws, "mine")
    os.makedirs(mine)
    monkeypatch.setenv("SCAN_WORKSPACE", ws)
    monkeypatch.setattr(settings, "scan_allowed_roots", lab)
    post = _analyst_scan()
    assert post(ws) == 202 and post(lab) == 202          # no clone present: both stay usable
    repo = _fake_clone(ws)
    for bad in (ws, lab, repo, os.path.dirname(repo)):
        assert post(bad) == 400, bad
    assert post(mine) == 202


def test_scan_api_rejects_storage_and_its_ancestors(monkeypatch, no_bg_scan):
    lab = _real_tmp("vgw4lab_")
    app_dir = os.path.join(lab, "app")
    st = os.path.join(app_dir, "storage")
    upload = os.path.join(st, "scan_uploads", "p1", "abcd")
    sibling = os.path.join(lab, "projects")
    os.makedirs(upload)
    os.makedirs(sibling)
    post = _analyst_scan()
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{st}/db/x.db")
    monkeypatch.setattr(settings, "scan_allowed_roots", lab)
    link = os.path.join(sibling, "app_link")
    os.symlink(app_dir, link)
    # the DB engine was created earlier, so requests keep working with the moved storage_dir
    for bad in (lab, app_dir, st, upload, link, path_policy.scm_workspace_base()):
        os.makedirs(bad, exist_ok=True)
        assert post(bad) == 400, bad
    assert post(sibling) == 202


def test_scm_clones_live_in_app_storage(monkeypatch):
    """scm_service must create its clone dirs where the deny rule looks."""
    from api.database import SessionLocal
    from api.scm_models import ScmConnection, ScmProvider, ScmRepo
    from api.services import scm_service

    workspace = _real_tmp("vgw4ws_")
    monkeypatch.setenv("SCAN_WORKSPACE", workspace)
    base = path_policy.scm_workspace_base()
    make_user()   # ensures the tables exist
    db = SessionLocal()
    try:
        conn = ScmConnection(name="c", provider=ScmProvider.GITHUB)
        db.add(conn)
        db.commit()
        repo = ScmRepo(connection_id=conn.id, repo_full_name=f"acme/{uuid4().hex[:8]}")
        db.add(repo)
        db.commit()
        repo_id = repo.id
    finally:
        db.close()

    seen = []

    def fake_clone(conn, repo, dest):
        seen.append(dest)
        os.makedirs(dest)
        st = os.path.realpath(settings.storage_dir)
        for candidate in (dest, base, st, os.path.dirname(st)):
            _denied(candidate, os.path.dirname(st))
        assert resolve_under_roots(workspace, [workspace], "dir") == workspace   # unaffected
        raise RuntimeError("stop after clone")

    monkeypatch.setattr(scm_service, "_clone", fake_clone)
    try:
        asyncio.run(scm_service.run_repo_scan(repo_id))
    except RuntimeError:
        pass
    assert len(seen) == 1 and os.path.dirname(os.path.dirname(seen[0])) == base
    assert os.path.dirname(base) == settings.storage_dir
    assert os.listdir(workspace) == []
