"""M-3 / H-1 / M-5 / B-4: allow-list đường dẫn, zip bomb, File Assistant."""
import asyncio
import io
import json
import os
import tempfile
import threading
import zipfile
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest

from api.auth_models import UserRole
from api.config import settings
from api.services import path_policy
from api.services.path_policy import PathNotAllowed, resolve_under_roots
from tests._authutil import bearer, login, make_user, new_client


@pytest.fixture
def root(monkeypatch):
    d = os.path.realpath(tempfile.mkdtemp(prefix="vgroot_"))
    monkeypatch.setattr(settings, "scan_allowed_roots", d)
    monkeypatch.setattr(settings, "file_assistant_allowed_roots", "")
    return d


def _run(coro):
    """Like asyncio.run, but leaves the thread's current event loop alone: other test modules
    still use asyncio.get_event_loop()."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.run_until_complete(loop.shutdown_default_executor())
        loop.close()


def _client(role=UserRole.ANALYST):
    email, _ = make_user(role=role)
    c = new_client()
    return c, bearer(login(c, email))


def _project(c, h):
    r = c.post("/api/projects", json={"name": f"p{uuid4().hex[:6]}"}, headers=h)
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


@pytest.fixture(autouse=True)
def _no_bg_scan(monkeypatch):
    async def _noop(*a, **k):
        return None
    from api.routes import scans
    monkeypatch.setattr(scans, "_run_scan_background", _noop)


# ── unit: resolve_under_roots ──
def test_resolve_ok_and_rejects(root, tmp_path):
    sub = os.path.join(root, "app"); os.makedirs(sub)
    assert resolve_under_roots(sub, [root], "dir") == sub
    assert resolve_under_roots(sub + "/", [root], "dir") == sub
    outside = os.path.realpath(str(tmp_path))
    for bad in ("", "  ", "a\x00b", outside, os.path.join(root, "..", "etc"), os.path.join(root, "nope")):
        with pytest.raises(PathNotAllowed):
            resolve_under_roots(bad, [root], "dir")
    with pytest.raises(PathNotAllowed):
        resolve_under_roots(sub, [root], "file")  # sai loại


def test_symlink_escape_rejected(root, tmp_path):
    link = os.path.join(root, "evil")
    os.symlink(str(tmp_path), link)
    with pytest.raises(PathNotAllowed):
        resolve_under_roots(link, [root], "dir")


def test_storage_dir_blocked_even_inside_root(monkeypatch):
    st = os.path.realpath(settings.storage_dir)
    os.makedirs(st, exist_ok=True)
    monkeypatch.setattr(settings, "scan_allowed_roots", os.path.dirname(st))
    roots = path_policy.allowed_scan_roots()
    with pytest.raises(PathNotAllowed):
        resolve_under_roots(st, roots, "dir")
    # scan_uploads không còn là root client chọn được
    up = os.path.join(st, "scan_uploads", "x"); os.makedirs(up, exist_ok=True)
    with pytest.raises(PathNotAllowed):
        resolve_under_roots(up, roots, "dir")


def test_default_roots_by_mode(monkeypatch):
    monkeypatch.setattr(settings, "scan_allowed_roots", "")
    monkeypatch.setattr(settings, "deploy_mode", "docker")
    assert os.path.realpath("/workspace") in path_policy.allowed_scan_roots()
    monkeypatch.setattr(settings, "deploy_mode", "native")
    assert os.path.realpath(os.path.expanduser("~")) in path_policy.allowed_scan_roots()


# ── M-3: API ──
def test_trigger_scan_etc_is_400(root):
    c, h = _client()
    pid = _project(c, h)
    r = c.post(f"/api/projects/{pid}/scans", json={"scan_path": "/etc"}, headers=h)
    assert r.status_code == 400, r.text
    assert root in r.json()["detail"]


def test_trigger_scan_inside_ok_symlink_and_dotdot_rejected(root, tmp_path):
    c, h = _client(UserRole.ADMIN)
    pid = _project(c, h)
    app = os.path.join(root, "app"); os.makedirs(app)
    r = c.post(f"/api/projects/{pid}/scans", json={"scan_path": app}, headers=h)
    assert r.status_code == 202, r.text
    assert r.json()["scan_path"] == app
    os.symlink(str(tmp_path), os.path.join(root, "ln"))
    for bad in (os.path.join(root, "ln"), root + "/../etc"):
        r = c.post(f"/api/projects/{pid}/scans", json={"scan_path": bad}, headers=h)
        assert r.status_code == 400, (bad, r.text)


# ── M-5: zip bomb ──
def _bomb_zip(path, size, name="big.bin"):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        with zf.open(name, "w", force_zip64=True) as f:
            chunk = b"\0" * (1 << 20)
            for _ in range(size >> 20):
                f.write(chunk)


def test_extract_rejects_huge_ratio(tmp_path):
    from api.routes.scans import ZipLimitExceeded, _safe_extract_zip
    z = str(tmp_path / "b.zip"); _bomb_zip(z, 64 << 20)
    d = str(tmp_path / "out")
    with pytest.raises(ZipLimitExceeded):
        _safe_extract_zip(z, d)
    assert not os.path.exists(os.path.join(d, "big.bin"))


def test_extract_rejects_total_over_limit(tmp_path, monkeypatch):
    from api.routes.scans import ZipLimitExceeded, _safe_extract_zip
    monkeypatch.setattr(settings, "upload_max_uncompressed_bytes", 1 << 20)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:  # stored → ratio 1
        zf.writestr("a", os.urandom(2 << 20))
    with pytest.raises(ZipLimitExceeded):
        _safe_extract_zip(buf.getvalue(), str(tmp_path / "o"))


def test_extract_rejects_too_many_files(tmp_path, monkeypatch):
    from api.routes.scans import ZipLimitExceeded, _safe_extract_zip
    monkeypatch.setattr(settings, "upload_max_files", 50)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(51):
            zf.writestr(f"f{i}", "x")
    with pytest.raises(ZipLimitExceeded):
        _safe_extract_zip(buf.getvalue(), str(tmp_path / "o"))


def test_extract_aborts_on_lying_header(tmp_path):
    from api.routes.scans import ZipLimitExceeded, _safe_extract_zip
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", b"A" * 5000)
    raw = bytearray(buf.getvalue())
    # sửa file_size khai báo (central directory + local header) nhỏ hơn thực tế
    import struct
    real = struct.pack("<I", 5000); fake = struct.pack("<I", 10)
    raw = bytes(raw).replace(real, fake)
    d = str(tmp_path / "o")
    with pytest.raises((ZipLimitExceeded, zipfile.BadZipFile)):
        _safe_extract_zip(raw, d)


def test_upload_over_limit_413_no_temp(monkeypatch, root):
    monkeypatch.setattr(settings, "upload_max_bytes", 1 << 20)
    c, h = _client()
    pid = _project(c, h)
    tmpd = os.path.join(settings.storage_dir, "tmp")
    before = set(os.listdir(tmpd)) if os.path.isdir(tmpd) else set()
    r = c.post(f"/api/projects/{pid}/scan-upload", headers=h,
               files={"file": ("a.zip", b"\0" * (2 << 20), "application/zip")})
    assert r.status_code == 413, r.text
    after = set(os.listdir(tmpd)) if os.path.isdir(tmpd) else set()
    assert after == before


def test_upload_zip_bomb_413_and_dest_removed(monkeypatch):
    monkeypatch.setattr(settings, "upload_max_ratio", 10)
    c, h = _client()
    pid = _project(c, h)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("z.bin", b"\0" * (8 << 20))
    r = c.post(f"/api/projects/{pid}/scan-upload", headers=h,
               files={"file": ("a.zip", buf.getvalue(), "application/zip")})
    assert r.status_code == 413, r.text
    base = os.path.join(settings.storage_dir, "scan_uploads", pid)
    assert not os.path.isdir(base) or not os.listdir(base)


def test_upload_normal_ok():
    c, h = _client()
    pid = _project(c, h)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app/main.py", "print(1)")
    r = c.post(f"/api/projects/{pid}/scan-upload", headers=h,
               files={"file": ("a.zip", buf.getvalue(), "application/zip")})
    assert r.status_code == 202, r.text


def test_rotation_removes_upload_dir(monkeypatch):
    from api.routes import scans
    monkeypatch.setattr(settings, "max_scans_per_project", 1)
    c, h = _client()
    pid = _project(c, h)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("m.py", "x=1")
    files = {"file": ("a.zip", buf.getvalue(), "application/zip")}
    first = c.post(f"/api/projects/{pid}/scan-upload", headers=h, files=files).json()["scan_path"]
    assert os.path.isdir(first)
    c.post(f"/api/projects/{pid}/scan-upload", headers=h, files=files)
    assert not os.path.exists(first)


# ── H-1 / B-4: File Assistant ──
@pytest.fixture
def fa(monkeypatch, root):
    monkeypatch.setattr(settings, "feature_file_assistant", True)
    return root


def test_fa_enabled_by_default_200():
    # D-8 đảo lại (#165): UI + WebSocket streaming đã xong → File Assistant bật mặc định.
    assert Settings_default() is True
    c, h = _client(UserRole.ADMIN)
    assert c.get("/api/file-assistant/health", headers=h).status_code == 200


def test_fa_flag_off_404(monkeypatch):
    monkeypatch.setattr(settings, "feature_file_assistant", False)
    c, h = _client(UserRole.ADMIN)
    assert c.get("/api/file-assistant/health", headers=h).status_code == 404


def test_fa_errors_return_fixed_codes(monkeypatch):
    from api.routes import file_assistant

    def _boom(*a, **k):
        raise RuntimeError("/srv/private/path detail")
    monkeypatch.setattr(settings, "feature_file_assistant", True)
    monkeypatch.setattr(file_assistant.SessionOut, "from_orm_with_files", _boom)
    monkeypatch.setattr(file_assistant.SessionDetail, "from_orm_with_files", _boom)
    from api.database import SessionLocal
    from api.file_assistant_models import FileAssistantSession
    sid = str(uuid4())
    db = SessionLocal()
    db.add(FileAssistantSession(id=sid, title="t", model_used="m", files_json=[]))
    db.commit()
    db.close()
    c, h = _client(UserRole.ADMIN)
    for url in ("/api/file-assistant/sessions", f"/api/file-assistant/sessions/{sid}"):
        r = c.get(url, headers=h)
        assert r.status_code == 500 and r.json()["detail"] == "fa_internal", r.text
        assert "private" not in r.text
    assert c.delete(f"/api/file-assistant/sessions/{uuid4()}", headers=h).status_code == 404


def test_fa_ws_rejects_non_object_frames(monkeypatch):
    from api.database import SessionLocal
    from api.file_assistant_models import FileAssistantSession
    monkeypatch.setattr(settings, "feature_file_assistant", True)
    sid = str(uuid4())
    db = SessionLocal()
    db.add(FileAssistantSession(id=sid, title="t", model_used="m", files_json=[]))
    db.commit()
    db.close()
    c, h = _client(UserRole.ADMIN)
    with c.websocket_connect(f"/api/file-assistant/sessions/{sid}/chat/stream", headers=h) as ws:
        for frame in ("[]", "not json", '{"content": 1}'):
            ws.send_text(frame)
            assert ws.receive_json() == {"type": "error", "error": "fa_bad_message"}


def Settings_default():
    from api.config import Settings
    return Settings.model_fields["feature_file_assistant"].default


def test_fa_outside_root_400(fa, tmp_path):
    secret = tmp_path / "secret.env"; secret.write_text("TOKEN=abc")
    c, h = _client(UserRole.ADMIN)
    body = {"files": [{"name": "s", "path": str(secret), "size_bytes": 1, "type": "text"}]}
    r = c.post("/api/file-assistant/sessions", json=body, headers=h)
    assert r.status_code == 400, r.text


def test_fa_inside_root_201_and_size_overridden(fa):
    f = os.path.join(fa, "notes.txt"); open(f, "w").write("hello")
    c, h = _client(UserRole.ADMIN)
    body = {"files": [{"name": "n", "path": f, "size_bytes": 999999, "type": "text"}]}
    r = c.post("/api/file-assistant/sessions", json=body, headers=h)
    assert r.status_code == 201, r.text
    assert r.json()["files"][0]["size_bytes"] == 5


def test_fa_stored_outside_path_rejected_on_read(fa, tmp_path):
    from api.database import SessionLocal
    from api.file_assistant_models import FileAssistantSession, FileAssistantSummary
    outside = tmp_path / "x.txt"; outside.write_text("top secret")
    db = SessionLocal()
    sid = str(uuid4())
    db.add(FileAssistantSession(id=sid, title="t", model_used="m",
                                files_json=[{"name": "x", "path": str(outside), "size_bytes": 10, "type": "text"}]))
    db.add(FileAssistantSummary(session_id=sid, file_path=str(outside), summary="s",
                                chunk_index_json=[{"chunk_id": "chunk_000"}], file_type="text"))
    db.commit(); db.close()
    c, h = _client(UserRole.ADMIN)
    r = c.get(f"/api/file-assistant/sessions/{sid}/chunks/0", headers=h)
    assert r.status_code == 400, r.text
    assert "top secret" not in r.text


def test_fa_health_flags(fa, monkeypatch):
    from api.routes import coworker, file_assistant
    async def boom(*a, **k):
        raise RuntimeError("down")
    async def ok(*a, **k):
        return {"ok": True}
    async def _ol():
        return True
    monkeypatch.setattr(file_assistant, "test_ollama_connection", _ol)
    c, h = _client(UserRole.ADMIN)
    monkeypatch.setattr(coworker, "_host_request", boom)
    j = c.get("/api/file-assistant/health", headers=h).json()
    assert j["coworker_host_available"] is False and j["database_available"] is True
    monkeypatch.setattr(coworker, "_host_request", ok)
    assert c.get("/api/file-assistant/health", headers=h).json()["coworker_host_available"] is True


# ══════ PR #32 verification fixes ══════
def _case_variant(p):
    head, tail = os.path.split(p)
    return os.path.join(head, tail.swapcase())


def test_storage_deny_is_case_insensitive(monkeypatch):
    """BYPASS-1: casefold + NFC cho deny-list (APFS). Phần logic chạy được trên mọi FS."""
    st = os.path.realpath(settings.storage_dir)
    os.makedirs(os.path.join(st, "db"), exist_ok=True)
    open(os.path.join(st, "ai.json"), "w").write("{}")
    monkeypatch.setattr(settings, "scan_allowed_roots", os.path.dirname(st))
    roots = path_policy.allowed_scan_roots()
    assert path_policy._deny_reason([_case_variant(st)], "dir")
    assert path_policy._deny_reason([os.path.join(_case_variant(st), "ai.json")], "file")
    variant = _case_variant(st)
    if os.path.isdir(variant):  # FS không phân biệt hoa/thường (APFS)
        with pytest.raises(PathNotAllowed):
            resolve_under_roots(variant, roots, "dir")
        with pytest.raises(PathNotAllowed):
            resolve_under_roots(os.path.join(variant, "ai.json"), roots, "file")
        c, h = _client()
        pid = _project(c, h)
        r = c.post(f"/api/projects/{pid}/scans", json={"scan_path": variant}, headers=h)
        assert r.status_code == 400


def test_unicode_nfd_variant_denied():
    import unicodedata
    assert path_policy._norm("café") == path_policy._norm(unicodedata.normalize("NFD", "café"))


@pytest.fixture
def fake_home(monkeypatch, tmp_path):
    home = tmp_path / "home"
    (home / ".docker").mkdir(parents=True)
    (home / ".docker" / "config.json").write_text('{"auths":{}}')
    (home / ".config" / "gcloud").mkdir(parents=True)
    (home / ".config" / "gcloud" / "application_default_credentials.json").write_text("{}")
    (home / "proj").mkdir()
    (home / "proj" / "app.py").write_text("x=1")
    (home / "proj" / ".env").write_text("K=v")
    (home / "proj" / "server.pem").write_text("x")
    (home / "proj" / "notes.txt").write_text("ok")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(settings, "scan_allowed_roots", "")
    monkeypatch.setattr(settings, "file_assistant_allowed_roots", "")
    monkeypatch.setattr(settings, "deploy_mode", "native")
    monkeypatch.setattr(settings, "feature_file_assistant", True)
    return os.path.realpath(str(home))


def test_native_default_fa_blocks_home_credentials(fake_home):
    """BYPASS-2: ~/.docker, gcloud ADC, .env, *.pem không đọc được dưới cấu hình mặc định."""
    c, h = _client(UserRole.ADMIN)
    bad = [f"{fake_home}/.docker/config.json",
           f"{fake_home}/.config/gcloud/application_default_credentials.json",
           f"{fake_home}/.DOCKER/config.json",
           f"{fake_home}/proj/.env", f"{fake_home}/proj/server.pem"]
    for p in bad:
        body = {"files": [{"name": "c", "path": p, "size_bytes": 1, "type": "json"}]}
        r = c.post("/api/file-assistant/sessions", json=body, headers=h)
        assert r.status_code == 400, (p, r.text)
    body = {"files": [{"name": "n", "path": f"{fake_home}/proj/notes.txt", "size_bytes": 1, "type": "text"}]}
    assert c.post("/api/file-assistant/sessions", json=body, headers=h).status_code == 201


def test_native_default_scan_blocks_credential_dirs(fake_home):
    c, h = _client()
    pid = _project(c, h)
    for p in (f"{fake_home}/.docker", f"{fake_home}/.config/gcloud", fake_home):
        r = c.post(f"/api/projects/{pid}/scans", json={"scan_path": p}, headers=h)
        assert r.status_code == 400, (p, r.text)
    r = c.post(f"/api/projects/{pid}/scans", json={"scan_path": f"{fake_home}/proj"}, headers=h)
    assert r.status_code == 202, r.text


def test_symlink_to_secret_with_innocent_name_denied(fake_home):
    link = os.path.join(fake_home, "proj", "notes2.txt")
    os.symlink(f"{fake_home}/.docker/config.json", link)
    with pytest.raises(PathNotAllowed):
        resolve_under_roots(link, path_policy.file_assistant_roots(), "file")


def test_relative_and_bad_roots_rejected(root, monkeypatch):
    with pytest.raises(PathNotAllowed):
        resolve_under_roots(".", [root], "dir")
    monkeypatch.setattr(settings, "scan_allowed_roots", "api,/definitely/not/here")
    roots = path_policy.allowed_scan_roots()
    assert all(os.path.isabs(r) for r in roots) and "api" not in roots


def test_fa_extension_rechecked_on_real_path(fa):
    real = os.path.join(fa, "id_data")  # không có đuôi hỗ trợ
    open(real, "w").write("x")
    link = os.path.join(fa, "notes.txt"); os.symlink(real, link)
    c, h = _client(UserRole.ADMIN)
    body = {"files": [{"name": "n", "path": link, "size_bytes": 1, "type": "text"}]}
    assert c.post("/api/file-assistant/sessions", json=body, headers=h).status_code == 400


def _upload(c, h, pid, name="a.zip"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", "print(1)")
    return c.post(f"/api/projects/{pid}/scan-upload", headers=h,
                  files={"file": (name, buf.getvalue(), "application/zip")})


def test_cross_project_upload_not_selectable_and_not_deleted(root, monkeypatch):
    monkeypatch.setattr(settings, "max_scans_per_project", 1)
    c, h = _client()
    pa, pb = _project(c, h), _project(c, h)
    a_dir = _upload(c, h, pa).json()["scan_path"]
    assert os.path.isdir(a_dir)
    for p in (a_dir, os.path.dirname(a_dir)):
        r = c.post(f"/api/projects/{pb}/scans", json={"scan_path": p}, headers=h)
        assert r.status_code == 400, r.text
    for _ in range(2):  # B xoay vòng scan của chính nó → upload của A còn nguyên
        assert c.post(f"/api/projects/{pb}/scans", json={"scan_path": root}, headers=h).status_code == 202
    assert os.path.isdir(a_dir)


def test_rotation_skips_running_and_shared_paths():
    from api.database import SessionLocal
    from api.models import Scan, ScanStatus
    from api.routes.scans import _remove_upload_dir
    c, h = _client()
    pid = _project(c, h)
    d = _upload(c, h, pid).json()["scan_path"]
    db = SessionLocal()
    try:
        sc = db.query(Scan).filter(Scan.project_id == pid).first()
        sc.status = ScanStatus.RUNNING; db.commit()
        _remove_upload_dir(db, sc)
        assert os.path.isdir(d)
        sc.status = ScanStatus.COMPLETED; db.commit()
        other = Scan(project_id=pid, scan_number=99, scan_path=d, scan_types=["SAST"], status=ScanStatus.COMPLETED)
        db.add(other); db.commit()
        _remove_upload_dir(db, sc)
        assert os.path.isdir(d)  # scan khác còn tham chiếu
        db.delete(other); db.commit()
        _remove_upload_dir(db, sc)
        assert not os.path.exists(d)
    finally:
        db.close()


def test_eocd_count_checked_before_zipfile_parses(tmp_path, monkeypatch):
    from api.routes import scans
    monkeypatch.setattr(settings, "upload_max_files", 10)
    p = tmp_path / "many.zip"
    with zipfile.ZipFile(p, "w") as z:
        for i in range(50):
            z.writestr(f"f{i}", b"")
    raw = p.read_bytes()

    def boom(*a, **k):
        raise AssertionError("ZipFile must not be constructed")
    monkeypatch.setattr(zipfile, "ZipFile", boom)
    with pytest.raises(scans.ZipLimitExceeded):
        scans._safe_extract_zip(str(p), str(tmp_path / "d"))
    with pytest.raises(scans.ZipLimitExceeded):
        scans._safe_extract_zip(raw, str(tmp_path / "d2"))


def test_content_length_over_limit_413_without_reading_body(monkeypatch):
    import asyncio
    from api.upload_limit import UploadSizeLimitMiddleware
    monkeypatch.setattr(settings, "upload_max_bytes", 1 << 20)
    reached = {"app": False, "recv": 0}

    async def app(scope, receive, send):
        reached["app"] = True

    async def receive():
        reached["recv"] += 1
        return {"type": "http.request", "body": b"", "more_body": False}
    sent = []

    async def send(m):
        sent.append(m)
    scope = {"type": "http", "method": "POST", "path": "/api/projects/x/scan-upload",
             "headers": [(b"content-length", str(50 << 20).encode())]}
    _run(UploadSizeLimitMiddleware(app)(scope, receive, send))
    assert sent[0]["status"] == 413 and not reached["app"] and reached["recv"] == 0


def test_chunked_body_over_limit_aborted(monkeypatch):
    import asyncio
    from api.upload_limit import UploadSizeLimitMiddleware
    monkeypatch.setattr(settings, "upload_max_bytes", 1 << 20)

    async def app(scope, receive, send):
        while True:
            m = await receive()
            if not m.get("more_body"):
                break

    async def receive():
        return {"type": "http.request", "body": b"\0" * (1 << 20), "more_body": True}
    sent = []

    async def send(m):
        sent.append(m)
    scope = {"type": "http", "method": "POST", "path": "/api/projects/x/scan-upload", "headers": []}
    _run(UploadSizeLimitMiddleware(app)(scope, receive, send))
    assert sent[0]["status"] == 413


def test_upload_api_content_length_413(monkeypatch):
    monkeypatch.setattr(settings, "upload_max_bytes", 1 << 20)
    c, h = _client()
    pid = _project(c, h)
    r = c.post(f"/api/projects/{pid}/scan-upload", headers=h,
               files={"file": ("a.zip", b"\0" * (3 << 20), "application/zip")})
    assert r.status_code == 413


def _run(coro):
    """Không dùng asyncio.run: nó bỏ event loop hiện tại và làm hỏng các test khác."""
    import asyncio
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


# ══════ Re-verify fixes (RV-1…RV-5) ══════
CRED_CANDIDATES = [
    ".terraform.d/credentials.tfrc.json", ".cargo/credentials.toml", ".m2/settings.xml",
    ".composer/auth.json", ".claude.json", ".codex/auth.json", ".wrangler/config/default.toml",
    ".bash_history.txt", ".oci/config.ini", ".boto.cfg", ".s3cfg.ini", ".pgpass.conf",
    ".vault-token.txt", ".minikube/config/config.json", ".gcloud/credentials.json",
    ".password-store/x.txt", ".gem/credentials.yml", ".ansible/vault.yml",
    ".heroku/credentials.json", ".rclone.conf", ".SSH/notes.txt", ".Codex/auth.json",
    "Library/Keychains/x.txt", "LIBRARY/x.txt",
]


@pytest.mark.parametrize("rel", CRED_CANDIDATES)
def test_RV2_home_dotentries_blanket_denied(rel, monkeypatch, tmp_path):
    home = tmp_path / "home"
    f = home / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("secret")
    (home / "proj").mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(settings, "scan_allowed_roots", "")
    monkeypatch.setattr(settings, "file_assistant_allowed_roots", "")
    monkeypatch.setattr(settings, "deploy_mode", "native")
    roots = path_policy.file_assistant_roots()
    with pytest.raises(PathNotAllowed):
        resolve_under_roots(str(f), roots, "file")
    top = str(home / rel.split("/")[0])
    if os.path.isdir(top):
        with pytest.raises(PathNotAllowed):
            resolve_under_roots(top, roots, "dir")
    # thư mục dự án thường trong home vẫn dùng được
    assert resolve_under_roots(str(home / "proj"), roots, "dir")


def test_RV5_firmlink_alias_denied(monkeypatch, tmp_path):
    home = os.path.realpath(str(tmp_path / "home"))
    os.makedirs(home + "/.docker")
    monkeypatch.setenv("HOME", home)
    alias = "/System/Volumes/Data" + home + "/.docker"
    assert path_policy._deny_reason([alias], "dir")
    assert path_policy._deny_reason([alias + "/config.json"], "file")


def _many_entry_zip(path, n):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        for i in range(n):
            z.writestr(f"{i:x}", b"")


def _no_zipfile(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("ZipFile must not be constructed")
    monkeypatch.setattr(zipfile, "ZipFile", boom)


def test_RV1_lying_zip64_eocd_rejected_before_parse(tmp_path, monkeypatch):
    import struct
    from api.routes import scans
    monkeypatch.setattr(settings, "upload_max_files", 10)
    p = tmp_path / "z64.zip"
    _many_entry_zip(p, 70_000)  # > 65535 → Zip64 EOCD + locator
    data = bytearray(p.read_bytes())
    i = data.rfind(b"PK\x05\x06")
    assert data[i - 20:i - 16] == b"PK\x06\x07"
    struct.pack_into("<HHI", data, i + 8, 1, 1, 46)  # EOCD cổ điển nói dối
    p.write_bytes(bytes(data))
    _no_zipfile(monkeypatch)
    with pytest.raises(scans.ZipLimitExceeded):
        scans._safe_extract_zip(str(p), str(tmp_path / "d"))


def test_RV1_lying_classic_eocd_total_rejected(tmp_path, monkeypatch):
    import struct
    from api.routes import scans
    monkeypatch.setattr(settings, "upload_max_files", 100)
    p = tmp_path / "c.zip"
    _many_entry_zip(p, 5000)
    data = bytearray(p.read_bytes())
    struct.pack_into("<HH", data, data.rfind(b"PK\x05\x06") + 8, 1, 1)
    p.write_bytes(bytes(data))
    _no_zipfile(monkeypatch)
    with pytest.raises(scans.ZipLimitExceeded):
        scans._safe_extract_zip(str(p), str(tmp_path / "d"))


def test_RV1_honest_small_zip_still_extracts(tmp_path):
    from api.routes import scans
    p = tmp_path / "ok.zip"
    _many_entry_zip(p, 20)
    assert scans._safe_extract_zip(str(p), str(tmp_path / "d")) == 20


def _multipart_gen(boundary, chunks, tail=True):
    def gen():
        yield (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.zip\"\r\n"
               "Content-Type: application/zip\r\n\r\n").encode()
        for ch in chunks:
            yield ch
        if tail:
            yield f"\r\n--{boundary}--\r\n".encode()
    return gen()


def test_RV3_chunked_over_limit_is_413(monkeypatch):
    monkeypatch.setattr(settings, "upload_max_bytes", 1 << 20)
    c, h = _client()
    pid = _project(c, h)
    hh = dict(h); hh["Content-Type"] = "multipart/form-data; boundary=XyZ"
    r = c.post(f"/api/projects/{pid}/scan-upload", content=_multipart_gen("XyZ", [b"\0" * (1 << 20)] * 10), headers=hh)
    assert r.status_code == 413, r.text


def test_RV3_chunked_under_limit_ok(monkeypatch):
    c, h = _client()
    pid = _project(c, h)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.py", "x=1")
    hh = dict(h); hh["Content-Type"] = "multipart/form-data; boundary=XyZ"
    r = c.post(f"/api/projects/{pid}/scan-upload", content=_multipart_gen("XyZ", [buf.getvalue()]), headers=hh)
    assert r.status_code == 202, r.text


def test_RV4_other_upload_routes_bounded(monkeypatch):
    monkeypatch.setattr(settings, "body_max_bytes", 1 << 20)
    c, h = _client(UserRole.ADMIN)
    r = c.post("/api/settings/report-logo", headers=h,
               files={"file": ("l.png", b"\0" * (3 << 20), "image/png")})
    assert r.status_code == 413, r.text


# ══════ Re-verify 2 (RV2-1): pre-check must read the same central directory as ZipFile ══════
def _precheck(path, max_files=10):
    from api.routes.scans import _precheck_central_directory
    _precheck_central_directory(str(path), max_files)


def test_Z1_zip64_extensible_data_fake_adjacent_record(tmp_path):
    from api.routes.scans import ZipLimitExceeded
    n = 70_000
    p = tmp_path / "z.zip"; _many_entry_zip(p, n)
    d = bytearray(p.read_bytes())
    e = d.rfind(b"PK\x05\x06"); loc = e - 20; real = e - 76
    assert d[loc:loc + 4] == b"PK\x06\x07" and d[real:real + 4] == b"PK\x06\x06"
    struct_ = __import__("struct")
    struct_.pack_into("<Q", d, real + 4, 44 + 56)          # sz bao cả 56 byte extensible data
    fake = bytearray(d[real:real + 56])
    struct_.pack_into("<Q", fake, 4, 44)
    struct_.pack_into("<QQ", fake, 24, 0, 0)
    struct_.pack_into("<QQ", fake, 40, 0, 0)               # dirsize=0
    d[loc:loc] = fake
    p.write_bytes(bytes(d))
    with zipfile.ZipFile(p) as z:                          # CPython chấp nhận, thấy đủ entry
        assert len(z.infolist()) == n
    with pytest.raises(ZipLimitExceeded):
        _precheck(p)


def test_Z2_eocd_signature_inside_offset_field(tmp_path):
    import struct
    from api.routes.scans import ZipLimitExceeded
    n = 200
    src = tmp_path / "s.zip"; _many_entry_zip(src, n)
    d = src.read_bytes()
    e = d.rfind(b"PK\x05\x06")
    cd_size, cd_off = struct.unpack_from("<II", d, e + 12)
    cd = d[cd_off:cd_off + cd_size]
    off = struct.unpack("<I", b"PK\x05\x06")[0]            # offset khai báo = chữ ký EOCD
    p = tmp_path / "z2.zip"
    with open(p, "wb") as f:
        f.truncate(off)                                    # sparse padding
        f.seek(off); f.write(cd)
        f.write(struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, n, n, len(cd), off, 0))
    with zipfile.ZipFile(p) as z:
        assert len(z.infolist()) == n
    with pytest.raises(ZipLimitExceeded):
        _precheck(p)  # trước đây: rfind rơi vào trong EOCD → return sớm (fail-open)


def test_precheck_fails_closed_on_garbage(tmp_path):
    p = tmp_path / "g.bin"; p.write_bytes(b"not a zip at all" * 10)
    with pytest.raises(zipfile.BadZipFile):
        _precheck(p)
    q = tmp_path / "t.zip"; _many_entry_zip(q, 5)
    raw = bytearray(q.read_bytes())
    raw[0:4] = b"XXXX"; q.write_bytes(bytes(raw))  # không ảnh hưởng CD → vẫn đếm được
    _precheck(q, 100)
    raw = bytearray(q.read_bytes())
    e = raw.rfind(b"PK\x05\x06")
    import struct
    cd_off = struct.unpack_from("<I", raw, e + 16)[0]
    raw[cd_off:cd_off + 4] = b"XXXX"; q.write_bytes(bytes(raw))
    with pytest.raises(zipfile.BadZipFile):
        _precheck(q, 100)


@pytest.mark.parametrize("n", [30, 70_000])
def test_precheck_count_matches_zipfile(tmp_path, n):
    """Chống lệch phiên bản CPython: precheck đếm đúng số entry mà ZipFile sẽ parse."""
    from api.routes.scans import ZipLimitExceeded
    p = tmp_path / "m.zip"; _many_entry_zip(p, n)
    with zipfile.ZipFile(p) as z:
        assert len(z.infolist()) == n
    _precheck(p, n)
    with pytest.raises(ZipLimitExceeded):
        _precheck(p, n - 1)


# ── #192: storage under another path (bind mount), deny reasons, existence oracle ──
def _bind_mounted_storage(monkeypatch, alias_depth=1):
    """A scan root holding a directory that has the same (st_dev, st_ino) as the app storage,
    which is what a bind mount of the app folder looks like."""
    lab = os.path.realpath(tempfile.mkdtemp(prefix="vgalias_"))
    storage = os.path.join(lab, "app", "storage")
    root = os.path.join(lab, "ws")
    repo = os.path.join(root, *[f"d{i}" for i in range(alias_depth - 1)], "repo")
    alias = os.path.join(repo, "storage")
    for d in (os.path.join(storage, "db"), os.path.join(alias, "db"), os.path.join(root, "other")):
        os.makedirs(d, exist_ok=True)
    real_stat = os.stat

    def stat(p, *a, **k):
        if not isinstance(p, int) and os.fspath(p) == alias:
            return real_stat(storage)
        return real_stat(p, *a, **k)

    monkeypatch.setattr(os, "stat", stat)
    # storage_dir is derived from database_url; the engine already exists, so this only moves it
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{storage}/db/x.db")
    monkeypatch.setattr(settings, "scan_allowed_roots", root)
    monkeypatch.setattr(settings, "file_assistant_allowed_roots", "")
    return root, repo, alias


def _refused(path, root, kind="dir"):
    with pytest.raises(PathNotAllowed) as e:
        resolve_under_roots(path, [root], kind)
    return str(e.value)


def test_storage_alias_refused(monkeypatch):
    root, repo, alias = _bind_mounted_storage(monkeypatch)
    assert path_policy.storage_aliases() == (alias,)
    link = os.path.join(root, "other", "link")
    os.symlink(os.path.join(alias, "db"), link)
    for bad in (root, repo, alias, os.path.join(alias, "db"), link):
        assert "STORAGE_DIR" in _refused(bad, root), bad
    f = os.path.join(alias, "db", "x.db")
    open(f, "w").close()
    assert "STORAGE_DIR" in _refused(f, root, "file")
    other = os.path.join(root, "other")
    assert "STORAGE_DIR" in _refused(other, root)   # it holds the link
    os.remove(link)
    assert resolve_under_roots(other, [root], "dir") == other


def test_storage_alias_below_search_depth_refused_by_inode(monkeypatch):
    root, _, alias = _bind_mounted_storage(monkeypatch, alias_depth=5)
    assert path_policy.storage_aliases() == ()
    for bad in (alias, os.path.join(alias, "db")):
        assert "STORAGE_DIR" in _refused(bad, root), bad


@pytest.mark.parametrize("depth", [4, 7])
def test_parents_of_deep_alias_refused_without_mount_table(monkeypatch, tmp_path, depth):
    """#209: native installs have no /proc, so the selected directory is walked to any depth."""
    root, repo, alias = _bind_mounted_storage(monkeypatch, alias_depth=depth)
    monkeypatch.setattr(path_policy, "_MOUNTINFO", str(tmp_path / "none"))
    assert path_policy.storage_aliases() == ()
    parent = repo
    while parent != os.path.dirname(root):
        assert "STORAGE_DIR" in _refused(parent, root), parent
        parent = os.path.dirname(parent)
    other = os.path.join(root, "other")
    assert resolve_under_roots(other, [root], "dir") == other


def test_storage_itself_is_not_reported_as_alias(monkeypatch):
    lab = os.path.realpath(tempfile.mkdtemp(prefix="vgalias_"))
    storage = os.path.join(lab, "storage")
    os.makedirs(os.path.join(storage, "db"))
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{storage}/db/x.db")
    monkeypatch.setattr(settings, "scan_allowed_roots", lab)
    assert path_policy.storage_aliases() == ()


def test_startup_warns_about_storage_alias(monkeypatch, caplog):
    from api.services import scm_service
    _, _, alias = _bind_mounted_storage(monkeypatch)
    scm_service.startup_path_checks()
    assert any("[path-policy]" in r.getMessage() and alias in r.getMessage() for r in caplog.records)


def test_outside_roots_answer_does_not_depend_on_existence(root, tmp_path):
    outside = os.path.realpath(str(tmp_path))
    exists = os.path.join(outside, "there")
    os.makedirs(exists)
    probes = (exists, os.path.join(outside, "missing"),
              os.path.join(exists, "..", "..", os.path.basename(root), "nope"))
    messages = []
    for p in probes:
        with pytest.raises(PathNotAllowed) as e:
            resolve_under_roots(p, [root], "dir")
        assert not e.value.public, p
        messages.append(str(e.value))
    assert messages[0] == messages[1]
    c, h = _client()
    pid = _project(c, h)
    details = set()
    for p in probes[:2]:
        r = c.post(f"/api/projects/{pid}/scans", headers=h, json={"scan_path": p, "scan_types": ["SECRETS"]})
        assert r.status_code == 400
        details.add(r.json()["detail"])
    assert details == {f"scan_path phải nằm trong: {root}"}


def test_secret_files_do_not_reveal_existence(root):
    present = os.path.join(root, "a.pem")
    open(present, "w").close()
    missing = os.path.join(root, "b.pem")
    assert _refused(present, root, "file") == _refused(missing, root, "file")


def test_symlink_leaving_the_root_gets_generic_answer(root, tmp_path):
    link = os.path.join(root, "out")
    os.symlink(str(tmp_path), link)
    with pytest.raises(PathNotAllowed) as e:
        resolve_under_roots(link, [root], "dir")
    assert not e.value.public


def test_scan_api_returns_reason_under_root(root):
    c, h = _client()
    pid = _project(c, h)
    r = c.post(f"/api/projects/{pid}/scans", headers=h,
               json={"scan_path": os.path.join(root, "nope"), "scan_types": ["SECRETS"]})
    assert r.status_code == 400
    assert r.json()["detail"] == "scan_path bị từ chối: không phải thư mục tồn tại"


def test_native_home_root_is_not_walked(monkeypatch):
    _, _, alias = _bind_mounted_storage(monkeypatch)
    home = os.path.dirname(os.path.dirname(alias))   # the scan root of the fixture
    monkeypatch.setenv("HOME", home)
    monkeypatch.setattr(settings, "scan_allowed_roots", "")
    monkeypatch.setattr(settings, "deploy_mode", "native")
    assert path_policy.storage_aliases() == ()
    assert "STORAGE_DIR" in _refused(os.path.join(alias, "db"), home)


# ── #192: storage subfolder as a root, and aliases deeper than the walk (mount table) ──
def _mounted_lab(monkeypatch, tmp_path, ws_source, extra=()):
    """A fake /proc/self/mountinfo: the app storage is host directory /h/app/storage, the scan root
    is a bind mount of `ws_source`. The directories are real and distinct, so only the mount table
    can tell that they are the same files."""
    lab = os.path.realpath(str(tmp_path))
    storage = os.path.join(lab, "app", "storage")
    ws = os.path.join(lab, "my ws")   # a space is escaped as \040 in mountinfo
    for d in (os.path.join(storage, "db"), ws):
        os.makedirs(d, exist_ok=True)
    mounts = [("/", "0:1", "/"), (storage, "0:52", "/h/app/storage"), (ws, "0:52", ws_source),
              *[(os.path.join(ws, point), dev, source) for point, dev, source in extra]]
    table = tmp_path / "mountinfo"
    table.write_text("".join(
        f"{n} 1 {dev} {source} {point.replace(' ', chr(92) + '040')} rw - fakeowner src rw\n"
        for n, (point, dev, source) in enumerate(mounts, 10)))
    monkeypatch.setattr(path_policy, "_MOUNTINFO", str(table))
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{storage}/db/x.db")
    monkeypatch.setattr(settings, "scan_allowed_roots", ws)
    monkeypatch.setattr(settings, "file_assistant_allowed_roots", "")
    return ws


@pytest.mark.parametrize("source", ["/h/app/storage/db", "/h/app/storage/scm_work", "/h/app/storage/a/b/c/d"])
def test_scan_root_that_is_a_storage_subfolder_refused(monkeypatch, tmp_path, source):
    ws = _mounted_lab(monkeypatch, tmp_path, source)
    f = os.path.join(ws, "notes.txt")
    open(f, "w").close()
    assert path_policy.storage_aliases() == (ws,)
    assert "STORAGE_DIR" in _refused(ws, ws)
    assert "STORAGE_DIR" in _refused(f, ws, "file")


def test_file_assistant_cannot_open_file_in_mounted_storage_subfolder(monkeypatch, tmp_path):
    ws = _mounted_lab(monkeypatch, tmp_path, "/h/app/storage/db")
    f = os.path.join(ws, "dump.txt")
    open(f, "w").close()
    monkeypatch.setattr(settings, "feature_file_assistant", True)
    c, h = _client(UserRole.ADMIN)
    r = c.post("/api/file-assistant/sessions", headers=h,
               json={"files": [{"path": f, "name": "dump.txt", "type": "txt", "size_bytes": 0}]})
    assert r.status_code == 400 and "STORAGE_DIR" in r.json()["detail"], r.text


def test_parents_of_deep_storage_alias_refused(monkeypatch, tmp_path):
    ws = _mounted_lab(monkeypatch, tmp_path, "/h2")
    # /h2/a/b/c/d/VG/storage on the host is the app storage
    table = tmp_path / "mountinfo"
    table.write_text(table.read_text().replace("/h/app/storage ", "/h2/a/b/c/d/VG/storage "))
    deep = os.path.join(ws, "a", "b", "c", "d", "VG")
    for d in (os.path.join(deep, "storage", "db"), os.path.join(ws, "a", "other")):
        os.makedirs(d)
    parts = ["a", "b", "c", "d", "VG", "storage", "db"]
    for n in range(len(parts) + 1):
        bad = os.path.join(ws, *parts[:n])
        assert "STORAGE_DIR" in _refused(bad, ws), bad
    assert path_policy.storage_aliases() == (os.path.join(deep, "storage"),)
    other = os.path.join(ws, "a", "other")
    assert resolve_under_roots(other, [ws], "dir") == other
    c, h = _client()
    pid = _project(c, h)
    r = c.post(f"/api/projects/{pid}/scans", headers=h,
               json={"scan_path": os.path.join(ws, "a"), "scan_types": ["SECRETS"]})
    assert r.status_code == 400 and "STORAGE_DIR" in r.json()["detail"]


def test_storage_mounted_below_a_selected_directory_refused(monkeypatch, tmp_path):
    ws = _mounted_lab(monkeypatch, tmp_path, "/h2", extra=[("proj/data", "0:52", "/h/app/storage/db")])
    os.makedirs(os.path.join(ws, "proj", "data"))
    os.makedirs(os.path.join(ws, "clean"))
    for bad in (ws, os.path.join(ws, "proj"), os.path.join(ws, "proj", "data")):
        assert "STORAGE_DIR" in _refused(bad, ws), bad
    clean = os.path.join(ws, "clean")
    assert resolve_under_roots(clean, [ws], "dir") == clean


def test_other_device_or_hidden_storage_stays_selectable(monkeypatch, tmp_path):
    # same inner path on another filesystem is unrelated
    (tmp_path / "x").mkdir()
    ws = _mounted_lab(monkeypatch, tmp_path / "x", "/h2")
    table = tmp_path / "x" / "mountinfo"
    table.write_text(table.read_text().replace("0:52 /h2 ", "0:99 /h/app "))
    assert resolve_under_roots(ws, [ws], "dir") == ws
    # a mount put on top of the storage copy hides it
    ws = _mounted_lab(monkeypatch, tmp_path / "x", "/h/app", extra=[("storage", "0:7", "/")])
    assert resolve_under_roots(ws, [ws], "dir") == ws


def test_storage_subfolder_recognised_by_inode_without_mount_table(monkeypatch, tmp_path):
    ws = _mounted_lab(monkeypatch, tmp_path, "/h2")
    monkeypatch.setattr(path_policy, "_MOUNTINFO", str(tmp_path / "none"))   # e.g. macOS
    sub = os.path.join(os.path.dirname(ws), "app", "storage", "db")
    real_stat = os.stat

    def stat(p, *a, **k):
        if not isinstance(p, int) and os.fspath(p) == ws:
            return real_stat(sub)
        return real_stat(p, *a, **k)

    monkeypatch.setattr(os, "stat", stat)
    f = os.path.join(ws, "notes.txt")
    open(f, "w").close()
    assert path_policy.storage_aliases() == (ws,)
    assert "STORAGE_DIR" in _refused(ws, ws)
    assert "STORAGE_DIR" in _refused(f, ws, "file")


# ── #209: real symlinks (symlinked storage subfolders, links into the storage) ──
@pytest.fixture
def links(monkeypatch, tmp_path):
    """(scan root, app storage) side by side; the storage is not below the root."""
    lab = os.path.realpath(str(tmp_path))
    storage, root = os.path.join(lab, "app", "storage"), os.path.join(lab, "ws")
    for d in (os.path.join(storage, "db"), os.path.join(root, "clean")):
        os.makedirs(d)
    open(os.path.join(storage, "db", "x.db"), "w").close()
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{storage}/db/x.db")
    monkeypatch.setattr(settings, "scan_allowed_roots", root)
    monkeypatch.setattr(settings, "file_assistant_allowed_roots", "")
    return root, storage


def _selectable(path, root):
    assert resolve_under_roots(path, [root], "dir") == path


@pytest.mark.parametrize("name", ["reports", os.path.join("intel", "cache")])
def test_target_of_symlinked_storage_subfolder_is_storage(links, name):
    root, storage = links
    target = os.path.join(root, "a", "b", "c", "d", "moved")
    os.makedirs(os.path.join(target, "inner"))
    secret = os.path.join(target, "inner", "r.txt")
    open(secret, "w").close()
    link = os.path.join(storage, name)
    os.makedirs(os.path.dirname(link), exist_ok=True)
    os.symlink(target, link)
    for bad in (root, os.path.join(root, "a"), os.path.dirname(target), target,
                os.path.join(target, "inner")):
        assert "STORAGE_DIR" in _refused(bad, root), bad
    assert "STORAGE_DIR" in _refused(secret, root, "file")
    _selectable(os.path.join(root, "clean"), root)


def test_storage_link_to_a_parent_of_storage_is_ignored(links):
    root, storage = links
    os.symlink(os.path.dirname(os.path.dirname(storage)), os.path.join(storage, "up"))
    _selectable(os.path.join(root, "clean"), root)


@pytest.mark.parametrize("target", [(), ("db",), ("db", "x.db"), ("db", "missing")])
def test_directory_holding_a_link_into_storage_refused(links, target):
    root, storage = links
    deep = os.path.join(root, "proj", "a", "b", "c", "d")
    os.makedirs(deep)
    link = os.path.join(deep, "data")
    os.symlink(os.path.join(storage, *target), link)
    parent = deep
    while parent != os.path.dirname(root):
        assert "STORAGE_DIR" in _refused(parent, root), parent
        parent = os.path.dirname(parent)
    _selectable(os.path.join(root, "clean"), root)


def test_relative_and_chained_links_into_storage_refused(links, tmp_path):
    root, storage = links
    proj = os.path.join(root, "proj")
    os.makedirs(proj)
    os.symlink(os.path.relpath(os.path.join(storage, "db"), proj), os.path.join(proj, "rel"))
    assert "STORAGE_DIR" in _refused(proj, root)
    os.remove(os.path.join(proj, "rel"))
    hop = os.path.join(str(tmp_path), "hop")
    os.symlink(storage, hop)
    os.symlink(hop, os.path.join(proj, "chain"))
    assert "STORAGE_DIR" in _refused(proj, root)


def test_other_links_stay_selectable_and_are_not_followed(links, tmp_path):
    root, storage = links
    outside = os.path.join(str(tmp_path), "outside")
    os.makedirs(outside)
    os.symlink(storage, os.path.join(outside, "s"))   # only reachable by following `out`
    proj = os.path.join(root, "proj")
    os.makedirs(proj)
    os.symlink(outside, os.path.join(proj, "out"))
    os.symlink(proj, os.path.join(proj, "self"))
    os.symlink(os.path.join(proj, "loop"), os.path.join(proj, "loop"))
    os.symlink(os.path.join(proj, "nowhere"), os.path.join(proj, "dangling"))
    _selectable(proj, root)


def test_padded_tree_with_a_link_beyond_the_bound_is_refused(links, monkeypatch, caplog):
    root, storage = links
    proj = os.path.join(root, "pad")
    for i in range(20):
        os.makedirs(os.path.join(proj, f"d{i:02d}"))
    deep = os.path.join(proj, "d19", "y", "z")
    os.makedirs(deep)
    os.symlink(os.path.join(storage, "db", "x.db"), os.path.join(deep, "leak.py"))
    monkeypatch.setattr(path_policy.settings, "path_check_max_dirs", 5)
    assert "quá lớn" in _refused(proj, root)
    assert any("not checked completely" in r.getMessage() for r in caplog.records)
    c, h = _client()
    pid = _project(c, h)
    r = c.post(f"/api/projects/{pid}/scans", headers=h,
               json={"scan_path": proj, "scan_types": ["SECRETS"]})
    assert r.status_code == 400 and "quá lớn" in r.json()["detail"], r.text


def test_time_bound_applies_inside_one_huge_directory(links, monkeypatch):
    root, _ = links
    proj = os.path.join(root, "flat")
    os.makedirs(proj)
    for i in range(50):
        open(os.path.join(proj, f"f{i}"), "w").close()
    ticks = iter(range(10_000))
    # each look at the clock is one second later
    monkeypatch.setattr(path_policy, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    path_policy.storage_aliases()
    assert "quá lớn" in _refused(proj, root)
    assert next(ticks) < 20   # stopped inside the directory, not after its 50 entries


def test_time_bound_applies_to_empty_directories(links, monkeypatch):
    root, _ = links
    proj = os.path.join(root, "empty")
    for i in range(50):
        os.makedirs(os.path.join(proj, f"d{i}"))
    path_policy.storage_aliases()
    # the 50 entries are listed in time; the clock passes the bound among the empty directories
    ticks = iter(range(10_000))
    monkeypatch.setattr(path_policy, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    monkeypatch.setattr(path_policy.settings, "path_check_max_seconds", 60)
    assert "quá lớn" in _refused(proj, root)
    assert next(ticks) < 70


def test_path_check_does_not_block_the_event_loop(links, monkeypatch):
    root, _ = links
    c, h = _client()
    pid = _project(c, h)
    release, lock = threading.Event(), threading.Lock()
    running, peak, released_in_time = 0, 0, []

    def slow(path, roots, kind):
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        released_in_time.append(release.wait(10))
        with lock:
            running -= 1
        raise PathNotAllowed("slow", True)

    monkeypatch.setattr(path_policy, "resolve_under_roots", slow)

    async def run():
        transport = httpx.ASGITransport(app=c.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            posts = [asyncio.create_task(ac.post(
                f"/api/projects/{pid}/scans", headers=h,
                json={"scan_path": root, "scan_types": ["SECRETS"]})) for _ in range(4)]
            while not running:
                await asyncio.sleep(0.01)
            health = await ac.get("/api/health")
            await asyncio.sleep(0.2)
            release.set()
            return health, await asyncio.gather(*posts)

    health, posts = _run(run())
    assert health.status_code == 200
    # per-user cap of 2: two checks run/wait and are refused by policy, the rest get 429
    assert sorted(r.status_code for r in posts) == [400, 400, 429, 429]
    assert all(released_in_time), "the event loop was blocked while a check ran"
    assert peak == 1   # one user holds one worker


def test_path_checks_are_capped_across_users(monkeypatch):
    release, lock = threading.Event(), threading.Lock()
    running, peak = 0, 0

    def slow(path, roots, kind):
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        release.wait(10)
        with lock:
            running -= 1
        return path

    monkeypatch.setattr(path_policy, "resolve_under_roots", slow)
    from api.routes import scans

    async def run():
        tasks = [asyncio.create_task(scans._check_scan_path(f"/p{i}", [], f"cap-user-{i}"))
                 for i in range(5)]
        await asyncio.sleep(0.3)
        release.set()
        return await asyncio.gather(*tasks)

    assert _run(run()) == [f"/p{i}" for i in range(5)]
    assert peak == scans._PATH_CHECK_WORKERS


# ── #209: scanners that open files do not report from symlinked ones ──
@pytest.fixture
def linked_tree(tmp_path):
    """A tree with a normal file and a symlink to a file outside it, for several tools."""
    tree, outside = tmp_path / "tree", tmp_path / "outside"
    for d in (tree, outside):
        d.mkdir()
    for name in ("app.py", "main.tf", "docker-compose.yml"):
        (outside / name).write_text("services:\n  a:\n    image: private/image:1\n")
        os.symlink(outside / name, tree / f"link_{name}" if name != "docker-compose.yml" else tree / name)
    (tree / "ok.py").write_text("x = 1\n")
    (tree / "ok.tf").write_text("")
    os.symlink(outside, tree / "dirlink")
    return str(tree)


def test_via_symlink(linked_tree):
    from scanner.scanners.base import via_symlink
    assert not via_symlink(os.path.join(linked_tree, "ok.py"), linked_tree)
    assert not via_symlink("ok.py", linked_tree)
    assert via_symlink(os.path.join(linked_tree, "link_app.py"), linked_tree)
    assert via_symlink(os.path.join(linked_tree, "dirlink", "app.py"), linked_tree)
    assert via_symlink(os.path.join(os.path.dirname(linked_tree), "outside", "app.py"), linked_tree)


def test_bandit_drops_results_from_symlinked_files(linked_tree, monkeypatch):
    from scanner.scanners import sast

    async def fake(cmd, **kw):
        return 1, json.dumps({"results": [
            {"filename": os.path.join(linked_tree, n), "line_number": 1, "test_id": "B1",
             "test_name": "t", "code": f"code of {n}"} for n in ("ok.py", "link_app.py")]}), ""

    monkeypatch.setattr(sast, "run_command", fake)
    scanner = sast.BanditScanner(linked_tree)
    assert [f["file_path"] for f in _run(scanner.scan())] == ["ok.py"]
    assert any("bandit: 1 symlinked" in w for w in scanner.warnings)


def test_checkov_drops_results_from_symlinked_files(linked_tree, monkeypatch):
    from scanner.scanners import iac

    async def fake(self, framework_args, timeout):
        if "--skip-framework" in framework_args:
            return []
        return [{"check_type": "terraform", "results": {"failed_checks": [
            {"check_id": "CKV_X", "file_path": f"/{n}", "file_line_range": [1, 2],
             "file_abs_path": os.path.join(linked_tree, n)} for n in ("ok.tf", "link_main.tf")]}}]

    monkeypatch.setattr(iac.CheckovScanner, "_run_pass", fake)
    scanner = iac.CheckovScanner(linked_tree)
    assert [f["file_path"] for f in _run(scanner.scan())] == ["ok.tf"]
    assert any("checkov: 1 symlinked" in w for w in scanner.warnings)


def test_detect_secrets_and_compose_skip_symlinked_files(linked_tree):
    from scanner.scanners.container import TrivyContainerScanner
    from scanner.scanners.secrets import DetectSecretsScanner
    files = DetectSecretsScanner(linked_tree)._collect_files()
    assert files and not any(os.path.islink(f) for f in files)
    assert _run(TrivyContainerScanner(linked_tree)._extract_images_from_compose()) == []


def test_scan_api_refuses_directory_with_link_into_storage(links):
    root, storage = links
    proj = os.path.join(root, "proj")
    os.makedirs(proj)
    os.symlink(os.path.join(storage, "db"), os.path.join(proj, "data"))
    c, h = _client()
    pid = _project(c, h)
    r = c.post(f"/api/projects/{pid}/scans", headers=h,
               json={"scan_path": proj, "scan_types": ["SECRETS"]})
    assert r.status_code == 400 and "STORAGE_DIR" in r.json()["detail"], r.text


def test_mounted_copy_of_a_symlinked_storage_subfolder_refused(monkeypatch, tmp_path):
    # storage/reports is a link to a directory on device 0:60 that is also mounted into the root
    ws = _mounted_lab(monkeypatch, tmp_path, "/h2", extra=[("copy", "0:60", "/r")])
    lab = os.path.dirname(ws)
    target = os.path.join(lab, "elsewhere")
    os.makedirs(target)
    os.makedirs(os.path.join(ws, "copy"))
    os.symlink(target, os.path.join(lab, "app", "storage", "reports"))
    table = tmp_path / "mountinfo"
    table.write_text(table.read_text() + f"99 1 0:60 /r {target} rw - fakeowner src rw\n")
    for bad in (ws, os.path.join(ws, "copy")):
        assert "STORAGE_DIR" in _refused(bad, ws), bad


def test_walk_bound_defaults_match_previous_constants():
    from api.config import Settings
    s = Settings()
    assert s.path_check_max_dirs == 100_000
    assert s.path_check_max_seconds == 5.0


@pytest.mark.parametrize("name,value", [
    ("PATH_CHECK_MAX_DIRS", "0"), ("PATH_CHECK_MAX_DIRS", "-5"),
    ("PATH_CHECK_MAX_DIRS", "999"), ("PATH_CHECK_MAX_DIRS", "2000001"),
    ("PATH_CHECK_MAX_SECONDS", "0"), ("PATH_CHECK_MAX_SECONDS", "-1"),
    ("PATH_CHECK_MAX_SECONDS", "0.5"), ("PATH_CHECK_MAX_SECONDS", "121"),
])
def test_walk_bound_settings_reject_out_of_range(monkeypatch, name, value):
    from pydantic import ValidationError
    from api.config import Settings
    monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError):
        Settings()


def test_walk_dir_bound_is_configurable_and_fail_closed(links, monkeypatch):
    root, _ = links
    proj = os.path.join(root, "bound")
    for i in range(10):
        os.makedirs(os.path.join(proj, f"d{i}"))
    # 1 top + 10 children = 11 directories examined
    monkeypatch.setattr(path_policy.settings, "path_check_max_dirs", 10)
    assert "quá lớn" in _refused(proj, root)
    monkeypatch.setattr(path_policy.settings, "path_check_max_dirs", 11)
    assert resolve_under_roots(proj, [root], "dir")


def test_raised_seconds_bound_lets_a_slow_walk_finish(links, monkeypatch):
    root, _ = links
    proj = os.path.join(root, "slowwalk")
    for i in range(5):
        os.makedirs(os.path.join(proj, f"d{i}"))
    path_policy.storage_aliases()
    ticks = iter(range(10_000))   # every look at the clock is one second later
    monkeypatch.setattr(path_policy, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    monkeypatch.setattr(path_policy.settings, "path_check_max_seconds", 5.0)
    assert "quá lớn" in _refused(proj, root)
    monkeypatch.setattr(path_policy.settings, "path_check_max_seconds", 120.0)
    assert resolve_under_roots(proj, [root], "dir")


def test_incomplete_refusal_names_the_settings(links, monkeypatch):
    root, _ = links
    proj = os.path.join(root, "hint")
    os.makedirs(os.path.join(proj, "a"))
    monkeypatch.setattr(path_policy.settings, "path_check_max_dirs", 1)
    msg = _refused(proj, root)
    assert "PATH_CHECK_MAX_SECONDS" in msg and "PATH_CHECK_MAX_DIRS" in msg


# ── #246: per-user queue cap ──
def _gated_resolver(monkeypatch):
    release, lock = threading.Event(), threading.Lock()
    state = {"running": 0, "peak": 0, "calls": 0}

    def slow(path, roots, kind):
        with lock:
            state["running"] += 1
            state["calls"] += 1
            state["peak"] = max(state["peak"], state["running"])
        release.wait(10)
        with lock:
            state["running"] -= 1
        return path

    monkeypatch.setattr(path_policy, "resolve_under_roots", slow)
    return release, state


def test_queue_cap_gives_429_to_one_user_not_to_another(monkeypatch):
    from fastapi import HTTPException
    from api.routes import scans
    release, _ = _gated_resolver(monkeypatch)
    cap = scans.settings.path_check_max_queued_per_user

    async def run():
        mine = [asyncio.create_task(scans._check_scan_path(f"/p{i}", [], "q-user-a"))
                for i in range(cap)]
        await asyncio.sleep(0.2)
        with pytest.raises(HTTPException) as e:
            await scans._check_scan_path("/extra", [], "q-user-a")
        assert e.value.status_code == 429 and e.value.headers["Retry-After"] == "5"
        other = asyncio.create_task(scans._check_scan_path("/other", [], "q-user-b"))
        await asyncio.sleep(0.2)
        release.set()
        return await asyncio.gather(*mine, other)

    assert len(_run(run())) == cap + 1
    assert scans._path_check_pending == {}


def test_cancelled_request_keeps_its_slot_until_the_walk_ends(monkeypatch):
    from api.routes import scans
    release, state = _gated_resolver(monkeypatch)

    async def run():
        first = asyncio.create_task(scans._check_scan_path("/a", [], "q-user-c"))
        await asyncio.sleep(0.2)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert scans._path_check_pending.get("q-user-c") == 1   # walk still occupies the worker
        second = asyncio.create_task(scans._check_scan_path("/b", [], "q-user-c"))
        await asyncio.sleep(0.3)
        assert state["calls"] == 1 and state["peak"] == 1       # not started alongside the first
        release.set()
        assert await second == "/b"
        await asyncio.sleep(0.1)

    _run(run())
    assert scans._path_check_pending == {}


def test_cancelled_waiter_and_errors_leave_no_counters(monkeypatch):
    from api.routes import scans
    release, state = _gated_resolver(monkeypatch)

    async def run():
        running = asyncio.create_task(scans._check_scan_path("/a", [], "q-user-d"))
        await asyncio.sleep(0.2)
        waiter = asyncio.create_task(scans._check_scan_path("/b", [], "q-user-d"))
        await asyncio.sleep(0.1)
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        assert scans._path_check_pending["q-user-d"] == 1
        release.set()
        await running
        await asyncio.sleep(0.1)

        def refuse(path, roots, kind):
            raise PathNotAllowed("no", path)
        monkeypatch.setattr(path_policy, "resolve_under_roots", refuse)
        with pytest.raises(PathNotAllowed):
            await scans._check_scan_path("/c", [], "q-user-d")
        await asyncio.sleep(0.1)

    _run(run())
    assert state["calls"] == 1
    assert scans._path_check_pending == {}


def test_total_ceiling_gives_503(monkeypatch):
    from fastapi import HTTPException
    from api.routes import scans
    release, _ = _gated_resolver(monkeypatch)
    monkeypatch.setattr(scans.settings, "path_check_max_queued_total", 3)

    async def run():
        ts = [asyncio.create_task(scans._check_scan_path("/p", [], f"q-tot-{i}")) for i in range(3)]
        await asyncio.sleep(0.2)
        with pytest.raises(HTTPException) as e:
            await scans._check_scan_path("/x", [], "q-tot-new")
        assert e.value.status_code == 503
        release.set()
        await asyncio.gather(*ts)
        await asyncio.sleep(0.1)

    _run(run())
    assert scans._path_check_pending == {}
