"""[#34] File Assistant UI: trang tĩnh được phục vụ + wire vào SPA; streaming WebSocket đầu-cuối (engine giả).

An toàn (auth/RBAC, path-traversal create_session/chunks, feature-off 404, cờ default false) đã có ở
tests/test_ws_auth.py, tests/test_rbac_matrix.py, tests/test_path_policy.py — không lặp lại ở đây.
"""
import pathlib

import pytest
from starlette.websockets import WebSocketDisconnect

from api.config import settings
from tests._authutil import bearer, login, make_user, new_client

WEB = pathlib.Path(__file__).resolve().parents[1] / "web"


# ── UI tĩnh được phục vụ + wire vào SPA ─────────────────────────────────────
def test_file_assistant_page_served():
    c = new_client()
    r = c.get("/static/file-assistant.html")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    body = r.text
    assert "/api/file-assistant" in body                     # gọi đúng API
    assert "/chat/stream" in body and "WebSocket(" in body   # streaming client
    assert "/api/features" in body                           # tôn trọng cờ tính năng
    assert ".textContent = text" in body and "innerHTML" not in body.split(".textContent = text")[0][-400:]
    assert '"vi"' in body and '"en"' in body                 # i18n vi + en


def test_jsx_removed_and_html_present():
    assert (WEB / "file-assistant.html").exists()
    assert not (WEB / "file-assistant.jsx").exists()          # React .jsx (không build được) đã bỏ


def test_spa_nav_wired():
    idx = (WEB / "index.html").read_text(encoding="utf-8")
    assert "navigate('fileassistant')" in idx and 'id="nav-fileassistant"' in idx
    assert 'id="page-fileassistant"' in idx
    assert "/static/file-assistant.html" in idx               # nút mở trang


def test_page_uses_textContent_not_innerhtml_for_messages():
    body = (WEB / "file-assistant.html").read_text(encoding="utf-8")
    # addMsg phải dùng textContent cho nội dung (chống XSS từ nội dung file/model)
    i = body.index("function addMsg")
    block = body[i:i + 400]
    assert "el.textContent = text" in block and "el.innerHTML" not in block


def test_default_flag_is_true():
    # #166 bật File Assistant mặc định (default False -> True) trong api/config.py.
    from api.config import Settings
    assert Settings.model_fields["feature_file_assistant"].default is True


# ── streaming đầu-cuối (server) với engine giả ──────────────────────────────
class _FakeEngine:
    def __init__(self, *a, **k):
        pass

    async def process_user_message(self, session, content, stream=False):
        async def gen():
            for ch in ("Hel", "lo ", "world"):
                yield ch
        return gen()

    def estimate_context_tokens(self, text):
        return len(text or "")


@pytest.fixture
def _fa_on(monkeypatch):
    monkeypatch.setattr(settings, "feature_file_assistant", True)


def _make_session():
    from api.database import SessionLocal
    from api.file_assistant_models import FileAssistantSession
    db = SessionLocal()
    try:
        s = FileAssistantSession(model_used="llama3.2", files_json=[])
        db.add(s)
        db.commit()
        sid = s.id
    finally:
        db.close()
    return sid


def test_stream_chunks_then_complete(monkeypatch, _fa_on):
    from api.routes import file_assistant as fa
    monkeypatch.setattr(fa, "ChatEngine", _FakeEngine)
    sid = _make_session()
    email, _ = make_user()
    c = new_client()
    tok = login(c, email)
    with c.websocket_connect(f"/api/file-assistant/sessions/{sid}/chat/stream", headers=bearer(tok)) as ws:
        ws.send_text('{"content": "hi"}')
        chunks = []
        while True:
            m = ws.receive_json()
            if m["type"] == "chunk":
                chunks.append(m["content"])
            elif m["type"] == "complete":
                assert m.get("message_id")
                break
            else:
                pytest.fail(f"unexpected frame {m}")
    assert "".join(chunks) == "Hello world"
    # assistant message đã được lưu
    from api.database import SessionLocal
    from api.file_assistant_models import FileAssistantMessage, MessageRole
    db = SessionLocal()
    try:
        saved = db.query(FileAssistantMessage).filter(
            FileAssistantMessage.session_id == sid, FileAssistantMessage.role == MessageRole.ASSISTANT).all()
        assert any(m.content == "Hello world" for m in saved)
    finally:
        db.close()


def test_stream_empty_content_ignored(monkeypatch, _fa_on):
    from api.routes import file_assistant as fa
    monkeypatch.setattr(fa, "ChatEngine", _FakeEngine)
    sid = _make_session()
    email, _ = make_user()
    c = new_client()
    tok = login(c, email)
    with c.websocket_connect(f"/api/file-assistant/sessions/{sid}/chat/stream", headers=bearer(tok)) as ws:
        ws.send_text('{"content": "   "}')     # rỗng → bỏ qua, không stream
        ws.send_text('{"content": "go"}')
        got_complete = False
        for _ in range(10):
            m = ws.receive_json()
            if m["type"] == "complete":
                got_complete = True
                break
        assert got_complete
