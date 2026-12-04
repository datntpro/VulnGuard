"""W4-5 (#178): log server không mang secret / dòng phụ của exception; nav chỉ ADMIN."""
import ast
import asyncio
import builtins
import logging
import pathlib
import secrets

import pytest

from api.routes import file_assistant
from api.services import chat_engine, file_processor, ollama_client, url_guard
from api.services.log_safety import safe_exc

ROOT = pathlib.Path(__file__).resolve().parents[1]

SECRET = "sk-live-" + secrets.token_hex(16)      # sinh lúc chạy, không commit khoá
SECOND = "second-line-" + secrets.token_hex(8)


def _boom(*_a, **_k):
    raise RuntimeError(f"backend failed {SECRET}\n{SECOND}")


async def _aboom(*_a, **_k):
    _boom()


@pytest.fixture
def logs(caplog):
    caplog.set_level(logging.DEBUG)
    return caplog


def _assert_clean(caplog, *must_contain):
    text = caplog.text   # gồm cả traceback do formatter in ra
    assert SECRET not in text and SECOND not in text
    for part in must_contain:
        assert part in text
    assert all(r.exc_info is None for r in caplog.records)


def test_safe_exc_first_line_redacted_and_bounded():
    out = safe_exc(ValueError(f"bad key {SECRET}\n{SECOND}"))
    assert out.startswith("ValueError: bad key ")
    assert SECRET not in out and SECOND not in out
    assert len(safe_exc(ValueError("x " * 500))) == 300
    assert safe_exc(ValueError()) == "ValueError: "


# ── chat_engine ─────────────────────────────────────────────────────────────
class _Query:
    def __init__(self, row):
        self.row = row

    def filter(self, *_a):
        return self

    def first(self):
        return self.row


class _Db:
    def __init__(self, row):
        self.row = row

    def query(self, *_a):
        return _Query(self.row)


class _Row:
    id = "s1"
    files_json = [{"path": f"/data/{SECRET}.txt"}]
    chunk_index_json = [{"chunk_id": "chunk_001"}]
    file_type = "text"


def _engine(db=None):
    eng = chat_engine.ChatEngine.__new__(chat_engine.ChatEngine)
    eng.model, eng.db = "m", db
    return eng


@pytest.fixture
def broken_extract(monkeypatch):
    monkeypatch.setattr(chat_engine, "_safe", lambda p: p)
    monkeypatch.setattr(chat_engine, "extract_text_from_file", _aboom)


def test_chat_engine_initialize_files(logs, broken_extract):
    asyncio.run(_engine().initialize_session_files(_Row()))
    _assert_clean(logs, "Processing file", "Failed to process", "RuntimeError")


def test_chat_engine_generate(logs):
    class _Summaries(_Query):
        def all(self):
            return []

    class _SummaryDb:
        def query(self, *_a):
            return _Summaries(None)

        def add(self, *_a):
            pass

        def commit(self):
            pass

    class _Ollama:
        generate = staticmethod(_aboom)

    eng = _engine(_SummaryDb())
    eng.ollama = _Ollama()
    with pytest.raises(RuntimeError):
        asyncio.run(eng.process_user_message(_Row(), "hi"))
    _assert_clean(logs, "Failed to generate response: RuntimeError")


def test_chat_engine_get_chunk(logs, broken_extract):
    out = asyncio.run(_engine(_Db(_Row())).get_file_chunk("s1", "/data/a.txt", "chunk_001"))
    assert out == {"error": "fa_chunk_error"}
    _assert_clean(logs, "Failed to get chunk: RuntimeError", "_aboom")   # vẫn còn frame để gỡ lỗi


def test_chat_engine_search(logs, broken_extract):
    assert asyncio.run(_engine(_Db(_Row())).search_files("s1", "q")) == []
    _assert_clean(logs, "Failed to search", "RuntimeError")


# ── ollama_client ───────────────────────────────────────────────────────────
@pytest.mark.parametrize("call,message", [
    (lambda c: c.health_check(), "Ollama health check failed"),
    (lambda c: c.get_available_models(), "Failed to get models"),
    (lambda c: c.embed_text("m", "t"), "Failed to get embeddings"),
])
def test_ollama_simple_calls(logs, monkeypatch, call, message):
    monkeypatch.setattr(url_guard, "guarded_async_client", _boom)
    asyncio.run(call(ollama_client.OllamaClient(base_url="http://localhost:11434")))
    _assert_clean(logs, message, "RuntimeError")


def test_ollama_generate_retry(logs, monkeypatch):
    async def _no_sleep(_s):
        pass

    monkeypatch.setattr(url_guard, "guarded_async_client", _boom)
    monkeypatch.setattr(ollama_client.asyncio, "sleep", _no_sleep)
    client = ollama_client.OllamaClient(base_url="http://localhost:11434", max_retries=1)
    with pytest.raises(RuntimeError):
        asyncio.run(client.generate("m", "p"))
    _assert_clean(logs, "Ollama error (retry 1): RuntimeError")


async def _collect(agen):
    return [x async for x in agen]


def test_ollama_stream_error(logs, monkeypatch):
    monkeypatch.setattr(url_guard, "guarded_async_client", _boom)
    client = ollama_client.OllamaClient(base_url="http://localhost:11434")
    out = asyncio.run(_collect(client.generate_stream("m", "p")))
    assert out == ["\n\n[Error: fa_model_error]"]
    _assert_clean(logs, "Streaming error: RuntimeError")


class _Ctx:
    def __init__(self, value):
        self.value = value

    async def __aenter__(self):
        return self.value

    async def __aexit__(self, *_a):
        return False


BAD_LINE = f"not json {SECRET} {SECOND}"


class _Response:
    status_code = 200

    async def aiter_lines(self):
        yield BAD_LINE


class _Client:
    def stream(self, *_a, **_k):
        return _Ctx(_Response())


@pytest.mark.parametrize("call", [
    lambda c: c.generate("m", "p"),
    lambda c: _collect(c.generate_stream("m", "p")),
])
def test_ollama_unparsable_line_logs_length_only(logs, monkeypatch, call):
    monkeypatch.setattr(url_guard, "guarded_async_client", lambda *a, **k: _Ctx(_Client()))
    asyncio.run(call(ollama_client.OllamaClient(base_url="http://localhost:11434")))
    _assert_clean(logs, f"Failed to parse chunk ({len(BAD_LINE)} chars)")


# ── file_processor ──────────────────────────────────────────────────────────
@pytest.fixture
def broken_open(monkeypatch):
    real_import = builtins.__import__

    def _import(name, *a, **k):
        if name in ("pypdf", "docx"):
            module = type("M", (), {"PdfReader": _boom, "Document": _boom})
            return module
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", _import)
    monkeypatch.setattr(file_processor, "open", _boom, raising=False)


@pytest.mark.parametrize("func,message", [
    (file_processor._extract_text_file, "Failed to read text file"),
    (file_processor._extract_docx, "Failed to extract DOCX"),
])
def test_file_processor_extractors(logs, broken_open, func, message):
    with pytest.raises(RuntimeError):
        asyncio.run(func(f"/data/{SECRET}"))
    _assert_clean(logs, message, "RuntimeError")


def test_file_processor_pdf(logs, broken_open, tmp_path, monkeypatch):
    monkeypatch.delattr(file_processor, "open")   # mở được file, PdfReader mới lỗi
    pdf = tmp_path / "a.pdf"
    pdf.write_bytes(b"%PDF-1.4")
    with pytest.raises(RuntimeError):
        asyncio.run(file_processor._extract_pdf(str(pdf)))
    _assert_clean(logs, "Failed to extract PDF", "RuntimeError")


def test_file_processor_dispatch_and_images(logs, monkeypatch, tmp_path):
    doc = tmp_path / "a.txt"
    doc.write_text("x")
    monkeypatch.setattr(file_processor, "_extract_text_file", _aboom)
    with pytest.raises(RuntimeError):
        asyncio.run(file_processor.extract_text_from_file(str(doc)))
    import zipfile
    monkeypatch.setattr(zipfile, "ZipFile", _boom)
    assert file_processor.extract_images_from_file(str(tmp_path / "a.docx")) == []
    _assert_clean(logs, "Failed to extract", "Không trích được ảnh từ")


def test_file_assistant_route_helper(logs):
    try:
        _boom()
    except RuntimeError as exc:
        file_assistant._log_failure("send message", exc)
    _assert_clean(logs, "File Assistant send message failed: RuntimeError", "_boom")


# ── Chặn hồi quy tĩnh ───────────────────────────────────────────────────────
@pytest.mark.parametrize("path", [
    "api/services/chat_engine.py",
    "api/services/ollama_client.py",
    "api/services/file_processor.py",
])
def test_no_raw_exception_in_logger_calls(path):
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    bad = []
    for handler in (n for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler)):
        for call in ast.walk(handler):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and isinstance(call.func.value, ast.Name) and call.func.value.id == "logger"):
                continue
            if call.func.attr == "exception" or any(k.arg == "exc_info" for k in call.keywords):
                bad.append(call.lineno)
            # tên exception chỉ được dùng trong safe_exc(e) hoặc e.__traceback__
            allowed = set()
            for node in ast.walk(call):
                if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "safe_exc":
                    allowed.update(id(a) for a in node.args)
                if isinstance(node, ast.Attribute) and node.attr == "__traceback__":
                    allowed.add(id(node.value))
            bad.extend(call.lineno for node in ast.walk(call)
                       if isinstance(node, ast.Name) and node.id == handler.name
                       and id(node) not in allowed)
    assert not bad, f"{path}: logger call ghi exception thô ở dòng {bad}"


# ── UI (không có hạ tầng test JS: chỉ chốt cấu trúc, hành vi kiểm tay) ──────
def test_admin_only_nav_markup():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    for nav in ("nav-coworker", "nav-fileassistant"):
        assert f'id="{nav}" style="display:none"' in html      # ẩn tới khi biết là ADMIN
    assert "currentUser?.role === 'ADMIN'" in html
    js = (ROOT / "web" / "nav-registry.js").read_text(encoding="utf-8")
    for page, flag in (("coworker", "coworker"), ("fileassistant", "file_assistant")):
        assert f"page: '{page}', feature: '{flag}', adminOnly: true" in js
