"""#179: collector self-check, validator pre-check, startup signal, scrubbed log lines, legacy-key scrub script.
Mọi khoá sinh lúc chạy."""
import asyncio
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import stat
import threading
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import quote

import pytest

from scanner.pentest import oob
from scanner.pentest.settings import pentest_settings
from scanner.pentest.validators.base import Candidate
from scanner.pentest.validators.ssrf_oob import SSRFValidator
from scripts import scrub_legacy_oob_key as scrub_script

TAG_RE = re.compile(r"vgw1-[0-9a-f]{32}", re.IGNORECASE)


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@pytest.fixture(autouse=True)
def _clean_cache():
    oob._self_check_cache.clear()
    yield
    oob._self_check_cache.clear()


@pytest.fixture()
def stub():
    """Collector in-process với khoá tuỳ chọn; ghi lại path của mọi request."""
    servers = []

    def start(admin_key, write_key):
        seen = []

        class H(oob.make_handler(oob._Store(), admin_key, write_key)):
            def _h(self):
                seen.append(self.path)
                super()._h()
            do_GET = _h

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}", seen

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def _closed_base():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return f"http://127.0.0.1:{port}"


# ───────── self-check ─────────
@pytest.mark.parametrize("collector_write, api_write, expected", [
    ("same", "same", "ok"),
    ("none", "none", "ok"),
    ("a", "b", "write_rejected"),
    ("none", "a", "write_rejected"),       # collector không khoá, API có khoá
    ("a", "none", "write_rejected"),       # collector có khoá, API không khoá
])
def test_self_check_write_key_matrix(stub, collector_write, api_write, expected):
    keys = {"same": secrets.token_hex(16), "a": secrets.token_hex(16), "b": secrets.token_hex(16), "none": ""}
    admin = secrets.token_hex(16)
    base, seen = stub(admin, keys[collector_write])
    col = oob.RemoteCollector(base, admin_key=admin, write_key=keys[api_write])
    code, msg = run(col.self_check())
    assert code == expected and bool(msg) == (expected != "ok")
    for k in (keys[api_write], admin):
        if k:
            assert k not in msg and not any(k in p for p in seen)      # khoá thô không bao giờ nằm trong URL
    assert "vgw1-" not in msg


def test_self_check_admin_key_rejected_and_unreachable(stub):
    base, _ = stub(secrets.token_hex(16), "")
    assert run(oob.RemoteCollector(base, admin_key=secrets.token_hex(16)).self_check())[0] == "admin_key_rejected"
    assert run(oob.RemoteCollector(_closed_base(), admin_key=secrets.token_hex(16)).self_check())[0] == "unreachable"


def test_self_check_writes_through_admin_base(stub):
    admin, write = secrets.token_hex(16), secrets.token_hex(16)
    base, seen = stub(admin, write)
    col = oob.RemoteCollector(_closed_base(), admin_base=base, admin_key=admin, write_key=write)
    assert run(col.self_check())[0] == "ok" and len(seen) == 2


def test_local_collector_self_check_is_ok():
    col = oob.LocalCollector()
    try:
        assert run(col.self_check()) == ("ok", "")
    finally:
        col.close()


def test_self_check_cache_ttl(monkeypatch):
    now, calls, result = [1000.0], [], ["write_rejected"]

    async def probe(self):
        calls.append(1)
        return result[0]

    monkeypatch.setattr(oob.RemoteCollector, "_probe_self", probe)
    monkeypatch.setattr(oob.time, "monotonic", lambda: now[0])
    admin, write = secrets.token_hex(16), secrets.token_hex(16)
    col = oob.RemoteCollector("http://oob.lab:8081", admin_key=admin, write_key=write)

    def check():
        return _drive(col.self_check())[0]

    assert check() == "write_rejected"
    now[0] += 59
    assert check() == "write_rejected" and len(calls) == 1
    now[0] += 2                                  # lỗi chỉ cache 60 s
    result[0] = "ok"
    assert check() == "ok" and len(calls) == 2
    now[0] += 299
    assert check() == "ok" and len(calls) == 2
    now[0] += 2
    assert check() == "ok" and len(calls) == 3
    col.write_key = secrets.token_hex(16)        # đổi khoá → không dùng lại cache
    check()
    assert len(calls) == 4
    assert write not in repr(oob._self_check_cache) and admin not in repr(oob._self_check_cache)


def _drive(coro):
    """Chạy coroutine không await I/O mà không cần event loop (time.monotonic đang bị giả)."""
    try:
        coro.send(None)
    except StopIteration as e:
        return e.value
    raise AssertionError("coroutine suspended")


# ───────── validator: không gửi gì tới target khi self-check hỏng ─────────
class _Kernel:
    def __init__(self):
        self.calls = []

    async def call_raw(self, tool, inp, thought=""):
        self.calls.append((tool, dict(inp)))
        return {"ran": True, "status_code": 200}, "", False


def test_validator_sends_nothing_when_self_check_fails(stub):
    admin, write = secrets.token_hex(16), secrets.token_hex(16)
    base, _ = stub(admin, secrets.token_hex(16))
    col = oob.RemoteCollector(base, admin_key=admin, write_key=write)
    k = _Kernel()
    res = run(SSRFValidator(col, wait_s=0.5).validate(Candidate("f1", "ssrf", "http://t.lab/fetch", "url"), k))
    assert res.status == "inconclusive" and "self-check failed (write_rejected)" in res.details
    assert k.calls == []
    stored = json.dumps([res.details, res.poc])
    assert "vgw1-" not in stored and write not in stored and admin not in stored
    assert oob.scrub(res.details) == res.details


# ───────── startup signal ─────────
@pytest.mark.parametrize("matching, level, code", [(True, logging.INFO, "ok"), (False, logging.WARNING, "write_rejected")])
def test_startup_self_check_logs_code_only(stub, monkeypatch, caplog, matching, level, code):
    from api import main
    admin, write = secrets.token_hex(16), secrets.token_hex(16)
    base, _ = stub(admin, write if matching else secrets.token_hex(16))
    for name, value in (("oob_url", base), ("oob_admin_url", ""), ("oob_admin_key", admin), ("oob_write_key", write)):
        monkeypatch.setattr(pentest_settings, name, value)
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        run(main._run_oob_self_check())
    records = [r for r in caplog.records if "OOB self-check" in r.getMessage()]
    assert [(r.levelno, r.getMessage()) for r in records] == [(level, f"pentest OOB self-check: {code}")]


def test_startup_self_check_silent_without_collector(monkeypatch, caplog):
    from api import main
    monkeypatch.setattr(pentest_settings, "oob_url", "")
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        run(main._run_oob_self_check())
    assert "OOB self-check" not in caplog.text


@pytest.mark.parametrize("failure, code", [("config", "config_invalid"), ("crash", "error")])
def test_startup_self_check_records_code_and_time_only(monkeypatch, failure, code):
    from api import main

    def boom():
        raise (oob.OobConfigError if failure == "config" else RuntimeError)("http://oob.lab:8081 secret")
    monkeypatch.setattr(oob, "collector_from_settings", boom)
    monkeypatch.setattr(oob, "_last_self_check", None)
    run(main._run_oob_self_check())
    got, checked_at = oob.last_self_check()
    assert got == code and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", checked_at)


@pytest.mark.parametrize("matching, code", [(True, "ok"), (False, "write_rejected")])
def test_startup_self_check_stores_result(stub, monkeypatch, matching, code):
    from api import main
    admin, write = secrets.token_hex(16), secrets.token_hex(16)
    base, _ = stub(admin, write if matching else secrets.token_hex(16))
    for name, value in (("oob_url", base), ("oob_admin_url", ""), ("oob_admin_key", admin), ("oob_write_key", write)):
        monkeypatch.setattr(pentest_settings, name, value)
    monkeypatch.setattr(oob, "_last_self_check", None)
    run(main._run_oob_self_check())
    assert oob.last_self_check()[0] == code


# ───────── collector store: eviction + TTL ─────────
def _hit(store, token):
    store.add(token, "10.0.0.5", "GET", "oob.lab", "ua")


def _tok(i):
    return f"{i:024x}"


def test_full_store_evicts_the_oldest_last_write_first(monkeypatch):
    monkeypatch.setattr(oob, "_MAX_TOKENS", 3)
    store = oob._Store()
    for i in (1, 2, 3):
        _hit(store, _tok(i))
    _hit(store, _tok(1))            # ghi lại → 1 thành mới nhất, 2 là cũ nhất
    assert store.evicted == 0       # ghi vào token đã có không đẩy ai ra
    store.get(_tok(2))              # đọc không làm mới thứ tự
    _hit(store, _tok(4))
    assert [bool(store.get(_tok(i))) for i in (1, 2, 3, 4)] == [True, False, True, True]
    _hit(store, _tok(5))
    assert [bool(store.get(_tok(i))) for i in (1, 3, 4, 5)] == [True, False, True, True]
    assert store.evicted == 2 and len(store.get(_tok(1))) == 2


def test_new_and_active_tokens_survive_a_flood():
    store = oob._Store()
    for i in range(oob._MAX_TOKENS + 100):
        _hit(store, _tok(i))
    live = _tok(10 ** 6)
    _hit(store, live)                                   # store đầy: token mới vẫn được ghi (trước đây bị bỏ im lặng)
    assert len(store.get(live)) == 1
    for i in range(oob._MAX_TOKENS - 1):                # flood tiếp, ít hơn sức chứa kể từ lần ghi cuối
        _hit(store, _tok(2 * 10 ** 6 + i))
    assert len(store.get(live)) == 1 and len(store._hits) == oob._MAX_TOKENS
    assert store.evicted == 100 + 1 + oob._MAX_TOKENS - 1


def test_hits_expire_after_ttl_since_last_write():
    now = [1000.0]
    store = oob._Store(clock=lambda: now[0])
    _hit(store, _tok(1))
    _hit(store, _tok(2))
    now[0] += oob._HIT_TTL_S - 1
    _hit(store, _tok(1))
    assert store.get(_tok(2))
    now[0] += 1
    assert store.get(_tok(2)) == [] and len(store.get(_tok(1))) == 2
    now[0] += oob._HIT_TTL_S
    _hit(store, _tok(3))
    assert list(store._hits) == [_tok(3)] and store.evicted == 0


def test_hit_ttl_outlasts_the_longest_validator_wait():
    cls = type(pentest_settings)

    def upper(name):
        return next(m.le for m in cls.model_fields[name].metadata if hasattr(m, "le"))
    ceiling = cls.model_fields["max_tool_timeout_ceiling_s"].default
    assert oob._HIT_TTL_S > upper("oob_wait_s") + ceiling


def test_untagged_flood_cannot_create_or_evict_entries(monkeypatch):
    monkeypatch.setattr(oob, "_MAX_TOKENS", 2)
    store = oob._Store()
    write = secrets.token_hex(16)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), oob.make_handler(store, "adm", write))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        import httpx
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        live = oob.new_token()
        with httpx.Client(trust_env=False) as c:
            c.get(oob._callback_url(base, write, live))
            for _ in range(5):
                other = oob.new_token()
                c.get(f"{base}/{other}")
                c.get(f"{base}/{oob.write_tag(write, live)}/{other}")
        assert list(store._hits) == [live] and store.evicted == 0
    finally:
        srv.shutdown()
        srv.server_close()


# ───────── log lines ─────────
def _callback():
    token = oob.new_token()
    return f"http://oob.lab:8081/{oob.write_tag(secrets.token_hex(16), token)}/{token}"


def test_injection_signal_log_has_no_write_tag(caplog):
    from scanner.pentest.guard_runtime import InjectionRuntime
    from scanner.pentest.injection_guard import Signal
    cb = _callback()

    class Monitor:
        def add(self, step_n, sigs):
            return sigs

        def should_downgrade(self):
            return False

    class Agent:
        run_id = "r1"

        def _redact(self, text):
            return text

        async def _write(self, fn):
            return None

    guard = InjectionRuntime.__new__(InjectionRuntime)
    guard.agent, guard.monitor, guard._emitted = Agent(), Monitor(), 0
    guard.mode = lambda: "detect"
    # 1: tag nguyên vẹn; 2: tag nằm vắt qua mốc cắt 120 ký tự của detail
    sigs = [Signal(kind="k", detail=cb), Signal(kind="k", detail="x" * 70 + cb)]
    with caplog.at_level(logging.WARNING):
        run(guard._emit(1, "http_probe", sigs))
    assert "injection signal" in caplog.text
    assert not TAG_RE.search(caplog.text) and not re.search(r"vgw1-[0-9a-f]", caplog.text)


def test_tool_exception_log_has_no_write_tag(caplog):
    from scanner.pentest.agent import PentestAgent
    from scanner.pentest.policy import RoE
    cb = _callback()

    async def boom(inp, ctx):
        raise RuntimeError(f"connect failed for {inp['url']}\nsecond-line {inp['url']}")

    agent = PentestAgent.__new__(PentestAgent)
    agent.run_id, agent._scope_rules, agent._roe, agent._pins, agent._backend = "r1", [], RoE(), {}, None
    agent._graph_enabled = lambda: False
    tool = SimpleNamespace(name="fake_tool", runner=boom, target_keys=None)
    with caplog.at_level(logging.ERROR):
        out = run(agent._execute(tool, {"url": cb}))
    assert "fake_tool" in caplog.text and "RuntimeError" in caplog.text and "Traceback" not in caplog.text
    assert not TAG_RE.search(caplog.text) and "second-line http" not in caplog.text
    assert all(r.exc_info is None for r in caplog.records)
    assert not TAG_RE.search(oob.scrub(out))       # chuỗi trả về đi vào step.output qua _save_step (có scrub)


def test_http_client_loggers_never_emit_the_write_tag(stub, caplog):
    """Cấu hình như pentest worker (root ở INFO): httpx tự log URL request → tag phải bị che; DEBUG phủ httpcore."""
    import io

    import httpx

    admin, write = secrets.token_hex(16), secrets.token_hex(16)
    base, seen = stub(admin, write)
    sink = io.StringIO()                       # handler kiểu basicConfig, độc lập với caplog
    handler = logging.StreamHandler(sink)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        with caplog.at_level(logging.DEBUG):
            col = oob.RemoteCollector(base, admin_key=admin, write_key=write)
            assert run(col.self_check())[0] == "ok"
            cb = col.callback_url(oob.new_token())
            with httpx.Client(trust_env=False) as c:      # URL mã hoá nằm trong query, như http_probe
                c.get(f"{base}/probe?u={quote(cb, safe='')}")
    finally:
        root.removeHandler(handler)
    assert any("vgw1-" in p for p in seen)                 # request thật vẫn mang tag
    for text in (sink.getvalue(), caplog.text):
        assert "HTTP Request: GET" in text and oob.TAG_PLACEHOLDER in text
        assert not re.search(r"vgw1-[0-9a-f]", text, re.IGNORECASE)
    assert "httpcore.http11" in caplog.text


# ───────── legacy scrub script ─────────
@pytest.fixture()
def legacy(tmp_path, monkeypatch):
    """DB SQLite (WAL) tạm với schema thật; khoá cũ sinh lúc chạy."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from api import pentest_models as m
    from api.config import settings
    from api.database import Base

    path = tmp_path / "db" / "legacy.db"
    path.parent.mkdir()
    url = f"sqlite:///{path}"
    engine = create_engine(url)
    Base.metadata.create_all(engine)
    key, token = secrets.token_hex(16), oob.new_token()
    cb = f"http://oob.lab:8081/{key}/{token}"
    with Session(engine) as db:
        db.add(m.Engagement(id="e1", name="e"))
        db.add(m.PentestRun(id="r1", engagement_id="e1", run_number=1, goal="g", status=m.RunStatus.COMPLETED))
        db.add(m.TrafficEntry(id="t1", run_id="r1", url=f"http://t.lab/f?url={cb}", response_body=f"echo {cb.upper()}",
                              request_headers={"Referer": cb}))
        db.add(m.TrafficEntry(id="t2", run_id="r1", url=f"http://t.lab/f?url={quote(cb, safe='')}",
                              request_body=quote(quote(cb, safe=""), safe="")))
        db.add(m.TrafficEntry(id="keep", run_id="r1", url="http://t.lab/ok", request_headers={"X": "é ✓"},
                              response_body="unrelated"))
        db.add(m.AgentStep(id="s1", run_id="r1", step_number=1, tool_name="http_probe", tool_input={"url": cb, "n": [1, cb]}))
        db.add(m.PentestFinding(id="f1", run_id="r1", title="t", severity="low", poc={"steps": [f"GET {cb}"]}))
        db.add(m.ApprovalRequest(id="a1", run_id="r1", tool_name="x", risk_tier=m.RiskTier.RECON, rationale=f"try {cb}"))
        db.commit()
    engine.dispose()
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=WAL")
    con.close()
    monkeypatch.setattr(settings, "database_url", url)
    monkeypatch.setenv(scrub_script.KEY_ENV, key)
    return SimpleNamespace(path=path, key=key, token=token, callback=cb)


EXPECTED = ["pentest_approvals.rationale: 1 rows", "pentest_findings.poc: 1 rows", "pentest_steps.tool_input: 1 rows",
            "pentest_traffic.request_body: 1 rows", "pentest_traffic.request_headers: 1 rows",
            "pentest_traffic.response_body: 1 rows", "pentest_traffic.url: 2 rows"]


def _dump(path):
    con = sqlite3.connect(path)
    try:
        return "\n".join(con.iterdump())
    finally:
        con.close()


def _row(path, rid):
    con = sqlite3.connect(path)
    try:
        return con.execute("SELECT * FROM pentest_traffic WHERE id = ?", (rid,)).fetchone()
    finally:
        con.close()


def _raw_bytes(path):
    return b"".join(f.read_bytes() for f in path.parent.glob(path.name + "*"))


def _counts(out):
    return [line for line in out.splitlines() if line.startswith("pentest_")]


def test_scrub_dry_run_counts_without_changes_or_values(legacy, capsys):
    before = _dump(legacy.path)
    assert scrub_script.main([]) == 0
    out = capsys.readouterr()
    assert _counts(out.out) == EXPECTED and "dry-run" in out.out
    assert legacy.key not in (out.out + out.err).lower() and legacy.token not in out.out
    assert _dump(legacy.path) == before


def test_scrub_apply_removes_every_occurrence(legacy, capsys):
    unrelated = _row(legacy.path, "keep")
    assert scrub_script.main(["--apply"]) == 0
    out = capsys.readouterr()
    assert _counts(out.out) == EXPECTED and "rescan found 0" in out.out and "RESIDUE" not in out.out
    assert legacy.key not in _dump(legacy.path).lower()
    assert legacy.key.encode() not in _raw_bytes(legacy.path).lower()
    assert _row(legacy.path, "keep") == unrelated
    assert scrub_script.PLACEHOLDER in _row(legacy.path, "t1")[_columns(legacy.path).index("url")]
    con = sqlite3.connect(legacy.path)
    tool_input = json.loads(con.execute("SELECT tool_input FROM pentest_steps").fetchone()[0])
    con.close()
    assert tool_input["url"] == f"http://oob.lab:8081/{scrub_script.PLACEHOLDER}/{legacy.token}"
    assert scrub_script.main([]) == 0 and "no matching rows" in capsys.readouterr().out


def _columns(path):
    con = sqlite3.connect(path)
    try:
        return [r[1] for r in con.execute("PRAGMA table_info(pentest_traffic)")]
    finally:
        con.close()


def test_scrub_pattern_mode_when_key_is_lost(legacy, monkeypatch, capsys):
    monkeypatch.delenv(scrub_script.KEY_ENV)
    monkeypatch.setattr(pentest_settings, "oob_url", "http://oob.lab:8081/")
    tagged = _callback()
    con = sqlite3.connect(legacy.path)
    con.execute("UPDATE pentest_traffic SET response_body = ? WHERE id = 'keep'", (f"{tagged} {quote(tagged, safe='')}",))
    con.commit()
    con.close()
    unrelated = _row(legacy.path, "keep")
    assert scrub_script.main(["--pattern", "--apply"]) == 0
    assert _counts(capsys.readouterr().out) == EXPECTED
    assert legacy.key not in _dump(legacy.path).lower()
    assert _row(legacy.path, "keep") == unrelated            # callback đã gắn tag không bị đụng


def test_pattern_leaves_hit_reading_and_tagged_urls():
    s = scrub_script.Scrubber(pattern=scrub_script.segment_pattern("http://oob.lab:8081"))
    for url in (f"http://oob.lab:8081/__hits/{oob.new_token()}", _callback()):
        for text in (url, quote(url, safe=""), quote(quote(url, safe=""), safe="")):
            assert s.text(text) == text


def test_scrub_pattern_requires_base(legacy, monkeypatch, capsys):
    monkeypatch.setattr(pentest_settings, "oob_url", "")
    assert scrub_script.main(["--pattern"]) == 2


@pytest.mark.parametrize("argv", [["{key}"], ["--key", "{key}"], ["--key={key}"], ["--apply={key}"]])
def test_scrub_refuses_key_on_argv_without_echoing_it(legacy, capsys, argv):
    before = _dump(legacy.path)
    assert scrub_script.main([a.format(key=legacy.key) for a in argv]) == 2
    out = capsys.readouterr()
    assert "never accepted on the command line" in out.err and legacy.key not in out.out + out.err
    assert _dump(legacy.path) == before


def test_scrub_refuses_short_key(legacy, monkeypatch, capsys):
    monkeypatch.setenv(scrub_script.KEY_ENV, secrets.token_hex(5))
    assert scrub_script.main(["--apply"]) == 2 and "at least 12" in capsys.readouterr().err


def test_scrub_reads_key_from_stdin(legacy, monkeypatch, capsys):
    import io
    monkeypatch.delenv(scrub_script.KEY_ENV)
    monkeypatch.setattr("sys.stdin", io.StringIO(legacy.key + "\n"))
    assert scrub_script.main([]) == 0 and _counts(capsys.readouterr().out) == EXPECTED


@pytest.mark.parametrize("status", ["PENDING", "RUNNING", "WAITING_APPROVAL", "PAUSED"])
def test_scrub_refuses_while_a_run_is_unfinished(legacy, capsys, status):
    con = sqlite3.connect(legacy.path)
    con.execute("UPDATE pentest_runs SET status = ?", (status,))
    con.commit()
    con.close()
    before = _dump(legacy.path)
    assert scrub_script.main(["--apply"]) == 2 and "not finished" in capsys.readouterr().err
    assert _dump(legacy.path) == before
    assert scrub_script.main(["--apply", "--force"]) == 0
    assert legacy.key not in _dump(legacy.path).lower()


def test_scrub_refuses_missing_database(tmp_path, legacy, monkeypatch, capsys):
    from api.config import settings
    missing = tmp_path / "nope.db"
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{missing}")
    assert scrub_script.main([]) == 2 and not missing.exists()


def test_scrub_backup_is_private_and_opt_in(legacy, capsys):
    target = legacy.path.with_name(legacy.path.name + ".pre-scrub")
    assert scrub_script.main(["--backup"]) == 2 and not target.exists()
    assert scrub_script.main(["--apply", "--backup"]) == 0
    assert "holds the key" in capsys.readouterr().out
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600
    assert legacy.key in _dump(target).lower() and legacy.key not in _dump(legacy.path).lower()


def test_scrub_scan_files_lists_paths_and_counts_only(legacy, tmp_path, capsys):
    root = tmp_path / "storage"
    (root / "logs").mkdir(parents=True)
    (root / "logs" / "api.log").write_text(f"a {legacy.callback}\nb {quote(legacy.callback, safe='')}\n")
    (root / "report.html").write_text("clean")
    assert scrub_script.main(["--scan-files", str(root)]) == 1
    out = capsys.readouterr().out
    assert "api.log: 2" in out and "report.html" not in out and legacy.key not in out and legacy.token not in out


def test_count_in_file_across_chunk_boundary(tmp_path, monkeypatch):
    monkeypatch.setattr(scrub_script, "_CHUNK", 64)
    monkeypatch.setattr(scrub_script, "_OVERLAP", 48)
    key = secrets.token_hex(16)
    f = tmp_path / "f"
    f.write_text("x" * 50 + key + "y" * 100 + key)
    assert scrub_script.count_in_file(f, scrub_script.Scrubber(key)) == 2


@pytest.mark.parametrize("keep", [1, 6, 20, 31])
def test_scrub_masks_a_cut_write_tag(keep):
    tag = oob.write_tag("k" * 8, oob.new_token())
    cut = tag[:keep + len("vgw1-")]
    assert oob.scrub(f"http://oob.lab/{cut}") == "http://oob.lab/<write_tag>"
    assert oob.scrub({"location": f"x?t={cut}&y=1"}) == {"location": "x?t=<write_tag>&y=1"}
    assert oob.scrub(f"http://oob.lab/{quote(cut, safe='')}") == "http://oob.lab/<write_tag>"
    assert oob.scrub(f"http://oob.lab/{cut[:7]}{quote(cut[7:], safe='')}") == "http://oob.lab/<write_tag>"


def test_scrub_leaves_text_without_a_tag_prefix_alone():
    assert oob.scrub("vgw2-abc and vgw1 and vgw1-zz") == "vgw2-abc and vgw1 and vgw1-zz"
