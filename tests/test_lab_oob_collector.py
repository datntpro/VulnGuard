"""Collector OOB của lab: LRU + TTL, parity với scanner/pentest/oob.py (image lab chỉ có stdlib → logic được sao chép)."""
import importlib.util
import io
import json
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

import pytest

from scanner.pentest import oob

SCRIPT = Path(__file__).resolve().parent.parent / "eval/lab/targets/oob-collector/collector.py"
ADMIN, WRITE = "adm1n-key", "wr1te-key"


def _tok(i: int) -> str:
    return f"{i:024x}"


@contextmanager
def _collector(monkeypatch, write_key=WRITE, allow_unkeyed=None):
    monkeypatch.setenv("VG_OOB_ADMIN_KEY", ADMIN)
    monkeypatch.setenv("VG_OOB_WRITE_KEY", write_key)
    if allow_unkeyed is None:
        monkeypatch.delenv("VG_OOB_ALLOW_UNKEYED", raising=False)
    else:
        monkeypatch.setenv("VG_OOB_ALLOW_UNKEYED", allow_unkeyed)
    spec = importlib.util.spec_from_file_location("lab_oob_collector", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)      # không được tự mở cổng khi import
    srv = mod.ThreadingHTTPServer(("127.0.0.1", 0), mod.H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    mod.base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        yield mod
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture()
def col(monkeypatch):
    with _collector(monkeypatch) as mod:
        yield mod


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _get(url, bearer=None):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {bearer}"} if bearer else {})
    try:
        with _OPENER.open(req, timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _hits(col, token):
    code, body = _get(f"{col.base}/__hits/{token}", ADMIN)
    assert code == 200
    return json.loads(body)


def _add(store, token):
    store.add(token, "10.0.0.1", "GET", "h", "ua")


def test_full_store_still_records_a_new_token(col):
    for i in range(col._MAX_TOKENS):
        _add(col.HITS, _tok(i))
    new = "ab" * 12
    _get(f"{col.base}/{col.write_tag(new)}/{new}")
    assert len(_hits(col, new)) == 1
    assert _hits(col, _tok(0)) == [] and len(_hits(col, _tok(1))) == 1
    assert col.HITS.evicted == 1


def test_ttl_counts_from_the_last_write(col):
    now = [0.0]
    store = col._Store(clock=lambda: now[0])
    _add(store, _tok(1))
    _add(store, _tok(2))
    now[0] = 3599
    _add(store, _tok(2))
    assert len(store.get(_tok(1))) == 1
    now[0] = 3600
    assert store.get(_tok(1)) == [] and len(store.get(_tok(2))) == 2
    now[0] = 3599 + 3600
    assert store.get(_tok(2)) == []
    assert store.evicted == 0


def test_write_refreshes_lru_order_and_read_does_not(col, monkeypatch):
    monkeypatch.setattr(col, "_MAX_TOKENS", 2)
    store = col._Store()
    _add(store, _tok(1))
    _add(store, _tok(2))
    _add(store, _tok(1))      # ghi → token 2 thành cũ nhất
    store.get(_tok(2))        # đọc không cứu token 2
    _add(store, _tok(3))
    assert store.get(_tok(2)) == [] and store.get(_tok(1)) and store.get(_tok(3))
    assert store.evicted == 1


def test_hits_per_token_are_capped(col):
    store = col._Store()
    for _ in range(col._MAX_HITS_PER_TOKEN + 10):
        _add(store, _tok(1))
    assert len(store.get(_tok(1))) == 50


class _MemSocket:
    """Một request HTTP trong bộ nhớ: chạy đúng handler thật mà không tốn 10k cổng TCP (TIME_WAIT)."""

    def __init__(self, path):
        self.request = f"GET {path} HTTP/1.0\r\n\r\n".encode()
        self.response = b""

    def makefile(self, *a, **k):
        return io.BytesIO(self.request)

    def sendall(self, data):
        self.response += bytes(data)


def test_bad_or_missing_tag_writes_and_evicts_nothing(col, monkeypatch):
    monkeypatch.setattr(col, "_MAX_TOKENS", 1)      # đầy ngay: một lần ghi lọt qua sẽ đẩy token hợp lệ ra
    valid = "cd" * 12
    _get(f"{col.base}/{col.write_tag(valid)}/{valid}")

    def paths(i):
        t = _tok(i)
        return (f"/{t}", f"/{col.write_tag(valid)}/{t}", f"/vgw1-{'0' * 32}/{t}", f"/{t}/{col.write_tag(t)}")

    for path in paths(1):      # qua HTTP thật
        assert _get(col.base + path)[0] == 200
    for i in range(10_000):
        sock = _MemSocket(paths(i)[i % 4])
        col.H(sock, ("10.0.0.9", 1), None)
        assert sock.response.startswith(b"HTTP/1.0 200")
    assert col.HITS.evicted == 0
    assert list(col.HITS._hits) == [valid] and len(_hits(col, valid)) == 1


def test_reading_hits_requires_admin(col):
    t = "ef" * 12
    _get(f"{col.base}/{col.write_tag(t)}/{t}")
    assert _get(f"{col.base}/__hits/{t}")[0] == 404
    assert _get(f"{col.base}/__hits/{t}", "wrong")[0] == 404
    assert _get(f"{col.base}/__hits/{t}", WRITE)[0] == 404
    assert len(_hits(col, t)) == 1


@pytest.mark.parametrize("write_key,flag", [("", None), ("", "0"), ("", "true"), ("  ", None)])
def test_unkeyed_write_is_refused(monkeypatch, caplog, write_key, flag):
    with _collector(monkeypatch, write_key, flag) as col:
        _add(col.HITS, _tok(0))
        monkeypatch.setattr(col, "_MAX_TOKENS", 1)      # đầy: một lần ghi lọt qua sẽ đẩy token có sẵn ra
        t = _tok(1)
        for path in (f"/{t}", f"/vgw1-{'0' * 32}/{t}", f"/{col.write_tag(t)}/{t}"):
            assert _get(col.base + path)[0] == 403
        assert _hits(col, t) == [] and len(_hits(col, _tok(0))) == 1 and col.HITS.evicted == 0
        col._warn_if_unkeyed()
        assert "callbacks are refused" in caplog.text


def test_allow_unkeyed_flag_records_token_only_hits(monkeypatch, caplog):
    with _collector(monkeypatch, "", "1") as col:
        t = _tok(1)
        assert _get(f"{col.base}/{t}")[0] == 200
        assert len(_hits(col, t)) == 1
        col._warn_if_unkeyed()
        assert "test mode only" in caplog.text


def test_allow_unkeyed_flag_does_not_weaken_a_write_key(monkeypatch):
    with _collector(monkeypatch, WRITE, "1") as col:
        t = _tok(1)
        _get(f"{col.base}/{t}")
        assert _hits(col, t) == []


def test_long_host_is_truncated(col):
    t = _tok(1)
    for store in (col._Store(), oob._Store()):
        store.add(t, "10.0.0.1", "GET", "h" * 10_000, "ua")
        assert store.get(t)[0]["host"] == "h" * 255
    req = urllib.request.Request(f"{col.base}/{col.write_tag(t)}/{t}", headers={"Host": "a" * 1000})
    with _OPENER.open(req, timeout=5):
        pass
    assert _hits(col, t)[0]["host"] == "a" * 255


def test_parity_with_scanner_collector(col):
    for name in ("_MAX_TOKENS", "_MAX_HITS_PER_TOKEN", "_HIT_TTL_S", "_MAX_HOST_LEN"):
        assert getattr(col, name) == getattr(oob, name), name
    assert col.TOKEN.pattern == oob._TOKEN.pattern
    for t in (_tok(1), oob.new_token()):
        assert col.write_tag(t) == oob.write_tag(WRITE, t)


def test_main_entry_warns_before_serving(monkeypatch, caplog):
    """`python collector.py` must call `_warn_if_unkeyed` before it starts serving (the warning is the only signal)."""
    import logging
    import runpy
    monkeypatch.setenv("VG_OOB_ADMIN_KEY", ADMIN)
    monkeypatch.setenv("VG_OOB_WRITE_KEY", "")
    monkeypatch.delenv("VG_OOB_ALLOW_UNKEYED", raising=False)
    import http.server
    served = []
    monkeypatch.setattr(http.server.ThreadingHTTPServer, "__init__", lambda self, *a, **k: None)
    monkeypatch.setattr(http.server.ThreadingHTTPServer, "serve_forever", lambda self: served.append(1))
    with caplog.at_level(logging.WARNING):
        runpy.run_path(str(SCRIPT), run_name="__main__")
    assert served == [1] and "callbacks are refused" in caplog.text
