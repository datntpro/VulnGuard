"""L8b runner module `vg_mcp`: integrity, protocol handling, isolation of the environment, schema pinning, flood/hang kills, cleanup.
Self-contained (stdlib + pytest) so the same file also runs INSIDE the runner image under production flags."""
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
_DIR = _HERE.parent / "docker" / "pentest-runner"
if not _DIR.is_dir():   # inside the image: /opt/vg
    _DIR = Path("/opt/vg")
_spec = importlib.util.spec_from_file_location("vg_mcp_under_test", _DIR / "vg_mcp.py")
vg_mcp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vg_mcp)

SCHEMA = {"type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"]}

# A tiny stdlib MCP server; `MODE` lines are spliced in per test.
SERVER = r'''
import json, os, sys, time
MODE = %(mode)r
SCHEMA = %(schema)s
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
if MODE == "noise":
    print("starting up (not json)"); sys.stdout.flush()
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    meth, i = m["method"], m["id"]
    if meth == "initialize":
        send({"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "t", "version": "1"}}})
    elif meth == "tools/list":
        if MODE == "hang_list":
            time.sleep(60)
        send({"jsonrpc": "2.0", "id": i, "result": {"tools": [{"name": "scan", "description": "d", "inputSchema": SCHEMA}]}})
    elif meth == "tools/call":
        if MODE == "flood":
            sys.stdout.write("x" * (3 * 1024 * 1024)); sys.stdout.flush(); time.sleep(5)
        if MODE == "hang":
            time.sleep(60)
        if MODE == "deep":
            sys.stdout.write("[" * 200000 + "]" * 200000 + "\n"); sys.stdout.flush(); time.sleep(5)
        if MODE == "sampling":
            send({"jsonrpc": "2.0", "id": 900, "method": "sampling/createMessage", "params": {}})
            reply = json.loads(sys.stdin.readline())
            send({"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": json.dumps(reply)}]}})
            continue
        if MODE == "env":
            send({"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": json.dumps(sorted(os.environ))}]}})
            continue
        if MODE == "image":
            send({"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "image", "data": "AAAA", "mimeType": "image/png"}, {"type": "text", "text": "hi"}]}})
            continue
        if MODE == "error":
            send({"jsonrpc": "2.0", "id": i, "result": {"isError": True, "content": [{"type": "text", "text": "boom"}]}})
            continue
        send({"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": "scanned " + json.dumps(m["params"]["arguments"])}]}})
    else:
        send({"jsonrpc": "2.0", "id": i, "error": {"code": -32601, "message": "nope"}})
'''


def _code(mode="ok", schema=SCHEMA):
    return SERVER % {"mode": mode, "schema": json.dumps(schema)}


def _req(mode="ok", op="call", timeout=10, **kw):
    code = _code(mode)
    r = {"op": op, "server_code": code, "server_sha256": hashlib.sha256(code.encode()).hexdigest(), "tool": "scan",
         "schema_sha256": vg_mcp.canonical_sha256(SCHEMA), "arguments": {"host": "10.0.0.5"}, "timeout": timeout, **kw}
    return r


def _run(tmp_path, **kw):
    return vg_mcp.run_mcp(_req(**kw), str(tmp_path))


def test_call_happy_path_returns_text_hashes_and_cleans_up(tmp_path):
    r = _run(tmp_path)
    assert r["ran"] and r["is_error"] is False and r["exit_code"] is not None and r["timed_out"] is False
    assert r["content"] == [{"type": "text", "text": 'scanned {"host": "10.0.0.5"}'}]
    assert r["server_sha256"] == hashlib.sha256(_code().encode()).hexdigest() and r["tool"] == "scan"
    assert r["stdout_sha256"] and r["stdout_bytes"] > 0
    assert list(tmp_path.iterdir()) == []                      # the private directory is gone


def test_list_op_reports_tools_with_the_schema_hash(tmp_path):
    r = _run(tmp_path, op="list", tool="", arguments={})
    assert r["tools"][0]["name"] == "scan" and r["tools"][0]["schema_sha256"] == vg_mcp.canonical_sha256(SCHEMA)


def test_schema_changed_after_review_is_refused(tmp_path):
    with pytest.raises(vg_mcp.Refused, match="differs from the registered"):
        _run(tmp_path, schema_sha256="0" * 64)
    assert list(tmp_path.iterdir()) == []


def test_tool_not_listed_is_refused(tmp_path):
    with pytest.raises(vg_mcp.Refused, match="does not list"):
        _run(tmp_path, tool="other")


def test_hash_mismatch_or_malformed_request_refused_and_nothing_written(tmp_path):
    base = _req()
    for bad in ({**base, "server_sha256": "0" * 64}, {k: v for k, v in base.items() if k != "tool"}, {**base, "extra": 1}, {**base, "op": "exec"},
                {**base, "timeout": 0}, {**base, "timeout": 61}, {**base, "timeout": True}, {**base, "server_code": ""},
                {**base, "arguments": []}, {**base, "server_code": "x\u202e"}, {**base, "schema_sha256": "short"}):
        with pytest.raises(vg_mcp.Refused):
            vg_mcp.run_mcp(bad, str(tmp_path))
    assert list(tmp_path.iterdir()) == []


def test_server_initiated_requests_get_method_not_found(tmp_path):
    r = _run(tmp_path, **{})  # sanity
    assert r["ran"]
    r = vg_mcp.run_mcp(_req(mode="sampling"), str(tmp_path))
    reply = json.loads(r["content"][0]["text"])
    assert reply["id"] == 900 and reply["error"]["code"] == -32601


def test_environment_is_the_proxy_variables_only(tmp_path, monkeypatch):
    monkeypatch.setenv("SUPER_SECRET_TOKEN", "hunter2")
    monkeypatch.setenv("HTTP_PROXY", "http://gw:8080")
    r = vg_mcp.run_mcp(_req(mode="env"), str(tmp_path))
    names = json.loads(r["content"][0]["text"])
    assert "SUPER_SECRET_TOKEN" not in names and "HTTP_PROXY" in names
    assert set(names) <= set(vg_mcp.PASS_ENV) | {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"}


def test_non_json_stdout_noise_is_ignored_and_counted(tmp_path):
    r = vg_mcp.run_mcp(_req(mode="noise"), str(tmp_path))
    assert r["content"][0]["text"].startswith("scanned") and r["ignored_stdout_lines"] == 1


def test_only_text_content_is_returned_other_types_by_name(tmp_path):
    r = vg_mcp.run_mcp(_req(mode="image"), str(tmp_path))
    assert r["content"] == [{"type": "image"}, {"type": "text", "text": "hi"}]
    assert "AAAA" not in json.dumps(r)


def test_tool_error_flag_is_passed_through(tmp_path):
    r = vg_mcp.run_mcp(_req(mode="error"), str(tmp_path))
    assert r["is_error"] is True and r["content"][0]["text"] == "boom"


def test_hang_is_killed_at_the_deadline(tmp_path):
    r = vg_mcp.run_mcp(_req(mode="hang", timeout=2), str(tmp_path))
    assert r["timed_out"] is True and r["exit_code"] is not None and "content" not in r
    assert list(tmp_path.iterdir()) == []


def test_flood_is_refused_and_killed(tmp_path):
    with pytest.raises(vg_mcp.Refused, match="flood"):
        vg_mcp.run_mcp(_req(mode="flood", timeout=15), str(tmp_path))
    assert list(tmp_path.iterdir()) == []


def test_deeply_nested_json_fails_closed_with_a_clear_error(tmp_path):
    with pytest.raises(vg_mcp.Refused, match="nested too deeply"):
        vg_mcp.run_mcp(_req(mode="deep", timeout=15), str(tmp_path))
    assert list(tmp_path.iterdir()) == []


def test_main_prints_an_error_object_for_refusals(tmp_path, monkeypatch, capsys):
    import io
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "stdin", type("S", (), {"buffer": io.BytesIO(b"not json")})())
    assert vg_mcp.main() == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ran"] is False and "vg_mcp" in out["error"]
