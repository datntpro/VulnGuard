"""L8b: a customer MCP server call runs in its OWN short-lived container (same hardening as a poc script, entrypoint `vg_mcp`),
request on STDIN only, never in the shared tool container. Fake docker (no Docker needed)."""
import base64
import hashlib
import json
import time

import pytest

from services.pentest_runner import app as runner_app
from tests import test_runner_script_container as sc
from tests.test_runner_service import H, _mk, _sandbox, _wait

CODE = "print('x')\n"


def _req(code=CODE, **kw):
    r = {"op": "call", "server_code": code, "server_sha256": hashlib.sha256(code.encode()).hexdigest(), "tool": "scan",
         "schema_sha256": "b" * 64, "arguments": {"host": "10.0.0.5"}, "timeout": 5, **kw}
    return base64.b64encode(json.dumps(r).encode()).decode()


def _post(c, body=None, kind="mcp", step="m1", rid="r1"):
    return c.post(f"/v1/runs/{rid}/script", headers=H, json={"step_id": step, "timeout_s": 5, "kind": kind, "request_b64": body or _req()})


@pytest.fixture(autouse=True)
def _mcp_shim(monkeypatch):
    def shim(self):                      # behaves like vg_mcp: read the request from stdin, answer one JSON object
        self.peer.settimeout(10)
        buf = b""
        try:
            while True:
                b = self.peer.recv(65536)
                if not b:
                    break
                buf += b
            self.stdin = buf
            if self.mode == "hang":
                while not (self.removed or self.killed):
                    time.sleep(0.01)
                return
            req = json.loads(buf)
            out = {"ran": True, "op": req["op"], "server_sha256": req["server_sha256"], "tool": req["tool"], "content": [{"type": "text", "text": "ok"}]}
            self.peer.sendall(sc._frame(1, json.dumps(out).encode()))
        except OSError:
            pass
        finally:
            try:
                self.peer.close()
            except OSError:
                pass
    monkeypatch.setattr(sc.ScriptContainer, "_shim", shim)


def test_mcp_call_uses_its_own_hardened_container_with_the_vg_mcp_entrypoint():
    c, d, _ = _mk()
    sc._wire(d)
    _sandbox(c)
    tool = d.containers_[0]
    xid = _post(c).json()["exec_id"]
    st = _wait(c, "r1", xid)
    assert st["status"] == "finished" and st["isolated_container"] is True and st["container_removed"] is True
    kw = d.created[0].kw
    assert kw["entrypoint"] == ["/usr/bin/python3", "-I", "/opt/vg/vg_mcp.py"] and kw["command"] == [] and kw["stdin_open"] is True
    # everything else is the poc-script hardening: non-root, read-only, no caps, no mounts, only the engagement network, fixed limits
    assert kw["read_only"] is True and kw["cap_drop"] == ["ALL"] and kw["privileged"] is False and kw["user"] == "10002:10002"
    assert kw["security_opt"] == ["no-new-privileges:true"] and kw["network"] == "vg-eng-e1"
    assert kw["pids_limit"] == 64 and kw["mem_limit"] == "768m" and kw["nano_cpus"] == 10**9
    assert "volumes" not in kw and "binds" not in kw and "mounts" not in kw
    assert kw["labels"]["vulnguard.poc"] == "1"
    assert json.loads(d.created[0].stdin)["server_sha256"] == hashlib.sha256(CODE.encode()).hexdigest()      # request on STDIN
    assert CODE not in json.dumps(kw)                                                                         # never argv/env/labels
    assert d.created[0].removed and not tool.removed and tool.exec_calls == []
    out = c.get(f"/v1/runs/r1/exec/{xid}/output?stream=stdout", headers=H).content
    assert json.loads(out)["content"][0]["text"] == "ok"


def test_default_kind_is_still_a_poc_script():
    c, d, _ = _mk()
    sc._wire(d)
    _sandbox(c)
    assert sc._post(c).status_code == 200
    assert d.created[0].kw["entrypoint"] == ["/usr/bin/python3", "-I", "/opt/vg/vg_script.py"]


@pytest.mark.parametrize("body, kind", [
    ("not-base64!!", "mcp"), (base64.b64encode(b"not json").decode(), "mcp"), (_req(server_sha256="0" * 64), "mcp"), (_req(timeout=0), "mcp"),
    (_req(timeout=61), "mcp"), (_req(timeout=True), "mcp"), (_req(op="exec"), "mcp"), (_req(arguments=[1]), "mcp"), (_req(extra=1), "mcp"),
    (base64.b64encode(json.dumps({"op": "call"}).encode()).decode(), "mcp"),
    (sc._req(), "mcp"),                                       # a poc-script body is not an mcp body …
    (_req(), "script"),                                       # … and the other way round
    ("A" * (runner_app.MAX_MCP_REQ_B64 + 4), "mcp"),
])
def test_invalid_mcp_requests_never_create_a_container(body, kind):
    c, d, _ = _mk()
    sc._wire(d)
    _sandbox(c)
    assert _post(c, body=body, kind=kind).status_code == 422
    assert d.created == []


def test_unknown_kind_is_rejected_and_preconditions_hold():
    c, d, _ = _mk()
    sc._wire(d)
    assert _post(c).status_code == 404                        # no sandbox for the run
    _sandbox(c)
    assert _post(c, kind="shell").status_code == 422
    assert c.post("/v1/runs/r1/script", json={"step_id": "p", "kind": "mcp", "request_b64": _req()}).status_code == 401
    assert d.created == []


def test_mcp_shares_the_one_concurrent_script_cap_and_vg_mcp_is_not_runnable_in_the_shared_container():
    c, d, _ = _mk()
    sc._wire(d, mode="hang")
    _sandbox(c)
    assert _post(c, step="m1").status_code == 200
    assert _post(c, step="m2").status_code == 429
    r = c.post("/v1/runs/r1/exec", headers=H, json={"step_id": "s9", "tool": "python3 -m vg_mcp", "argv": ["python3", "-m", "vg_mcp"]})
    assert r.status_code == 422 and d.containers_[0].exec_calls == []
