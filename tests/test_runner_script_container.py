"""L4b/F1: every poc_script runs in its OWN short-lived container created by the runner service for that one call, with the
run sandbox's hardening, and is removed when the script ends, times out or the run is stopped. Fake docker (no Docker needed);
the real-Docker counterpart is in tests/test_egress_lab.py."""
import base64
import hashlib
import json
import socket
import struct
import threading
import time

import pytest

from services.pentest_runner import app as runner_app
from tests.test_runner_service import FakeContainer, FakeDocker, H, _mk, _sandbox, _wait

SCRIPT = "print('hi')\n"


def _req(script=SCRIPT, timeout=5, sha=None, **kw):
    r = {"script": script, "script_sha256": sha or hashlib.sha256(script.encode()).hexdigest(), "timeout": timeout, **kw}
    return base64.b64encode(json.dumps(r).encode()).decode()


def _frame(kind, data: bytes):
    return struct.pack(">BxxxL", kind, len(data)) + data


class ScriptContainer(FakeContainer):
    """A container created by `containers.create`: when started it behaves like the shim — reads the request from stdin, then
    answers (mode ok) or hangs until killed/removed (mode hang)."""
    mode = "ok"

    def __init__(self, kw, cid, peer):
        super().__init__(kw, cid)
        self.peer, self.started, self.stdin = peer, False, b""
        self.remove_fails = 0

    def start(self):
        self.started = True
        threading.Thread(target=self._shim, daemon=True).start()

    def _shim(self):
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
            out = {"ran": True, "script_sha256": req["script_sha256"], "exit_code": 0, "timed_out": False, "stdout": "hi\n", "stderr": ""}
            self.peer.sendall(_frame(1, json.dumps(out).encode()) + _frame(2, b"warn"))
        except OSError:
            pass
        finally:
            try:
                self.peer.close()
            except OSError:
                pass

    def wait(self, timeout=None):
        return {"StatusCode": 137 if self.killed else 0}

    def remove(self, force=False):
        if self.remove_fails:
            self.remove_fails -= 1
            raise RuntimeError("boom")
        self.removed = True
        try:
            self.peer.close()
        except OSError:
            pass


def _wire(d, mode="ok"):
    """Give FakeDocker `containers.create` + `api.attach_socket` like the docker SDK."""
    peers = {}

    class Api:
        def attach_socket(self, cid, params=None):
            a, b = socket.socketpair()
            peers[cid] = b
            return a

    def create(**kw):
        cid = f"poc{len(d.containers_)}"
        a_peer = socket.socketpair()
        c = ScriptContainer(kw, cid, None)
        c.mode = mode
        d.containers_.append(c)
        d.created.append(c)
        # the peer end is wired when attach_socket is called (before start)
        orig_start = c.start

        def start():
            c.peer = peers[cid]
            orig_start()
        c.start = start
        return c
    d.created = []
    d.containers.create = create
    d.api = Api()
    return d


def _post(c, rid="r1", step="p1", body=None, timeout_s=5):
    return c.post(f"/v1/runs/{rid}/script", headers=H, json={"step_id": step, "timeout_s": timeout_s, "request_b64": body or _req()})


def _poc(d):
    return [x for x in d.containers_ if x.labels.get("vulnguard.poc") == "1"]


def test_script_container_is_hardened_like_the_sandbox_and_tighter():
    c, d, _ = _mk()
    _wire(d)
    _sandbox(c)
    assert _post(c).status_code == 200
    kw = d.created[0].kw
    assert kw["read_only"] is True and kw["cap_drop"] == ["ALL"] and kw["privileged"] is False
    assert kw["security_opt"] == ["no-new-privileges:true"] and kw["user"] == "10002:10002"
    assert kw["network"] == "vg-eng-e1"                                   # only the engagement network (behind the gateway)
    assert kw["pids_limit"] == 64 and kw["mem_limit"] == "768m" and kw["memswap_limit"] == "768m" and kw["nano_cpus"] == 10**9
    assert "volumes" not in kw and "binds" not in kw and "mounts" not in kw and kw["extra_hosts"] == {}   # no host mounts
    assert kw["tmpfs"]["/tmp"] == "size=32m" and "uid=10002" in kw["tmpfs"]["/work"] and "size=64m" in kw["tmpfs"]["/work"]
    assert kw["entrypoint"] == ["/usr/bin/python3", "-I", "/opt/vg/vg_script.py"] and kw["command"] == [] and kw["stdin_open"] is True
    assert kw["environment"] == {"NO_PROXY": ""} and kw["ipc_mode"] == "private" and "detach" not in kw
    assert kw["labels"]["vulnguard.poc"] == "1" and kw["labels"]["vulnguard.run"] == "r1" and kw["labels"]["vulnguard.pentest"] == "1"
    assert kw["name"].startswith("vg-poc-r1-") and "pid_mode" not in kw and "network_mode" not in kw


def test_script_runs_in_a_fresh_container_that_is_gone_after_the_step_and_never_in_the_tool_sandbox():
    c, d, _ = _mk()
    _wire(d)
    _sandbox(c)
    tool = d.containers_[0]
    xid = _post(c).json()["exec_id"]
    st = _wait(c, "r1", xid)
    assert st["status"] == "finished" and st["isolated_container"] is True and st["container_removed"] is True
    assert st["stdout_sha256"] and st["stdout_bytes"] and st["stdout_tail"] == ""
    out = c.get(f"/v1/runs/r1/exec/{xid}/output?stream=stdout", headers=H).content
    assert json.loads(out)["stdout"] == "hi\n"
    assert d.created[0].removed and d.created[0].started and not tool.removed
    assert _poc(d)[0].removed and not d.containers.list(filters={"label": "vulnguard.poc=1"})
    assert tool.exec_calls == []                      # nothing was exec'd inside the shared tool container
    assert json.loads(d.created[0].stdin)["script_sha256"] == hashlib.sha256(SCRIPT.encode()).hexdigest()   # request on STDIN
    assert SCRIPT not in json.dumps(d.created[0].kw)    # never in argv/env/labels


def test_two_scripts_get_two_containers_and_the_tool_sandbox_lookup_ignores_them():
    c, d, rn = _mk()
    _wire(d)
    _sandbox(c)
    for i in range(2):
        _wait(c, "r1", _post(c, step=f"p{i}").json()["exec_id"])
    assert len(d.created) == 2 and d.created[0].id != d.created[1].id and all(x.removed for x in d.created)
    assert rn._find("r1") is d.containers_[0]
    # a still-live script container must never be taken for the run's tool sandbox
    d.containers_.append(ScriptContainer({"labels": {"vulnguard.run": "r1", "vulnguard.eng": "e1", "vulnguard.pentest": "1", "vulnguard.poc": "1"}}, "x", None))
    assert rn._find("r1") is d.containers_[0]


@pytest.mark.parametrize("body", [
    "not-base64!!", base64.b64encode(b"not json").decode(), _req(sha="0" * 64), _req(timeout=0), _req(timeout=61), _req(timeout=True),
    base64.b64encode(json.dumps({"script": SCRIPT}).encode()).decode(), _req(extra=1),
    base64.b64encode(json.dumps([1]).encode()).decode(), "A" * (runner_app.MAX_SCRIPT_REQ_B64 + 4),
])
def test_invalid_script_requests_never_create_a_container(body):
    c, d, _ = _mk()
    _wire(d)
    _sandbox(c)
    assert _post(c, body=body).status_code == 422
    assert d.created == []


def test_script_endpoint_preconditions_and_limits():
    c, d, _ = _mk()
    _wire(d)
    assert _post(c).status_code == 404                                           # no sandbox for the run
    _sandbox(c)
    assert _post(c, step="../x").status_code == 422
    assert c.post("/v1/runs/r1/script", json={"step_id": "p", "request_b64": _req()}).status_code == 401
    assert _post(c, timeout_s=61).status_code == 422                            # outer timeout capped at 60 s
    # vg_script can no longer be started in the shared tool container
    r = c.post("/v1/runs/r1/exec", headers=H, json={"step_id": "s9", "tool": "python3 -m vg_script", "argv": ["python3", "-m", "vg_script"]})
    assert r.status_code == 422 and d.containers_[0].exec_calls == []


def test_one_concurrent_script_per_run():
    c, d, _ = _mk()
    _wire(d, mode="hang")
    _sandbox(c)
    assert _post(c, step="p1").status_code == 200
    for _ in range(100):
        if _poc(d):
            break
        time.sleep(0.02)
    assert _post(c, step="p2").status_code == 429
    c.post("/v1/runs/r1/kill", headers=H)


def test_timeout_kills_and_removes_the_container(monkeypatch):
    monkeypatch.setattr(runner_app, "SCRIPT_GRACE_S", 0)
    c, d, _ = _mk()
    _wire(d, mode="hang")
    _sandbox(c)
    xid = _post(c, timeout_s=1, body=_req(timeout=1)).json()["exec_id"]
    st = {}
    for _ in range(300):
        st = c.get(f"/v1/runs/r1/exec/{xid}", headers=H).json()
        if st["status"] != "running":
            break
        time.sleep(0.02)
    assert d.created[0].killed and d.created[0].removed
    assert st["status"] in ("finished", "error") and (st.get("timed_out") or st["status"] == "error")


def test_stop_destroys_the_running_script_container():
    c, d, _ = _mk()
    _wire(d, mode="hang")
    _sandbox(c)
    xid = _post(c).json()["exec_id"]
    for _ in range(100):
        if _poc(d) and d.created[0].started:
            break
        time.sleep(0.02)
    t0 = time.monotonic()
    assert c.post("/v1/runs/r1/kill", headers=H).json()["killed"] == 1
    assert d.created[0].removed and time.monotonic() - t0 < 5
    for _ in range(200):
        if c.get(f"/v1/runs/r1/exec/{xid}", headers=H).json()["status"] != "running":
            break
        time.sleep(0.02)
    assert c.get(f"/v1/runs/r1/exec/{xid}", headers=H).json()["status"] == "killed"
    assert not d.containers_[0].removed                # the run's tool sandbox survives a script kill


def test_delete_sandbox_and_network_remove_script_containers():
    c, d, _ = _mk()
    _wire(d, mode="hang")
    _sandbox(c)
    _post(c)
    for _ in range(100):
        if _poc(d):
            break
        time.sleep(0.02)
    assert c.delete("/v1/runs/r1/sandbox", headers=H).status_code == 204
    assert all(x.removed for x in d.containers_)


def test_removal_failure_is_reported_not_trusted(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda s: None)
    c, d, _ = _mk()
    _wire(d)
    orig = d.containers.create

    def create(**kw):
        x = orig(**kw)
        x.remove_fails = 99
        return x
    d.containers.create = create
    _sandbox(c)
    st = _wait(c, "r1", _post(c).json()["exec_id"])
    assert st["status"] == "error" and "removed" in st["error"]


def test_gc_removes_orphaned_script_containers_even_for_active_runs():
    c, d, rn = _mk()
    _wire(d, mode="hang")
    _sandbox(c)
    _post(c)
    for _ in range(100):
        if _poc(d):
            break
        time.sleep(0.02)
    poc = d.created[0]
    assert rn.gc(["r1"], ["e1"]) == {"removed_sandboxes": 0, "removed_networks": 0} and not poc.removed       # young: left alone
    poc.attrs["Created"] = "2020-01-01T00:00:00.000000000Z"
    assert rn.gc(["r1"], ["e1"])["removed_sandboxes"] == 1 and poc.removed and not d.containers_[0].removed   # old: orphan, tool sandbox kept
    # after a runner restart no script can be live: startup sweep removes them whatever their age
    d.containers_.append(ScriptContainer({"labels": {"vulnguard.run": "r2", "vulnguard.eng": "e1", "vulnguard.pentest": "1", "vulnguard.poc": "1"}}, "y", None))
    fresh = d.containers_[-1]
    fresh.attrs = {"Created": time.strftime("%Y-%m-%dT%H:%M:%S.000000000Z", time.gmtime())}
    rn.periodic_gc(startup=True)
    assert fresh.removed


def test_script_containers_do_not_use_up_the_sandbox_quota():
    c, d, _ = _mk(PENTEST_RUNNER_MAX_SANDBOXES="2", PENTEST_RUNNER_MAX_SANDBOXES_PER_ENG="2")
    _wire(d, mode="hang")
    _sandbox(c)
    _post(c)
    for _ in range(100):
        if _poc(d):
            break
        time.sleep(0.02)
    assert c.post("/v1/runs/r2/sandbox", json={"eid": "e1"}, headers=H).status_code == 200        # 1 sandbox + 1 script ≠ 2 sandboxes
    assert c.post("/v1/runs/r3/sandbox", json={"eid": "e1"}, headers=H).status_code == 429
    c.post("/v1/runs/r1/kill", headers=H)


def test_finished_is_published_only_after_the_container_is_removed():
    """collect output -> remove + confirm gone -> publish `finished`: a poll never sees `finished` while the container still exists."""
    c, d, _ = _mk()
    _wire(d)
    gate = threading.Event()
    orig = d.containers.create

    def create(**kw):
        x = orig(**kw)
        real_remove = x.remove

        def slow_remove(force=False):
            gate.wait(10)
            real_remove(force=force)
        x.remove = slow_remove
        return x
    d.containers.create = create
    _sandbox(c)
    xid = _post(c).json()["exec_id"]
    samples, stop = [], threading.Event()

    def poll():
        while not stop.is_set():
            st = c.get(f"/v1/runs/r1/exec/{xid}", headers=H).json()
            samples.append((st["status"], bool(d.created and d.created[0].removed), st.get("container_removed")))
            time.sleep(0.005)
    t = threading.Thread(target=poll, daemon=True)
    t.start()
    for _ in range(100):                              # the shim has answered; removal is blocked
        if d.created and d.created[0].started:
            break
        time.sleep(0.01)
    time.sleep(0.4)
    assert samples and all(s[0] == "running" for s in samples)       # output is already collected, but nothing is published yet
    gate.set()
    st = _wait(c, "r1", xid)
    stop.set()
    t.join(2)
    assert st["status"] == "finished" and st["container_removed"] is True and d.created[0].removed
    assert not [s for s in samples if s[0] == "finished" and not (s[1] and s[2] is True)]       # never finished-before-removed
    out = json.loads(c.get(f"/v1/runs/r1/exec/{xid}/output?stream=stdout", headers=H).content)
    assert out["stdout"] == "hi\n"                                    # and the result is complete the moment it is published


def test_script_cap_counts_running_execs_so_back_to_back_requests_cannot_race_past_it():
    c, d, _ = _mk()
    _wire(d)
    gate = threading.Event()
    orig = d.containers.create
    d.containers.create = lambda **kw: (gate.wait(10), orig(**kw))[1]       # the first request has not created its container yet
    _sandbox(c)
    assert _post(c, step="p1").status_code == 200
    assert _post(c, step="p2").status_code == 429                          # per-run cap (1), though no container exists yet
    gate.set()
    c.post("/v1/runs/r1/kill", headers=H)


def test_concurrent_requests_exactly_one_wins_the_per_run_slot_and_global_cap_holds():
    import concurrent.futures as cf
    c, d, _ = _mk(PENTEST_RUNNER_MAX_SCRIPTS="2", PENTEST_RUNNER_MAX_SCRIPTS_PER_RUN="1", PENTEST_RUNNER_MAX_EXECS_PER_RUN="8")
    _wire(d, mode="hang")
    for rid in ("r1", "r2", "r3"):
        _sandbox(c, rid=rid)
    with cf.ThreadPoolExecutor(8) as ex:
        codes = list(ex.map(lambda i: _post(c, rid=f"r{i % 3 + 1}", step=f"p{i}").status_code, range(12)))
    assert codes.count(200) == 2 and codes.count(429) == 10                 # global cap 2, at most one per run
    for rid in ("r1", "r2", "r3"):
        c.post(f"/v1/runs/{rid}/kill", headers=H)
