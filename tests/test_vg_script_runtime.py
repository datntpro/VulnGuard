"""L4b runner module `vg_script`: integrity, limits, isolation, output caps, cleanup. Self-contained (stdlib + pytest) so the
same file also runs INSIDE the runner image under production flags (pentest-runner-image workflow)."""
import hashlib
import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
_DIR = _HERE.parent / "docker" / "pentest-runner"
if not _DIR.is_dir():   # inside the image: /opt/vg
    _DIR = Path("/opt/vg")
_spec = importlib.util.spec_from_file_location("vg_script_under_test", _DIR / "vg_script.py")
vg_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vg_script)
LINUX = sys.platform.startswith("linux")


def _req(script, timeout=10, sha=None):
    return {"script": script, "script_sha256": sha or hashlib.sha256(script.encode()).hexdigest(), "timeout": timeout}


def _run(script, tmp_path, timeout=10, **kw):
    return vg_script.run_script(_req(script, timeout, **kw), str(tmp_path))


def _alive(pid):
    try:    # Linux (also inside the image, which has no `ps`): a zombie is dead
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        if Path("/proc/self/stat").exists():
            return False
    except OSError:
        pass
    st = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(st) and not st.startswith("Z")


# ───────────── integrity ─────────────
def test_hash_mismatch_or_malformed_request_refused(tmp_path):
    for bad in (_req("print(1)", sha="0" * 64), {"script": "print(1)"}, {**_req("print(1)"), "extra": 1},
                _req("print(1)", timeout=0), _req("print(1)", timeout=61), _req("print(1)", timeout=True),
                _req(""), _req("x" * (vg_script.MAX_SCRIPT_BYTES + 1)), _req("print(1)\x00")):
        with pytest.raises(vg_script.Refused):
            vg_script.run_script(bad, str(tmp_path))
    assert list(tmp_path.iterdir()) == []                     # nothing written for a refused request


def test_runs_exactly_the_hashed_text_and_reports_the_hash(tmp_path):
    s = "print('hello', 6*7)\n"
    r = _run(s, tmp_path)
    assert r["ran"] and r["exit_code"] == 0 and r["stdout"] == "hello 42\n"
    assert r["script_sha256"] == hashlib.sha256(s.encode()).hexdigest()
    assert r["stdout_sha256"] == hashlib.sha256(b"hello 42\n").hexdigest() and r["stdout_bytes"] == 9


def test_nonzero_exit_and_stderr_reported(tmp_path):
    r = _run("import sys\nsys.stderr.write('boom')\nsys.exit(3)", tmp_path)
    assert r["exit_code"] == 3 and r["stderr"] == "boom" and not r["timed_out"]


# ───────────── isolation ─────────────
def test_environment_is_proxy_only(tmp_path, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://gw:3128")
    monkeypatch.setenv("SECRET_TOKEN", "hunter2")
    monkeypatch.setenv("PYTHONPATH", "/evil")
    monkeypatch.setenv("PATH", "/usr/bin")
    r = _run("import os, json\nprint(json.dumps(sorted(os.environ)))", tmp_path)
    keys = set(json.loads(r["stdout"]))
    assert "HTTP_PROXY" in keys and not {"SECRET_TOKEN", "PYTHONPATH", "PATH", "HOME"} & keys
    assert keys <= set(vg_script.PASS_ENV) | {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"}      # interpreter locale coercion only


def test_pass_env_matches_vg_exec():
    p = _DIR / "vg_exec.py"
    if not p.is_file():
        pytest.skip("vg_exec not shipped next to the module in this layout")
    spec = importlib.util.spec_from_file_location("vg_exec_x", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert tuple(m.PASS_ENV) == vg_script.PASS_ENV


def test_isolated_interpreter_ignores_planted_modules_and_stdin_is_empty(tmp_path):
    s = ("open('json.py', 'w').write('PLANTED = 1')\nimport json, sys\nprint(hasattr(json, 'dumps'), hasattr(json, 'PLANTED'))\n"
         "print(repr(sys.stdin.read()))\nprint('-I' if sys.flags.isolated else 'not-isolated', sys.flags.no_site)\n")
    r = _run(s, tmp_path)
    assert r["stdout"].splitlines() == ["True False", "''", "-I 1"]


def test_site_dirs_are_appended_after_the_stdlib(tmp_path):
    r = _run("import sys, json\nprint(json.dumps(sys.path))", tmp_path)
    path = json.loads(r["stdout"])
    assert "" not in path and not any(p.startswith(str(tmp_path)) for p in path)          # cwd / script dir never on the path
    extra = [d for d in vg_script._site_dirs().split(":") if d]
    if extra and all(d in path for d in extra):
        stdlib = [i for i, p in enumerate(path) if p.endswith("/lib/python%d.%d" % sys.version_info[:2])]
        assert not stdlib or max(stdlib) < min(path.index(d) for d in extra)


def test_private_dir_removed_and_no_persistence_between_runs(tmp_path):
    _run("open('state.txt', 'w').write('x')", tmp_path)
    assert list(tmp_path.iterdir()) == []                                  # the script's dir is deleted
    r = _run("import os\nprint(os.path.exists('state.txt'), os.listdir('.'))", tmp_path)
    assert r["stdout"].strip() == "False ['poc.py']"


def test_existing_poc_dir_or_symlink_is_never_reused(tmp_path):
    (tmp_path / "poc").mkdir()
    with pytest.raises(FileExistsError):
        _run("print(1)", tmp_path)


# ───────────── limits ─────────────
def test_busy_loop_is_killed_at_the_timeout(tmp_path):
    t0 = time.monotonic()
    r = _run("while True:\n    pass", tmp_path, timeout=1)
    assert r["exit_code"] != 0 and time.monotonic() - t0 < 8      # wall clock or RLIMIT_CPU (SIGXCPU) — whichever fires first


def test_sleep_is_killed_at_timeout(tmp_path):
    r = _run("import time\ntime.sleep(60)", tmp_path, timeout=1)
    assert r["timed_out"] and r["duration_s"] < 6


def test_output_is_capped_hashed_in_full_and_flagged(tmp_path):
    r = _run("import sys\nsys.stdout.write('A' * 300000)", tmp_path)
    assert len(r["stdout"]) == vg_script.OUT_CAP and r["output_truncated"] and r["stdout_bytes"] == 300000
    assert r["stdout_sha256"] == hashlib.sha256(b"A" * 300000).hexdigest() and not r["killed_for_output"]


def test_output_flood_is_killed(tmp_path):
    t0 = time.monotonic()
    r = _run("import sys\nwhile True:\n    sys.stdout.write('x' * 65536)\n    sys.stdout.flush()", tmp_path, timeout=30)
    assert r["killed_for_output"] and r["output_truncated"] and time.monotonic() - t0 < 20
    assert len(r["stdout"]) == vg_script.OUT_CAP


@pytest.mark.skipif(not LINUX, reason="RLIMIT_AS / RLIMIT_NPROC are enforced on Linux")
def test_memory_bomb_is_bounded(tmp_path):
    r = _run("x = bytearray(2 * 1024 * 1024 * 1024)\nprint('allocated')", tmp_path)
    assert r["exit_code"] != 0 and "allocated" not in r["stdout"] and "MemoryError" in r["stderr"]


@pytest.mark.skipif(not LINUX, reason="RLIMIT_NPROC is enforced on Linux")
def test_fork_bomb_is_bounded(tmp_path):
    s = ("import os, time\nkids = 0\nfor _ in range(300):\n    try:\n        pid = os.fork()\n    except OSError:\n        break\n"
         "    if pid == 0:\n        time.sleep(3)\n        os._exit(0)\n    kids += 1\nprint('forked', kids)\n")
    r = _run(s, tmp_path, timeout=10)
    forked = int(r["stdout"].split()[1]) if r["stdout"].startswith("forked") else 0
    assert forked < vg_script.RLIMIT_NPROC_N


@pytest.mark.skipif(not LINUX, reason="RLIMIT_FSIZE behaviour checked on Linux")
def test_big_file_write_is_bounded(tmp_path):
    s = "f = open('big.bin', 'wb')\nfor _ in range(64):\n    f.write(b'0' * (1024 * 1024))\n    f.flush()\nprint('wrote')\n"
    r = _run(s, tmp_path)
    assert "wrote" not in r["stdout"] and r["exit_code"] != 0


@pytest.mark.skipif(not LINUX, reason="RLIMIT_CPU behaviour checked on Linux")
def test_cpu_limit_kills_a_busy_loop_even_without_the_wall_clock(tmp_path):
    r = _run("while True:\n    pass", tmp_path, timeout=2)
    assert r["exit_code"] != 0 and r["duration_s"] < 8


# ───────────── process-level: CLI contract + STOP ─────────────
def test_main_reads_stdin_and_prints_json(tmp_path):
    p = subprocess.run([sys.executable, "-I", str(_DIR / "vg_script.py")], input=json.dumps(_req("print(5)")).encode(),
                       capture_output=True, cwd=tmp_path, timeout=30)
    d = json.loads(p.stdout)
    assert d["ran"] and d["stdout"] == "5\n"
    p = subprocess.run([sys.executable, "-I", str(_DIR / "vg_script.py")], input=b"not json", capture_output=True, cwd=tmp_path, timeout=30)
    assert json.loads(p.stdout)["ran"] is False and "error" in json.loads(p.stdout)
    big = subprocess.run([sys.executable, "-I", str(_DIR / "vg_script.py")], input=b"x" * (vg_script.MAX_STDIN + 10),
                         capture_output=True, cwd=tmp_path, timeout=30)
    assert "error" in json.loads(big.stdout)


def test_group_kill_on_stop_reaches_the_script(tmp_path):
    """vg-exec kills the whole process group on STOP: the script must be in the shim's group, and die within the grace."""
    pidfile = tmp_path / "pid"
    s = f"import os, time\nopen({str(pidfile)!r}, 'w').write(str(os.getpid()))\ntime.sleep(120)\n"
    work = tmp_path / "w"
    work.mkdir()
    proc = subprocess.Popen([sys.executable, "-I", str(_DIR / "vg_script.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            cwd=work, start_new_session=True)
    proc.stdin.write(json.dumps(_req(s, timeout=60)).encode())
    proc.stdin.close()
    for _ in range(100):
        if pidfile.exists() and pidfile.read_text():
            break
        time.sleep(0.1)
    pid = int(pidfile.read_text())
    assert _alive(pid) and os.getpgid(pid) == os.getpgid(proc.pid)
    t0 = time.monotonic()
    os.killpg(proc.pid, signal.SIGKILL)
    proc.wait()
    while _alive(pid) and time.monotonic() - t0 < 2.0:
        time.sleep(0.05)
    assert not _alive(pid)
