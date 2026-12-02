"""run_command must kill the whole process group on timeout (#101 PR-C): no orphan burning CPU."""
import asyncio
import os
import sys
import textwrap
import time

import pytest

from scanner.scanners import base, sast

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # zombie (killed, not yet reaped by init) counts as gone
    try:
        import subprocess
        st = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
        return bool(st) and not st.startswith("Z")
    except Exception:
        return True


def test_timeout_kills_tool_and_its_child(tmp_path, monkeypatch):
    monkeypatch.setattr(base, "_KILL_GRACE_SECONDS", 1.0)
    pidfile = tmp_path / "pids"
    script = tmp_path / "tool.py"
    script.write_text(textwrap.dedent(f"""
        import os, subprocess, sys, time
        child = subprocess.Popen([sys.executable, "-c", "import time\\nwhile True: time.sleep(1)"])
        open({str(pidfile)!r}, "w").write(f"{{os.getpid()}} {{child.pid}}")
        while True: time.sleep(1)
    """))
    t0 = time.time()
    rc, out, err = asyncio.run(base.run_command([sys.executable, str(script)], timeout=2))
    assert rc == -1 and "timeout" in err.lower()
    assert base.classify_failed_run(rc, err) == "timeout"
    assert time.time() - t0 < 15
    parent, child = map(int, pidfile.read_text().split())
    deadline = time.time() + 5
    while time.time() < deadline and (_alive(parent) or _alive(child)):
        time.sleep(0.1)
    assert not _alive(parent), "tool survived the timeout"
    assert not _alive(child), "tool's child survived the timeout"


def test_sigterm_ignoring_tool_is_sigkilled(tmp_path, monkeypatch):
    monkeypatch.setattr(base, "_KILL_GRACE_SECONDS", 0.5)
    pidfile = tmp_path / "pid"
    script = tmp_path / "stubborn.py"
    script.write_text(textwrap.dedent(f"""
        import os, signal, time
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        open({str(pidfile)!r}, "w").write(str(os.getpid()))
        while True: time.sleep(1)
    """))
    rc, _, err = asyncio.run(base.run_command([sys.executable, str(script)], timeout=2))
    assert rc == -1 and "timeout" in err.lower()
    pid = int(pidfile.read_text())
    deadline = time.time() + 5
    while time.time() < deadline and _alive(pid):
        time.sleep(0.1)
    assert not _alive(pid)


def test_semgrep_timeout_is_an_error_not_clean(tmp_path, monkeypatch):
    async def fake(cmd, **kw):
        return -1, "", "Command timeout after 90s: semgrep"
    monkeypatch.setattr(sast, "run_command", fake)
    with pytest.raises(base.ScannerRunError, match="timeout"):
        asyncio.run(sast.SemgrepScanner(str(tmp_path))._run_semgrep(["--config", "x"]))


# --- registry glob guard (CVE-2026-132276, wcmatch ReDoS) ---
def test_glob_wildcards_table():
    assert sast.glob_wildcards("**/*.py") == 1
    assert sast.glob_wildcards("**/wp-content/plugins/**/*.php") == 1
    assert sast.glob_wildcards("a**a**a**a**a**b") == 10
    assert sast.glob_wildcards("a**a**a**b") == 6
    assert sast.glob_wildcards("a******b") == 6
    assert sast.glob_wildcards("a?b?c?d?e") == 4
    assert sast.glob_wildcards("{a,b}{c,d}{e,f}{g,h}") == 4
    assert sast.glob_wildcards("[ab][cd][ef][gh]") == 4
    for g in ("a**a**a**a**a**b", "a**a**a**b", "a******b", "a?b?c?d?e", "{a,b}{c,d}{e,f}{g,h}", "[ab][cd][ef][gh]"):
        assert sast.glob_wildcards(g) > sast.MAX_REGISTRY_GLOB_STARS


def test_glob_wildcards_caps_overlong_glob():
    long = "a/" * 101   # 202 chars, no wildcard
    assert len(long) > sast.GLOB_MAX_LEN
    assert sast.glob_wildcards(long) > sast.MAX_REGISTRY_GLOB_STARS
    assert sast.risky_registry_globs("rules:\n- id: x\n  paths:\n    include: ['%s']\n" % long) == [long]


def test_risky_globs_detected():
    ok = "rules:\n- id: a\n  paths:\n    include: ['**/x/*.php', '*conf*']\n"
    bad = "rules:\n- id: b\n  paths:\n    exclude: ['*a*a*a*a*b']\n"
    evil = "rules:\n- id: c\n  paths:\n    include: ['a**a**a**a**a**b']\n"   # #131: không còn lọt
    qbrace = "rules:\n- id: d\n  paths:\n    exclude: ['{a,b}{c,d}{e,f}{g,h}']\n"
    assert sast.risky_registry_globs(ok) == []
    assert sast.risky_registry_globs(bad) == ["*a*a*a*a*b"]
    assert sast.risky_registry_globs(evil) == ["a**a**a**a**a**b"]
    assert sast.risky_registry_globs(qbrace) == ["{a,b}{c,d}{e,f}{g,h}"]
    assert sast.risky_registry_globs("not: [valid") == []


def test_registry_pass_skipped_when_glob_risky(tmp_path, monkeypatch):
    calls = []

    async def fake(cmd, **kw):
        calls.append(cmd)
        return 0, '{"results": []}', ""
    monkeypatch.setattr(sast, "run_command", fake)
    monkeypatch.setattr(sast, "_has_internet", lambda *a, **k: True)
    monkeypatch.setattr(sast, "_fetch_ruleset_yaml",
                        lambda rs, timeout=20.0: "rules:\n- id: b\n  paths:\n    exclude: ['*a*a*a*a*b']\n")
    sc = sast.SemgrepScanner(str(tmp_path))
    asyncio.run(sc.scan())
    assert len(calls) == 1 and not any("--config p/" in " ".join(c) for c in calls)  # bundled only
    assert sc.warnings and any("registry pass skipped" in w for w in sc.warnings)   # #131: lộ ra như trạng thái scan


def test_registry_pass_skipped_and_partial_when_fetch_fails(tmp_path, monkeypatch):
    calls = []

    async def fake(cmd, **kw):
        calls.append(cmd)
        return 0, '{"results": []}', ""
    monkeypatch.setattr(sast, "run_command", fake)
    monkeypatch.setattr(sast, "_has_internet", lambda *a, **k: True)
    def boom(rs, timeout=20.0):
        raise OSError("net down")
    monkeypatch.setattr(sast, "_fetch_ruleset_yaml", boom)
    sc = sast.SemgrepScanner(str(tmp_path))
    asyncio.run(sc.scan())
    assert len(calls) == 1 and not any(a.startswith("p/") for a in calls[0])  # chỉ bundled (fail-closed)
    assert sc.warnings and "could not be checked" in sc.warnings[0]


def test_registry_pass_runs_when_globs_ok(tmp_path, monkeypatch):
    calls = []

    async def fake(cmd, **kw):
        calls.append(cmd)
        return 0, '{"results": []}', ""
    monkeypatch.setattr(sast, "run_command", fake)
    monkeypatch.setattr(sast, "_has_internet", lambda *a, **k: True)
    monkeypatch.setattr(sast, "_fetch_ruleset_yaml", lambda rs, timeout=20.0: "rules: []\n")
    sc = sast.SemgrepScanner(str(tmp_path))
    asyncio.run(sc.scan())
    assert len(calls) == 2 and not sc.warnings  # bundled + registry


def test_glob_wildcards_counts_stacked_globstars_and_extglob():
    assert sast.glob_wildcards("**/x") == 0
    assert sast.glob_wildcards("**/**/**/x") == 2
    assert sast.glob_wildcards("**/a/**/x") == 0
    assert sast.glob_wildcards("@(a|b)/+(c|d)") == 2
    assert sast.glob_wildcards("**/" * 8 + "x") > sast.MAX_REGISTRY_GLOB_STARS
