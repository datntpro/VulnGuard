"""SAST scanner: registry-pass failures keep bundled findings and surface as `partial` (#29 F-4, #131)."""
import asyncio
import glob
import json
import os
import subprocess
import sys
import time

import pytest

from scanner.scanners import sast
from scanner.scanners.base import ScannerRunError

_FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "semgrep_registry")
_ONE = json.dumps({"results": [{"check_id": "a.b.rule", "path": "x.py", "start": {"line": 3},
                                "end": {"line": 3},
                                "extra": {"severity": "ERROR", "message": "m", "metadata": {}}}]})


def _run(coro):
    return asyncio.run(coro)


def _online(monkeypatch, tmp_path, online_exc):
    """Bundled pass returns one finding; the online pass raises `online_exc`."""
    calls = []

    async def fake_run_semgrep(self, config_args, timeout=90):
        calls.append(config_args)
        if len(calls) == 1:
            return sast_findings
        raise online_exc

    sast_findings = [{"fingerprint": "fp1", "rule_id": "r"}]
    monkeypatch.setattr(sast.SemgrepScanner, "_run_semgrep", fake_run_semgrep)
    monkeypatch.setattr(sast, "_has_internet", lambda *a, **k: True)

    async def safe(self, rulesets, fetch=None):
        return True
    monkeypatch.setattr(sast.SemgrepScanner, "_registry_globs_safe", safe)
    return sast.SemgrepScanner(str(tmp_path)), calls


@pytest.mark.parametrize("exc", [ScannerRunError("semgrep thất bại (exit 2): boom"),
                                 ScannerRunError("semgrep timeout sau 120s")])
def test_online_pass_failure_keeps_bundled_and_warns(monkeypatch, tmp_path, exc):
    (tmp_path / "x.py").write_text("x = 1\n")
    sc, calls = _online(monkeypatch, tmp_path, exc)
    out = _run(sc.scan())
    assert [f["fingerprint"] for f in out] == ["fp1"]
    assert sc.warnings and sc.warnings[0].startswith("semgrep registry pass failed:")
    assert len(calls) == 2


def test_online_failure_gives_partial_in_orchestrator(monkeypatch, tmp_path):
    from scanner.orchestrator import Orchestrator
    (tmp_path / "x.py").write_text("x = 1\n")
    calls = []

    async def fake_run(cmd, **kw):
        if cmd[0] != "semgrep":
            return 0, "{}", ""
        calls.append(cmd)
        if len(calls) == 1:
            return 1, _ONE, ""
        return 2, "", "network down"
    monkeypatch.setattr(sast, "run_command", fake_run)
    monkeypatch.setattr(sast, "_has_internet", lambda *a, **k: True)
    monkeypatch.setattr(sast.SemgrepScanner, "is_available", lambda self: True)

    async def safe(self, rulesets, fetch=None):
        return True
    monkeypatch.setattr(sast.SemgrepScanner, "_registry_globs_safe", safe)
    _, logs = _run(Orchestrator(str(tmp_path), scan_types=["SAST"]).run())
    assert logs["semgrep"]["status"] == "partial"
    assert logs["semgrep"]["count"] == 1


def test_bundled_failure_still_raises(monkeypatch, tmp_path):
    async def fake_run(cmd, **kw):
        return 2, "", "ImportError"
    monkeypatch.setattr(sast, "run_command", fake_run)
    monkeypatch.setattr(sast, "_has_internet", lambda *a, **k: False)
    with pytest.raises(ScannerRunError):
        _run(sast.SemgrepScanner(str(tmp_path)).scan())


def test_risky_glob_skip_is_partial(monkeypatch, tmp_path):
    from scanner.orchestrator import Orchestrator
    calls = []

    async def fake_run(cmd, **kw):
        if cmd[0] != "semgrep":
            return 0, "{}", ""
        calls.append(cmd)
        return 1, _ONE, ""
    monkeypatch.setattr(sast, "run_command", fake_run)
    monkeypatch.setattr(sast, "_has_internet", lambda *a, **k: True)
    monkeypatch.setattr(sast, "_fetch_ruleset_yaml",
                        lambda rs, timeout=20.0: "rules:\n- id: b\n  paths:\n    include: ['a**a**a**a**a**b']\n")
    monkeypatch.setattr(sast.SemgrepScanner, "is_available", lambda self: True)
    _, logs = _run(Orchestrator(str(tmp_path), scan_types=["SAST"]).run())
    assert len(calls) == 1                                  # registry pass skipped
    assert logs["semgrep"]["status"] == "partial"
    assert "risky glob (CVE-2026-132276)" in logs["semgrep"]["error"]


@pytest.mark.parametrize("glob_,n", [
    ("**/*.py", 1), ("**/wp-content/plugins/**/*.php", 1), ("a/**", 0),
    ("a**a**a**a**a**b", 10), ("a**a**a**b", 6), ("a******b", 6), ("a?b?c?d?e", 4),
    ("{a,b}{c,d}{e,f}{g,h}", 4), ("[ab][cd][ef][gh]", 4),
])
def test_glob_wildcards_table(glob_, n):
    assert sast.glob_wildcards(glob_) == n


@pytest.mark.parametrize("g", ["a**a**a**a**a**b", "a**a**a**b", "a******b", "a****a****b",
                               "a?b?c?d?e", "{a,b}{c,d}{e,f}{g,h}", "[ab][cd][ef][gh]"])
def test_slow_globs_are_rejected(g):
    # each '*' compiles to its own quantifier, so these are slow per path and must not pass the guard
    assert sast.glob_wildcards(g) > sast.MAX_REGISTRY_GLOB_STARS
    assert sast.risky_registry_globs("rules:\n- id: x\n  paths:\n    include: ['%s']\n" % g) == [g]


def test_overlong_glob_is_risky():
    g = "a" * 201
    assert sast.glob_wildcards(g) > sast.MAX_REGISTRY_GLOB_STARS
    assert sast.risky_registry_globs("rules:\n- id: x\n  paths:\n    include: ['%s']\n" % g) == [g]


def test_real_registry_globs_pass_the_guard():
    """Extracts (rule id + paths) of the real p/python, p/security-audit, p/owasp-top-ten rulesets."""
    files = glob.glob(os.path.join(_FIXTURES, "*.yaml"))
    assert len(files) == 3
    for f in files:
        with open(f, encoding="utf-8") as fh:
            assert sast.risky_registry_globs(fh.read()) == [], f


def test_real_registry_globs_max_two_wildcards():
    import yaml
    worst = 0
    for f in glob.glob(os.path.join(_FIXTURES, "*.yaml")):
        with open(f, encoding="utf-8") as fh:
            for rule in (yaml.safe_load(fh).get("rules") or []):
                for k in ("include", "exclude"):
                    for g in (rule.get("paths") or {}).get(k) or []:
                        worst = max(worst, sast.glob_wildcards(g))
    assert worst <= 2


def test_risky_globs_check_is_fast_and_does_not_import_wcmatch():
    code = (
        "import sys, time\n"
        "from scanner.scanners import sast\n"
        "doc = 'rules:\\n- id: x\\n  paths:\\n    include:\\n' + ''.join(\n"
        "    \"    - 'a**a**a**a**a**b%d'\\n\" % i for i in range(1000))\n"
        "t = time.monotonic(); bad = sast.risky_registry_globs(doc); dt = time.monotonic() - t\n"
        "assert len(bad) == 1000, len(bad)\n"
        "assert dt < 0.5, dt\n"
        "assert 'wcmatch' not in sys.modules\n"
    )
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
