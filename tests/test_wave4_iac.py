"""#185: checkov kustomize handling, scaled two-pass timeout, bounded framework probe."""
import asyncio
import json

import pytest

from scanner.scanners import base, iac
from scanner.scanners.base import ScannerRunError

_TIMEOUT = (-1, "", "Command timeout after 1s: checkov")
_MISSING = (-1, "", "Tool not found: checkov")
_TF_BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
_K8S_POD = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"
            "spec:\n  containers:\n    - name: c\n      image: nginx\n")


def _report(framework, check_id=None):
    failed = [{"check_id": check_id, "check_type": framework, "file_path": "/f",
               "file_line_range": [1, 2], "resource": "r"}] if check_id else []
    return json.dumps({"check_type": framework, "results": {"failed_checks": failed},
                       "summary": {"parsing_errors": 0}})


def _fake(monkeypatch, *results):
    """run_command returning `results` in call order (the last one repeats). Returns the calls."""
    calls = []

    async def fake(cmd, **kw):
        calls.append((cmd, kw))
        return results[min(len(calls), len(results)) - 1]
    monkeypatch.setattr(iac, "run_command", fake)
    return calls


def _settings(monkeypatch, **values):
    monkeypatch.setattr(iac, "_setting", lambda name, default: values.get(name, default))


def _scan(path):
    sc = iac.CheckovScanner(str(path))
    return asyncio.run(sc.scan()), sc.warnings


def _status(monkeypatch, path):
    from scanner.orchestrator import Orchestrator
    monkeypatch.setattr(iac.CheckovScanner, "is_available", lambda self: True)
    findings, logs = asyncio.run(Orchestrator(str(path), scan_types=["IAC"]).run())
    return findings, logs["checkov"]


def _flag_values(cmd, flag):
    return [cmd[i + 1] for i, a in enumerate(cmd) if a == flag]


# ── kustomize ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("name", ["kustomization.yaml", "kustomization.yml", "Kustomization"])
def test_kustomize_is_skipped_and_scan_is_partial(monkeypatch, tmp_path, name):
    (tmp_path / "overlay").mkdir()
    (tmp_path / "overlay" / name).write_text("resources:\n  - pod.yaml\n")
    (tmp_path / "overlay" / "pod.yaml").write_text(_K8S_POD)
    calls = _fake(monkeypatch, (1, _report("kubernetes", "CKV_K8S_1"), ""))
    findings, log = _status(monkeypatch, tmp_path)
    assert _flag_values(calls[0][0], "--skip-framework") == ["kustomize"]
    assert log["status"] == "partial" and "kustomize" in log["error"]
    assert [f["rule_id"] for f in findings] == ["CKV_K8S_1"]


def test_no_kustomization_no_warning(monkeypatch, tmp_path):
    (tmp_path / "pod.yaml").write_text(_K8S_POD)
    calls = _fake(monkeypatch, (0, _report("kubernetes"), ""))
    findings, warnings = _scan(tmp_path)
    assert findings == [] and warnings == []
    assert _flag_values(calls[0][0], "--skip-framework") == ["kustomize"]


# ── passes and timeouts ──────────────────────────────────────────────────────
def test_without_terraform_files_there_is_one_invocation(monkeypatch, tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM python:3.11\n")
    calls = _fake(monkeypatch, (0, _report("dockerfile"), ""))
    assert _scan(tmp_path) == ([], [])
    assert len(calls) == 1 and "--framework" not in calls[0][0]
    # terraform is not skipped: files the pre-count does not see are still scanned
    assert _flag_values(calls[0][0], "--skip-framework") == ["kustomize"]


def test_terraform_files_split_into_two_invocations(monkeypatch, tmp_path):
    (tmp_path / "main.tf").write_text(_TF_BUCKET)
    calls = _fake(monkeypatch, (1, _report("secrets", "CKV_SECRET_1"), ""),
                  (1, _report("terraform", "CKV_AWS_1"), ""))
    findings, warnings = _scan(tmp_path)
    assert [f["rule_id"] for f in findings] == ["CKV_SECRET_1", "CKV_AWS_1"] and warnings == []
    (b, b_kw), (a, a_kw) = calls  # terraform runs last
    assert _flag_values(a, "--framework") == ["terraform"]
    assert _flag_values(a, "--skip-framework") == ["kustomize"]
    assert "--framework" not in b and _flag_values(b, "--skip-framework") == ["kustomize", "terraform"]
    for cmd, kw in calls:
        assert f"--directory={tmp_path}" in cmd and kw["env"]["CHECKOV_PARALLELIZATION_TYPE"] == "none"
    assert a_kw["cwd"] != b_kw["cwd"]  # each pass gets its own empty directory


@pytest.mark.parametrize("slow,kept", [("terraform", "kubernetes"), ("other", "terraform")])
def test_one_pass_timing_out_keeps_the_other(monkeypatch, tmp_path, slow, kept):
    (tmp_path / "main.tf").write_text(_TF_BUCKET)
    (tmp_path / "pod.yaml").write_text(_K8S_POD)
    ok = (1, _report(kept, "CKV_KEPT_1"), "")
    _fake(monkeypatch, *((ok, _TIMEOUT) if slow == "terraform" else (_TIMEOUT, ok)))
    findings, log = _status(monkeypatch, tmp_path)
    assert [f["rule_id"] for f in findings] == ["CKV_KEPT_1"]
    assert log["status"] == "partial"
    assert f"checkov: {slow} pass timed out after " in log["error"]
    assert "findings from the other pass kept" in log["error"]
    assert "no results for expected framework" not in log["error"]


def test_surviving_pass_still_checks_its_expected_frameworks(monkeypatch, tmp_path):
    (tmp_path / "main.tf").write_text(_TF_BUCKET)
    (tmp_path / "pod.yaml").write_text(_K8S_POD)
    _fake(monkeypatch, (0, json.dumps({"passed": 0, "failed": 0, "parsing_errors": 0}), ""), _TIMEOUT)
    _, warnings = _scan(tmp_path)
    assert "checkov: no results for expected framework(s): kubernetes" in warnings


def test_both_passes_timing_out_is_an_error(monkeypatch, tmp_path):
    (tmp_path / "main.tf").write_text(_TF_BUCKET)
    calls = _fake(monkeypatch, _TIMEOUT)
    findings, log = _status(monkeypatch, tmp_path)
    assert findings == [] and log["status"] == "error" and "timeout" in log["error"]
    assert len(calls) == 2


def test_single_pass_timing_out_is_an_error(monkeypatch, tmp_path):
    calls = _fake(monkeypatch, _TIMEOUT)
    with pytest.raises(ScannerRunError):
        _scan(tmp_path)
    assert len(calls) == 1


def test_pass_failure_other_than_timeout_is_an_error(monkeypatch, tmp_path):
    (tmp_path / "main.tf").write_text(_TF_BUCKET)
    _fake(monkeypatch, (1, _report("secrets", "CKV_SECRET_1"), ""), (2, "", "boom"))
    with pytest.raises(ScannerRunError):
        _scan(tmp_path)


def test_missing_tool_stops_after_first_invocation(monkeypatch, tmp_path):
    (tmp_path / "main.tf").write_text(_TF_BUCKET)
    (tmp_path / "kustomization.yaml").write_text("resources: []\n")
    calls = _fake(monkeypatch, _MISSING)
    assert _scan(tmp_path) == ([], [])
    assert len(calls) == 1


def test_warnings_from_both_passes_are_combined(monkeypatch, tmp_path):
    (tmp_path / "main.tf").write_text(_TF_BUCKET)
    tb = "Traceback (most recent call last):\n  File \"x.py\", line 1\n{}: runner died"
    _fake(monkeypatch, (0, _report("secrets"), tb.format("RuntimeError")),
          (0, _report("terraform"), tb.format("ValueError")))
    _, warnings = _scan(tmp_path)
    assert warnings == ["checkov: framework crashed: RuntimeError", "checkov: framework crashed: ValueError"]


@pytest.mark.parametrize("settings,n_iac,expected", [
    ({}, 0, (300, 300, 1080)),
    ({}, 100, (350, 300, 1080)),
    ({}, 5000, (1080, 300, 1080)),
    ({"scanner_tool_budget_s": 600}, 5000, (540, 270, 540)),
    ({"iac_timeout_max_s": 400}, 5000, (400, 200, 400)),
    ({"iac_timeout_s": 60}, 518, (319, 60, 1080)),
    ({"iac_timeout_per_file_s": 2.0}, 100, (500, 300, 1080)),
    ({"iac_timeout_s": 900, "scanner_tool_budget_s": 600}, 0, (540, 270, 540)),
    ({"scanner_tool_budget_s": 160}, 10, (100, 50, 100)),
])
def test_budget_formula(monkeypatch, settings, n_iac, expected):
    _settings(monkeypatch, **settings)
    assert iac._checkov_budget(n_iac) == expected


def _timed_scan(monkeypatch, path, other_takes, **settings):
    """Run a two-pass scan on a fake clock; returns the timeout each pass was given."""
    _settings(monkeypatch, **settings)
    now, timeouts = [1000.0], {}
    monkeypatch.setattr(iac, "_clock", lambda: now[0])

    async def fake(cmd, **kw):
        label = "terraform" if "--framework" in cmd else "other"
        timeouts[label] = kw["timeout"]
        if label == "other":
            took = min(other_takes, kw["timeout"])
            now[0] += took
            if other_takes > kw["timeout"]:
                return _TIMEOUT
        return 0, _report(label), ""
    monkeypatch.setattr(iac, "run_command", fake)
    _scan(path)
    return timeouts


def _tf_files(path, n):
    for i in range(n):
        (path / f"m{i}.tf").write_text(_TF_BUCKET)


def test_fast_first_pass_leaves_its_unused_time_to_terraform(monkeypatch, tmp_path):
    _tf_files(tmp_path, 200)  # total = 300 + 0.5 * 200 = 400
    assert _timed_scan(monkeypatch, tmp_path, 34) == {"other": 400, "terraform": 366}


@pytest.mark.parametrize("n_tf", [1, 77])
@pytest.mark.parametrize("other_takes", [0, 100, 290, 10_000])
def test_each_pass_gets_at_least_the_base(monkeypatch, tmp_path, n_tf, other_takes):
    """A small or mid-size repo that fits one 300 s scan must not time out in either pass."""
    _tf_files(tmp_path, n_tf)
    got = _timed_scan(monkeypatch, tmp_path, other_takes)
    assert got["other"] >= 300 and got["terraform"] >= 300
    assert min(other_takes, got["other"]) + got["terraform"] <= 1080


@pytest.mark.parametrize("settings,other_takes,expected", [
    ({"iac_timeout_s": 60}, 100, {"other": 319, "terraform": 219}),  # 518 tf: both scale with the files
    ({"iac_timeout_s": 60}, 300, {"other": 319, "terraform": 60}),   # floor
    ({}, 10_000, {"other": 559, "terraform": 300}),
    ({"scanner_tool_budget_s": 660}, 10_000, {"other": 300, "terraform": 300}),  # smallest split
])
def test_terraform_gets_the_remainder_within_bounds(monkeypatch, tmp_path, settings, other_takes, expected):
    _tf_files(tmp_path, 518)
    assert _timed_scan(monkeypatch, tmp_path, other_takes, **settings) == expected


@pytest.mark.parametrize("settings,expected", [
    ({"scanner_tool_budget_s": 1200}, [(True, 400), (False, 366)]),  # two passes
    ({"scanner_tool_budget_s": 660}, [(True, 300), (False, 366)]),   # upper 600 holds two bases
    ({"scanner_tool_budget_s": 659}, [(False, 400)]),                # upper 599 does not
    ({"scanner_tool_budget_s": 600}, [(False, 400)]),
    ({"scanner_tool_budget_s": 300}, [(False, 240)]),                # never past upper
    ({"iac_timeout_max_s": 599}, [(False, 400)]),
])
def test_low_budget_runs_one_combined_pass(monkeypatch, tmp_path, settings, expected):
    """expected: (terraform skipped, timeout) per invocation; total = 300 + 0.5 * 200 = 400."""
    _tf_files(tmp_path, 200)
    _settings(monkeypatch, **settings)
    monkeypatch.setattr(iac, "_clock", lambda: 1000.0 if not calls else 1034.0)
    calls = []

    async def fake(cmd, **kw):
        calls.append((cmd, kw["timeout"]))
        return 0, _report("terraform"), ""
    monkeypatch.setattr(iac, "run_command", fake)
    _scan(tmp_path)
    assert [("terraform" in _flag_values(c, "--skip-framework"), t) for c, t in calls] == expected
    if len(expected) == 1:  # the combined pass covers terraform; only kustomize is skipped
        assert "--framework" not in calls[0][0]
        assert _flag_values(calls[0][0], "--skip-framework") == ["kustomize"]


def test_low_budget_combined_pass_timing_out_is_an_error(monkeypatch, tmp_path):
    (tmp_path / "main.tf").write_text(_TF_BUCKET)
    _settings(monkeypatch, scanner_tool_budget_s=600)
    calls = _fake(monkeypatch, _TIMEOUT)
    with pytest.raises(ScannerRunError, match="timeout"):
        _scan(tmp_path)
    assert len(calls) == 1


def test_settings_defaults_and_override_reach_run_command(monkeypatch, tmp_path):
    from api.config import settings
    assert (settings.iac_timeout_s, settings.iac_timeout_per_file_s, settings.iac_timeout_max_s) == (300, 0.5, 1080)
    monkeypatch.setattr(settings, "iac_timeout_s", 100)
    monkeypatch.setattr(settings, "iac_timeout_per_file_s", 10.0)
    for i in range(3):
        (tmp_path / f"f{i}.json").write_text("{}")
    calls = _fake(monkeypatch, (0, "{}", ""))
    _scan(tmp_path)
    assert calls[0][1]["timeout"] == 130
    assert iac._setting is base._setting


def test_input_counts(tmp_path):
    for name in ("a.tf", "b.yaml", "c.yml", "d.json", "Dockerfile.prod", "e.py"):
        (tmp_path / name).write_text("x")
    assert iac._checkov_inputs(str(tmp_path)) == (1, 5, False)


# ── framework probe bounds ───────────────────────────────────────────────────
def _crds(tmp_path, n, size=4096):
    # sorted order puts the workload last, behind many large non-workload manifests
    body = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  k: " + "x" * size + "\n"
    for i in range(n):
        (tmp_path / f"a{i:04d}.yaml").write_text(body)
    (tmp_path / "z-pod.yaml").write_text(_K8S_POD)


def _count_parses(monkeypatch):
    seen = []
    real = iac.yaml.safe_load_all
    monkeypatch.setattr(iac.yaml, "safe_load_all", lambda t: seen.append(1) or real(t))
    return seen


def test_probe_stops_at_byte_budget(monkeypatch, tmp_path):
    _crds(tmp_path, 50)
    monkeypatch.setattr(iac, "_PROBE_TOTAL_BYTES", 20_000)
    seen = _count_parses(monkeypatch)
    assert iac._expected_frameworks(str(tmp_path)) == set()
    assert 0 < len(seen) <= 5


def test_probe_stops_at_time_budget(monkeypatch, tmp_path):
    _crds(tmp_path, 50)
    ticks = iter(range(0, 1000, 3))
    monkeypatch.setattr(iac.time, "monotonic", lambda: next(ticks))
    seen = _count_parses(monkeypatch)
    assert iac._expected_frameworks(str(tmp_path)) == set()
    assert len(seen) == 3  # reads start at t=3, 6, 9; t=12 is past the 10 s deadline


def test_probe_kubernetes_file_cap(monkeypatch, tmp_path):
    _crds(tmp_path, 150, size=1)
    seen = _count_parses(monkeypatch)
    assert iac._expected_frameworks(str(tmp_path)) == set()
    assert len(seen) == 100


def test_cheap_probes_run_before_the_yaml_budget_is_spent(monkeypatch, tmp_path):
    _crds(tmp_path, 50)
    (tmp_path / "Dockerfile").write_text("FROM python:3.11\n")
    (tmp_path / "main.tf").write_text(_TF_BUCKET)
    monkeypatch.setattr(iac, "_PROBE_TOTAL_BYTES", 20_000)
    assert iac._expected_frameworks(str(tmp_path)) == {"terraform", "dockerfile"}
