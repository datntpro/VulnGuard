"""scripts/relock.py, scripts/relock_audit.py and the static rules of .github/workflows/relock.yml."""
import importlib.util
import os
import pathlib
import re
import shlex
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


relock = _load("relock")
audit = _load("relock_audit")


def _yaml(rel):
    yaml = pytest.importorskip("yaml")
    return yaml.safe_load((ROOT / rel).read_text())


def test_discovers_every_lock_and_skips_sqlmap():
    paths = [p for p, _ in relock.discover()]
    assert len(paths) == 16, paths
    assert {"api/requirements.txt", "coworker_host/requirements.txt", ".github/relock-requirements.txt"} <= set(paths)
    assert "scripts/tool-requirements-sqlmap.txt" not in paths


def test_image_locks_compile_before_the_native_locks_that_constrain_on_them():
    paths = [p for p, _ in relock.discover()]
    image = [i for i, p in enumerate(paths) if p.startswith("docker/scanners/")]
    native = [i for i, p in enumerate(paths) if p.startswith("scripts/tool-requirements-")]
    assert len(image) == 4 and len(native) == 4 and max(image) < min(native)


def test_dry_run_upgrades_and_keeps_the_header(capsys, monkeypatch):
    real = relock.subprocess.run

    def only_git(cmd, **kw):
        assert cmd[0] == "git", cmd
        return real(cmd, **kw)

    monkeypatch.setattr(relock.subprocess, "run", only_git)
    assert relock.main(["--dry-run", "--uv", "/x/uv"]) == 0
    commands = [shlex.split(line) for line in capsys.readouterr().out.splitlines()]
    locks = relock.discover()
    assert len(commands) == len(locks)
    for cmd, (path, header) in zip(commands, locks):
        assert cmd[:3] == ["/x/uv", "pip", "compile"] and "--upgrade" in cmd
        assert cmd[cmd.index("--custom-compile-command") + 1] == header
        assert (ROOT / path).read_text().splitlines()[1] == "#    " + header


def test_header_writing_elsewhere_is_refused():
    with pytest.raises(SystemExit):
        relock.build_command("a.txt", "uv pip compile a.in -o b.txt")


def test_version_order():
    k = audit.version_key
    assert k("1.9.0") < k("1.10.0") and k("0.58b0") < k("0.58") and k("0.9b0") < k("0.58b0")
    assert k("1.0") == k("1.0.0") and k("2.0") < k("2.0.post1")


def test_report_lists_vulnerabilities_and_capped_ignored_packages():
    locks = {
        "a.txt": "boto3==1.0.0 \\\n    --hash=sha256:00\nopentelemetry_api==1.2.0 ; sys_platform == 'linux'\nrequests==2.0\n",
        "b.txt": "boto3==1.0.0\n",
        "c.txt": "flask==1.0\n",
    }
    reports = {
        "a.txt": {"dependencies": [
            {"name": "boto3", "version": "1.0.0",
             "vulns": [{"id": "GHSA-xxxx", "aliases": ["CVE-2026-1"], "fix_versions": ["1.1.0"]}]},
            {"name": "requests", "version": "2.0", "vulns": []},
        ]},
        "b.txt": {"dependencies": []},
        "c.txt": None,
    }
    latest = {"boto3": "1.5.0", "opentelemetry-api": "1.2.0"}
    text = audit.render(locks, reports, latest=latest.get)
    assert "| `a.txt` | 2 | `boto3` 1.0.0: CVE-2026-1 (fix: 1.1.0) |" in text
    assert "| `b.txt` | 0 | none |" in text
    assert "| `c.txt` | - | audit failed" in text
    ignored = text.split("### Dependabot-ignored")[1]
    assert "| `boto3` | 1.0.0 | 1.5.0 | behind latest | CVE-2026-1 | `a.txt`, `b.txt` |" in ignored
    assert "| `opentelemetry-api` | 1.2.0 | 1.2.0 | latest | none | `a.txt` |" in ignored
    assert "requests" not in ignored


def test_audit_exits_zero_when_pip_audit_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "pypi_latest", lambda name: None)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    out = tmp_path / "report.md"
    assert audit.main(["--pip-audit", str(tmp_path / "nope"), "--out", str(out)]) == 0
    assert "audit failed" in out.read_text() and (tmp_path / "summary.md").read_text() == out.read_text()


def test_workflow_triggers_and_permissions():
    wf = _yaml(".github/workflows/relock.yml")
    triggers = wf.get("on", wf.get(True))  # YAML 1.1 reads `on` as a boolean
    assert set(triggers) == {"schedule", "workflow_dispatch"}
    assert wf["permissions"] == {}
    assert wf["jobs"]["compile"]["permissions"] == {"contents": "read"}
    assert wf["jobs"]["publish"]["permissions"] == {
        "contents": "write", "pull-requests": "write", "actions": "write"}


def test_workflow_actions_are_sha_pinned_and_expressions_stay_out_of_scripts():
    wf = _yaml(".github/workflows/relock.yml")
    steps = [s for job in wf["jobs"].values() for s in job["steps"]]
    uses = [s["uses"] for s in steps if "uses" in s]
    assert uses and all(re.search(r"@[0-9a-f]{40}$", u) for u in uses), uses
    assert not [s["run"] for s in steps if "${{" in s.get("run", "")]


def test_write_job_runs_no_repository_or_package_code():
    wf = _yaml(".github/workflows/relock.yml")
    steps = wf["jobs"]["publish"]["steps"]
    assert {s["uses"].split("@")[0] for s in steps if "uses" in s} == {
        "actions/checkout", "actions/download-artifact"}
    script = "\n".join(s.get("run", "") for s in steps)
    commands = re.findall(r"(?:^|[|;&]|\$\(|\bthen\b|\bdo\b)[ \t]*([A-Za-z./][^\s=;)]*)(?=\s|$)", script, re.M)
    assert not [c for c in commands if re.match(r"(python3?|pip|uvx?|npm|make|bash|sh|source|\.)$|\./|scripts/", c)], commands
    assert {"git", "gh"} <= set(commands)


def test_ci_can_be_dispatched():
    wf = _yaml(".github/workflows/ci.yml")
    assert "workflow_dispatch" in wf.get("on", wf.get(True))


HEADER = "# This file was autogenerated by uv via the following command:\n#    uv pip compile a.in -o a.txt\n"
HASH = "    --hash=sha256:" + "0" * 64
LOCK = f"{HEADER}a==1.0 \\\n{HASH}\n    # via -r a.in\n"


def _publish(tmp_path, new_lock, base=LOCK):
    """Run the real `publish` script against a local remote with a stub `gh`; return (result, pushed)."""
    script = _yaml(".github/workflows/relock.yml")["jobs"]["publish"]["steps"][-1]["run"]
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
           "RUNNER_TEMP": str(tmp_path), "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    work, remote = tmp_path / "work", tmp_path / "remote.git"

    def git(*args):
        return subprocess.run(["git", *args], cwd=work, env=env, check=True, capture_output=True).stdout

    (tmp_path / "bin").mkdir()
    # stub gh: record the body file of `pr create` / `pr edit`
    (tmp_path / "bin" / "gh").write_text(
        '#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ "$1" = --body-file ]; then cat "$2" >> "$RUNNER_TEMP/gh-body.txt"; fi\n'
        "  shift\ndone\nexit 0\n")
    (tmp_path / "bin" / "gh").chmod(0o755)
    work.mkdir()
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], env=env, check=True)
    git("init", "-q", "-b", "main")
    (work / "a.txt").write_bytes(base.encode())
    git("add", "a.txt")
    git("commit", "-q", "-m", "base")
    git("remote", "add", "origin", str(remote))
    (work / "a.txt").write_bytes(new_lock.encode())
    (tmp_path / "relock").mkdir()
    (tmp_path / "relock" / "relock.patch").write_bytes(git("diff", "--binary"))
    (tmp_path / "relock" / "relock-report.md").write_text("report\n")
    git("checkout", "-q", "a.txt")
    result = subprocess.run(["bash", "-e", "-c", script], cwd=work, env=env, capture_output=True, text=True)
    pushed = subprocess.run(["git", "--git-dir", str(remote), "rev-parse", "--verify", "-q", "deps/relock"],
                            env=env, capture_output=True).returncode == 0
    return result, pushed


def test_publish_accepts_pins_hashes_markers_and_comments(tmp_path):
    new = (f"{HEADER}a==2.0 ; python_full_version < '3.10' and sys_platform != 'win32' \\\n{HASH} \\\n{HASH}\n"
           "    # via\n    #   -r a.in\nb[extra,two]==1!2.0.post1+local\n")
    result, pushed = _publish(tmp_path, new)
    assert result.returncode == 0 and pushed, result.stdout + result.stderr


@pytest.mark.parametrize("line", [
    "--extra-index-url https://example.com/simple",
    "--index-url=https://example.com/simple",
    "-i https://example.com/simple",
    "--find-links https://example.com/",
    "-f https://example.com/",
    "--trusted-host example.com",
    "  --trusted-host example.com",
    "-r other.txt",
    "b==1.0 --index-url https://example.com/simple",
    "b==1.0 ; os_name == 'posix' --trusted-host example.com",
    "b @ https://example.com/b.whl",
    "https://example.com/b.whl",
    "# comment\r--index-url https://example.com/simple",
])
def test_publish_rejects_other_lock_lines(tmp_path, line):
    result, pushed = _publish(tmp_path, LOCK + line + "\n")
    assert result.returncode != 0 and not pushed, result.stdout + result.stderr
    assert "not a pin, hash or comment" in result.stdout, result.stdout + result.stderr


def test_publish_rejects_a_changed_header(tmp_path):
    result, pushed = _publish(tmp_path, LOCK.replace(HEADER.splitlines()[0], "# coding: utf-7"))
    assert result.returncode != 0 and not pushed
    assert "changes the header" in result.stdout, result.stdout + result.stderr


def _body(tmp_path):
    return (tmp_path / "gh-body.txt").read_text()


def test_publish_lists_new_package_names_in_the_body(tmp_path):
    new = LOCK.replace("a==1.0", "a==2.0") + f"newpkg[extra]==1.2.3 \\\n{HASH}\n"
    result, pushed = _publish(tmp_path, new)
    assert result.returncode == 0 and pushed, result.stdout + result.stderr
    section = _body(tmp_path).split("### New packages (review before merge)")[1]
    assert "a.txt: newpkg==1.2.3" in section
    assert "a==2.0" not in section  # an upgrade of an existing pin is not listed


def test_publish_reports_none_when_no_package_is_new(tmp_path):
    result, pushed = _publish(tmp_path, LOCK.replace("a==1.0", "a==2.0"))
    assert result.returncode == 0 and pushed, result.stdout + result.stderr
    section = _body(tmp_path).split("### New packages (review before merge)")[1]
    assert "none" in section and "a==" not in section


def test_publish_handles_names_that_prefix_each_other(tmp_path):
    # `foo-bar==1` sorts before `foo==1`; comm needs sorted names, and `foo` must not match `foo-bar`.
    base = LOCK + f"foo-bar==1.0 \\\n{HASH}\nfoo-bar-baz==1.0 \\\n{HASH}\n"
    new = base.replace("a==1.0", "a==2.0") + f"foo==1.0 \\\n{HASH}\nfoo.x==1.0 \\\n{HASH}\n"
    result, pushed = _publish(tmp_path, new, base=base)
    assert result.returncode == 0 and pushed, result.stdout + result.stderr
    section = _body(tmp_path).split("### New packages (review before merge)")[1]
    assert "a.txt: foo==1.0" in section and "a.txt: foo.x==1.0" in section
    assert "foo-bar" not in section
