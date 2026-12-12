#!/usr/bin/env python3
"""pip-audit report over every lock that scripts/relock.py compiles. Stdlib only.

Writes Markdown to --out (pull request body) and to $GITHUB_STEP_SUMMARY. It is a report, not a gate:
it always exits 0, and CI on the pull request decides.
"""
import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import relock  # noqa: E402

# Packages that checkov/semgrep pin upstream; relock resolves them within those pins and this report shows how far behind they are.
IGNORED = ("importlib-metadata", "opentelemetry-*", "boto3", "botocore")
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)", re.M)
VERSION = re.compile(r"^(\d+(?:\.\d+)*)(?:(a|b|rc|\.post)(\d+))?")
PRE = {"a": 0, "b": 1, "rc": 2, None: 3, ".post": 4}


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def version_key(v):
    m = VERSION.match(v)
    if not m:
        return (), 0, 0
    release = [int(x) for x in m[1].split(".")]
    while release and release[-1] == 0:
        release.pop()
    return tuple(release), PRE[m[2]], int(m[3] or 0)


def run_pip_audit(pip_audit, lock_file):
    """Return pip-audit JSON, or None when the audit itself failed (details go to the job log)."""
    cmd = [pip_audit, "-r", str(lock_file), "--require-hashes", "--disable-pip",
           "--progress-spinner", "off", "-f", "json"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        print(f"pip-audit failed on {lock_file} (exit {p.returncode}): {p.stderr[-800:]}", file=sys.stderr)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"pip-audit failed on {lock_file}: {exc}", file=sys.stderr)
    return None


def pypi_latest(name):
    try:
        with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/json", timeout=30) as resp:
            return json.load(resp)["info"]["version"]
    except (OSError, ValueError, KeyError):
        return None


def vuln_id(vuln):
    return next((i for i in [vuln["id"], *vuln.get("aliases", [])] if i.startswith("CVE-")), vuln["id"])


def render(locks, reports, latest=pypi_latest):
    """`locks` is {path: lock text}, `reports` is {path: pip-audit JSON or None}."""
    lines = ["## Dependency relock", "",
             "Lock files were recompiled with `--upgrade`. Nothing is merged automatically.",
             "To run every pull request check, close and reopen this pull request.", "",
             "### pip-audit", "", "| Lock | Packages | Known vulnerabilities |", "|---|---|---|"]
    found = {}  # (name, version) -> vulnerability ids
    for path in locks:
        report = reports.get(path)
        if report is None:
            lines.append(f"| `{path}` | - | audit failed, see the job log |")
            continue
        deps = report.get("dependencies", [])
        cells = []
        for d in deps:
            if not d.get("vulns"):
                continue
            ids = sorted({vuln_id(v) for v in d["vulns"]})
            found.setdefault((norm(d["name"]), d["version"]), set()).update(ids)
            fixes = sorted({f for v in d["vulns"] for f in v.get("fix_versions") or []}, key=version_key)
            cells.append(f"`{d['name']}` {d['version']}: {', '.join(ids)} (fix: {', '.join(fixes) or 'none'})")
        lines.append(f"| `{path}` | {len(deps)} | {'<br>'.join(cells) or 'none'} |")

    pinned = {}  # (name, version) -> lock paths
    for path, text in locks.items():
        for name, version in PIN.findall(text):
            name = norm(name)
            if any(fnmatch.fnmatchcase(name, pat) for pat in IGNORED):
                paths = pinned.setdefault((name, version), [])
                if path not in paths:
                    paths.append(path)
    lines += ["", "### Dependabot-ignored", "",
              "| Package | Resolved | PyPI latest | Status | Vulnerabilities | Locks |", "|---|---|---|---|---|---|"]
    newest = {name: latest(name) for name in sorted({n for n, _ in pinned})}
    for name, version in sorted(pinned):
        top = newest[name]
        if top is None:
            status = "unknown"
        else:
            status = "capped upstream" if version_key(version) < version_key(top) else "latest"
        lines.append(f"| `{name}` | {version} | {top or '?'} | {status} | "
                     f"{', '.join(sorted(found.get((name, version), ()))) or 'none'} | "
                     f"{', '.join(f'`{p}`' for p in pinned[name, version])} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--pip-audit", default="pip-audit")
    ap.add_argument("--out", default="relock-report.md")
    a = ap.parse_args(argv)
    try:
        locks = {rel: (relock.ROOT / rel).read_text(encoding="utf-8") for rel, _ in relock.discover()}
        reports = {rel: run_pip_audit(a.pip_audit, relock.ROOT / rel) for rel in locks}
        text = render(locks, reports)
    except Exception as exc:  # report only: never block the relock
        print(f"audit report failed: {exc!r}", file=sys.stderr)
        text = "## Dependency relock\n\nThe audit report could not be built, see the job log.\n"
    Path(a.out).write_text(text, encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
