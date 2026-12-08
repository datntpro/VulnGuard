#!/usr/bin/env python3
"""Recompile every hash-locked requirement file with `--upgrade`. Stdlib only.

A lock file is any tracked `*.txt` whose second line is `#    uv pip compile ...`; that command is run
again from the repository root and kept as the file header. Used by .github/workflows/relock.yml.
"""
import argparse
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PREFIX = "#    "
# Pinned on purpose with `echo sqlmap==X | uv pip compile -`: bumped by hand.
SKIP = {"scripts/tool-requirements-sqlmap.txt"}
# scripts/tool-requirements-* constrain on docker/scanners/*.txt (`-c`), so the image locks go first.
ORDER = ("docker/scanners/", "scripts/tool-requirements-")


def header_command(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        fh.readline()
        line = fh.readline().rstrip("\n")
    return line[len(PREFIX):] if line.startswith(PREFIX + "uv pip compile ") else None


def sort_key(rel):
    return next((i for i, p in enumerate(ORDER) if rel.startswith(p)), len(ORDER)), rel


def discover(root=ROOT):
    """Return [(repo-relative path, header command)] in compile order."""
    out = subprocess.run(["git", "ls-files", "-z", "*.txt"], cwd=root, check=True,
                         capture_output=True, text=True).stdout
    found = [(rel, header_command(Path(root) / rel)) for rel in out.split("\0") if rel and rel not in SKIP]
    return sorted(((rel, cmd) for rel, cmd in found if cmd), key=lambda x: sort_key(x[0]))


def build_command(rel, header, uv="uv"):
    argv = shlex.split(header)
    if "-o" not in argv or argv[argv.index("-o") + 1:][:1] != [rel]:
        raise SystemExit(f"{rel}: header command must write to itself (-o {rel})")
    return [uv, *argv[1:], "--upgrade", "--custom-compile-command", header]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--uv", default="uv")
    ap.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")
    a = ap.parse_args(argv)
    locks = discover()
    if not locks:
        raise SystemExit("no lock files found")
    for rel, header in locks:
        cmd = build_command(rel, header, a.uv)
        print(shlex.join(cmd), flush=True)
        if not a.dry_run:
            # uv echoes the whole lock to stdout; only errors are wanted in the log.
            subprocess.run(cmd, cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
