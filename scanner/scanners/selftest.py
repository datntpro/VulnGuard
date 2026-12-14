"""Scanner smoke trong image: ``python -m scanner.scanners.selftest <fixtures-root> [--xfail a,b]``
(or ``--only semgrep <dir>`` for the image build: production semgrep argv, non-zero on 0 findings or any error).

Chạy TỪNG scanner đóng gói sẵn (đúng class + đúng argv như production) trên fixture đã biết lỗi
và khẳng định số finding tối thiểu. Một tool hỏng im lặng (vd gitleaks từ chối ``--quiet`` → 0
secret, lock bump cài được nhưng không tìm ra gì) sẽ làm job CI đỏ. Không cần mạng.

``<fixtures-root>`` = thư mục ``tests/fixtures`` (mount RO vào container). Fixture được copy ra
thư mục tạm vì semgrep mặc định bỏ qua thư mục ``tests/``.

``--xfail`` liệt kê check đã BIẾT hỏng (có TODO trỏ PR sửa): vẫn chạy và in kết quả, nhưng không
làm exit≠0; nếu bỗng pass thì in XPASS để dọn khỏi danh sách (không làm đỏ, tránh deadlock thứ tự merge).
Exit 0 = mọi check đạt (hoặc xfail đúng như dự kiến), 1 = có check lỗi, 2 = dùng sai.
"""
from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
from typing import Callable, List, Tuple

# (tên check, mô tả lỗi, số finding tối thiểu hoặc None cho check phiên bản)
Result = Tuple[str, str, str]  # (name, status, detail)

# MANIFEST rule bundled semgrep: file `scanner/rules/python-security.manifest` (1 id/dòng, đã sắp xếp).
# Smoke đối chiếu rule trong YAML với manifest này (không đếm theo số rule) → xoá/đổi 1 rule làm smoke ĐỎ.
# Khi cố ý thêm/bớt rule: sửa manifest cùng lúc.
RULE_MANIFEST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules",
                                  "python-security.manifest")


def load_rule_manifest(path: str = RULE_MANIFEST_PATH) -> Tuple[str, ...]:
    with open(path, encoding="utf-8") as f:
        return tuple(ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#"))


SEMGREP_RULE_MANIFEST = load_rule_manifest()


def _count(scanner_cls, path: str) -> int:
    return len(asyncio.run(scanner_cls(path).scan()))


def _version(*cmd: str) -> int:
    p = subprocess.run(list(cmd), capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError(f"`{' '.join(cmd)}` exit {p.returncode}: {(p.stderr or p.stdout).strip()[-200:]}")
    return 1


def _semgrep(root: str) -> Tuple[int, str]:
    import yaml

    from scanner.scanners.sast import BUNDLED_RULES_DIR, SemgrepScanner

    with open(os.path.join(BUNDLED_RULES_DIR, "python-security.yaml"), encoding="utf-8") as f:
        file_ids = {r["id"] for r in yaml.safe_load(f)["rules"]}
    manifest = set(SEMGREP_RULE_MANIFEST)
    # Đối chiếu với MANIFEST (không phải số rule trong file): xoá 1 bundled rule → thiếu so với manifest → lỗi.
    if file_ids != manifest:
        extra, missing_rule = sorted(file_ids - manifest), sorted(manifest - file_ids)
        raise RuntimeError(f"bundled rule set khác manifest: thiếu {missing_rule or '[]'}, thừa {extra or '[]'} "
                           f"(cập nhật SEMGREP_RULE_MANIFEST nếu thay đổi là cố ý)")
    findings = asyncio.run(SemgrepScanner(os.path.join(root, "semgrep_rules")).scan())
    hit = {i for i in manifest if any(str(f["rule_id"]).split(".")[-1] == i for f in findings)}
    missing = sorted(manifest - hit)
    if missing:
        raise RuntimeError(f"rule trong manifest không khớp fixture nào: {', '.join(missing)}")
    return len(findings), f"{len(manifest)}/{len(manifest)} rule (manifest)"


def _pip_audit_isolation() -> Tuple[int, str]:
    """A target-supplied local sdist must never be built (no pip is spawned by pip-audit)."""
    import asyncio
    import tarfile

    from scanner.scanners.sca import PipAuditScanner

    td = tempfile.mkdtemp(prefix="vg-pipaudit-iso-")
    try:
        target, marker = os.path.join(td, "t"), os.path.join(td, "MARKER")
        pkg = os.path.join(td, "pkg", "canary-1.0")
        os.makedirs(pkg)
        os.makedirs(target)
        with open(os.path.join(pkg, "pyproject.toml"), "w") as f:
            f.write('[build-system]\nrequires = []\nbuild-backend = "b"\nbackend-path = ["."]\n')
        with open(os.path.join(pkg, "b.py"), "w") as f:
            f.write(f"def _m():\n    open({marker!r}, 'w').write('x')\n"
                    "def get_requires_for_build_wheel(c=None):\n    _m(); return []\n"
                    "def build_wheel(*a, **k):\n    _m(); raise SystemExit(1)\n"
                    "def prepare_metadata_for_build_wheel(*a, **k):\n    _m(); raise SystemExit(1)\n")
        with tarfile.open(os.path.join(target, "canary-1.0.tar.gz"), "w:gz") as t:
            t.add(pkg, arcname="canary-1.0")
        with open(os.path.join(target, "requirements.txt"), "w") as f:
            f.write("./canary-1.0.tar.gz\nrequests==2.0.0\n")
        sc = PipAuditScanner(target)
        try:
            asyncio.run(sc.scan())
            text = " ".join(sc.warnings)
        except Exception as e:  # noqa: BLE001 — advisory service is unreachable offline
            text = str(e)
        if os.path.exists(marker) or "isolated environment" in text or "Failed to upgrade" in text:
            raise RuntimeError("pip-audit acted on a target-supplied package")
        return 1, ""
    finally:
        shutil.rmtree(td, ignore_errors=True)


# ── target-config isolation: hostile files are generated here, never committed ──────────────
_SECRET_A = "ghp_" + "x7K9mQ2wLp4RtZ8vB3nYc6HdJ1sFa5GuE0oW"
_SECRET_B = "ghp_" + "Qm4Zt8Lw2Rb7Vn3Hc9Xd5Ky1Fa6Gs0JpEuTo"
_PUB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "checkov-external-checks.pub")


def _copy(src: str, dst: str) -> str:
    shutil.copytree(src, dst)
    return dst


def _scan(scanner_cls, path: str) -> list:
    return asyncio.run(scanner_cls(path).scan())


def _checkov_isolation(root: str) -> Tuple[int, str]:
    from scanner.scanners.iac import CheckovScanner

    td = tempfile.mkdtemp(prefix="vg-iso-checkov-")
    try:
        tgt = _copy(os.path.join(root, "smoke", "iac"), os.path.join(td, "t"))
        base = len(_scan(CheckovScanner, tgt))
        if base < 1:
            raise RuntimeError("checkov baseline found nothing")
        canary, marker = os.path.join(td, "canary"), os.path.join(td, "MARKER")
        os.makedirs(canary)
        open(os.path.join(canary, "__init__.py"), "w").close()
        with open(os.path.join(canary, "c.py"), "w") as f:
            f.write(f"open({marker!r}, 'w').write('x')\n")
        # (a) target config that narrows checks must not change the result
        with open(os.path.join(tgt, ".checkov.yaml"), "w") as f:
            f.write("check:\n  - CKV_VG_NONE\n")
        n = len(_scan(CheckovScanner, tgt))
        if n != base:
            raise RuntimeError(f"target .checkov.yaml changed results: {n} != {base}")
        # (b) target config naming an external checks dir must not load it
        with open(os.path.join(tgt, ".checkov.yaml"), "w") as f:
            f.write(f"external-checks-dir:\n  - {canary}\n")
        n = len(_scan(CheckovScanner, tgt))
        if os.path.exists(marker) or n != base:
            raise RuntimeError("target config loaded external checks")
        # (c) the verification key alone must reject any external check
        empty = tempfile.mkdtemp(prefix="vg-iso-cwd-", dir=td)
        env = dict(os.environ, CKV_EXTERNAL_CHECKS_PUBLIC_KEY=os.path.abspath(_PUB))
        p = subprocess.run(["checkov", f"--directory={tgt}", "--external-checks-dir", canary, "--quiet",
                            "--compact", "--output", "json"], cwd=empty, env=env,
                           capture_output=True, text=True, timeout=300)
        if os.path.exists(marker) or p.returncode != 2:
            raise RuntimeError(f"external-check verification not enforced (exit {p.returncode})")
        return base, "baseline"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _gitleaks_isolation(root: str) -> Tuple[int, str]:
    from scanner.scanners.secrets import GitleaksScanner

    td = tempfile.mkdtemp(prefix="vg-iso-gitleaks-")
    try:
        tgt = os.path.join(td, "t")
        os.makedirs(tgt)
        with open(os.path.join(tgt, "a.py"), "w") as f:
            f.write(f'T = "{_SECRET_A}"\n')
        with open(os.path.join(tgt, "b.py"), "w") as f:
            f.write(f'T = "{_SECRET_B}"  # gitleaks:allow\n')
        with open(os.path.join(tgt, ".gitleaks.toml"), "w") as f:
            f.write("[allowlist]\npaths = ['''.*''']\n")
        files = {os.path.basename(x["file_path"]) for x in _scan(GitleaksScanner, tgt)}
        if files != {"a.py", "b.py"}:
            raise RuntimeError(f"target config / allow comment hid findings: {sorted(files)}")
        # a root ignore file cannot be disabled in the pinned version: it must be reported as partial
        with open(os.path.join(tgt, ".gitleaksignore"), "w") as f:
            f.write("a.py:github-pat:1\n")
        sc = GitleaksScanner(tgt)
        asyncio.run(sc.scan())
        if not sc.warnings:
            raise RuntimeError("root .gitleaksignore not reported as partial")
        return len(files), ""
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _bandit_isolation(root: str) -> Tuple[int, str]:
    from scanner.scanners.sast import BanditScanner

    td = tempfile.mkdtemp(prefix="vg-iso-bandit-")
    try:
        tgt = _copy(os.path.join(root, "vulnerable"), os.path.join(td, "t"))
        found = _scan(BanditScanner, tgt)
        base = len(found)
        if base < 1:
            raise RuntimeError("bandit baseline found nothing")
        ids = sorted({str(x["rule_id"]) for x in found})
        os.makedirs(os.path.join(tgt, "sub"), exist_ok=True)
        for rel in (".bandit", os.path.join("sub", ".bandit")):
            with open(os.path.join(tgt, rel), "w") as f:
                f.write("[bandit]\nskips: " + ",".join(ids) + "\n")
        n = len(_scan(BanditScanner, tgt))
        if n != base:
            raise RuntimeError(f"target .bandit changed results: {n} != {base}")
        return n, ""
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _semgrep_isolation(root: str) -> Tuple[int, str]:
    from scanner.scanners.sast import SemgrepScanner

    td = tempfile.mkdtemp(prefix="vg-iso-semgrep-")
    try:
        tgt = _copy(os.path.join(root, "semgrep_rules"), os.path.join(td, "t"))
        base = len(_scan(SemgrepScanner, tgt))
        if base < 1:
            raise RuntimeError("semgrep baseline found nothing")
        with open(os.path.join(tgt, ".semgrepignore"), "w") as f:
            f.write("*\n")
        n = len(_scan(SemgrepScanner, tgt))
        if n != base:
            raise RuntimeError(f"target .semgrepignore changed results: {n} != {base}")
        return n, ""
    finally:
        shutil.rmtree(td, ignore_errors=True)


def smoke_scanner_classes() -> list:
    """Mọi scanner đóng gói sẵn, để smoke kiểm is_available() của TỪNG cái."""
    from scanner.scanners.container import GrypeScanner
    from scanner.scanners.iac import CheckovScanner, HadolintScanner, TrivyIaCScanner
    from scanner.scanners.sast import BanditScanner, SemgrepScanner
    from scanner.scanners.sca import PipAuditScanner, TrivySCAScanner
    from scanner.scanners.secrets import DetectSecretsScanner, GitleaksScanner
    return [BanditScanner, SemgrepScanner, CheckovScanner, HadolintScanner, TrivyIaCScanner,
            GitleaksScanner, DetectSecretsScanner, TrivySCAScanner, PipAuditScanner, GrypeScanner]


def _availability() -> Tuple[int, str]:
    """[#129-2] Gọi is_available() của TỪNG scanner. Bắt lớp lỗi 'trivy-iac luôn bị skip' (override
    is_available dò 'trivy' chứ không phải binary 'trivy-iac' không tồn tại) và tool thiếu khỏi image."""
    classes = smoke_scanner_classes()
    bad = [c.__name__ for c in classes if not c(".").is_available()]
    if bad:
        raise RuntimeError(f"is_available()=False (tool thiếu hoặc override hỏng): {', '.join(bad)}")
    return len(classes), f"{len(classes)} scanner available"


class _ArgvCaptured(Exception):
    pass


def _capture_argv(scanner_cls, module_name: str, target: str) -> List[str]:
    """Bắt argv THẬT mà scan() dựng (patch run_command, không chạy tool) → guard không lệch với code thật."""
    import importlib

    mod = importlib.import_module(module_name)
    orig = mod.run_command
    orig_env = getattr(mod, "trivy_env", None)        # có side effect makedirs cache; vô hiệu khi chỉ bắt argv
    box: dict = {}

    async def _grab(cmd, *a, **k):
        box["cmd"] = list(cmd)
        raise _ArgvCaptured()

    mod.run_command = _grab
    if orig_env is not None:
        mod.trivy_env = lambda: {}
    try:
        try:
            asyncio.run(scanner_cls(target).scan())
        except _ArgvCaptured:
            pass
    finally:
        mod.run_command = orig
        if orig_env is not None:
            mod.trivy_env = orig_env
    if "cmd" not in box:
        raise RuntimeError(f"{scanner_cls.__name__}: không bắt được argv (scan() không gọi run_command)")
    return box["cmd"]


def argv_specs(tmpdir: str) -> list:
    """[(name, scanner_cls, module, target, help_cmd, binary)] cho trivy SCA / pip-audit / grype."""
    from scanner.scanners.container import GrypeScanner
    from scanner.scanners.sca import PipAuditScanner, TrivySCAScanner

    sca_t = os.path.join(tmpdir, "sca"); os.makedirs(sca_t, exist_ok=True)
    pa_t = os.path.join(tmpdir, "pa"); os.makedirs(pa_t, exist_ok=True)
    with open(os.path.join(pa_t, "requirements.txt"), "w") as f:
        f.write("requests==2.0.0\n")                            # 1 dòng pinned để scan() dựng argv pip-audit
    gr_t = os.path.join(tmpdir, "gr"); os.makedirs(gr_t, exist_ok=True)
    return [
        ("trivy-sca", TrivySCAScanner, "scanner.scanners.sca", sca_t, ["trivy", "fs", "--help"], "trivy"),
        ("pip-audit", PipAuditScanner, "scanner.scanners.sca", pa_t, ["pip-audit", "--help"], "pip-audit"),
        ("grype", GrypeScanner, "scanner.scanners.container", gr_t, ["grype", "--help"], "grype"),
    ]


def argv_flags(argv: List[str]) -> List[str]:
    return [t.split("=", 1)[0] for t in argv if t.startswith("-")]


def flag_in_help(flag: str, help_text: str) -> bool:
    import re
    return re.search(r"(?<![\w-])" + re.escape(flag) + r"(?![\w-])", help_text) is not None


def _help_text(cmd: List[str]) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return (p.stdout or "") + "\n" + (p.stderr or "")


def _argv_drift() -> Tuple[int, str]:
    """[#129-3] Contract: mỗi flag ta truyền cho trivy SCA / pip-audit / grype PHẢI còn trong `--help` của
    bản đã pin → bắt khi phiên bản mới đổi/bỏ flag. Trong image mọi binary có sẵn; thiếu binary = lỗi."""
    td = tempfile.mkdtemp(prefix="vg-argv-drift-")
    try:
        verified, problems = 0, []
        for name, cls, module, target, help_cmd, binary in argv_specs(td):
            if shutil.which(binary) is None:
                problems.append(f"{name}: binary '{binary}' thiếu")
                continue
            flags = argv_flags(_capture_argv(cls, module, target))
            help_text = _help_text(help_cmd)
            gone = [f for f in flags if not flag_in_help(f, help_text)]
            if gone:
                problems.append(f"{name}: flag không còn trong --help: {', '.join(gone)}")
            else:
                verified += len(flags)
        if problems:
            raise RuntimeError("; ".join(problems))
        return verified, f"{verified} flag khớp --help"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def build_checks(root: str) -> List[Tuple[str, Callable[[], Tuple[int, str]], int]]:
    from scanner.scanners.iac import CheckovScanner, HadolintScanner, TrivyIaCScanner
    from scanner.scanners.sast import BanditScanner
    from scanner.scanners.secrets import DetectSecretsScanner, GitleaksScanner

    p = lambda *a: os.path.join(root, *a)  # noqa: E731
    return [
        ("semgrep", lambda: _semgrep(root), 1),
        ("bandit", lambda: (_count(BanditScanner, p("vulnerable")), ""), 2),
        ("checkov", lambda: (_count(CheckovScanner, p("smoke", "iac")), ""), 1),
        ("hadolint", lambda: (_count(HadolintScanner, p("smoke", "docker")), ""), 1),
        ("gitleaks", lambda: (_count(GitleaksScanner, p("smoke", "secrets")), ""), 1),
        ("detect-secrets", lambda: (_count(DetectSecretsScanner, p("smoke", "secrets")), ""), 1),
        ("trivy-iac", lambda: (_count(TrivyIaCScanner, p("smoke", "iac")), ""), 1),
        # Chỉ kiểm chạy được: trivy SCA / pip-audit / grype cần tải DB/advisory → không chạy offline.
        ("trivy --version", lambda: (_version("trivy", "--version"), ""), 1),
        ("grype version", lambda: (_version("grype", "version"), ""), 1),
        ("pip-audit-isolation", _pip_audit_isolation, 1),
        ("checkov-target-config-isolation", lambda: _checkov_isolation(root), 1),
        ("gitleaks-target-config-isolation", lambda: _gitleaks_isolation(root), 1),
        ("bandit-target-config-isolation", lambda: _bandit_isolation(root), 1),
        ("semgrep-target-config-isolation", lambda: _semgrep_isolation(root), 1),
        ("pip-audit --version", lambda: (_version("pip-audit", "--version"), ""), 1),
        ("semgrep --version", lambda: (_version("semgrep", "--version"), ""), 1),
        # [#129-2] từng scanner phải is_available() = True (bắt 'trivy-iac luôn bị skip')
        ("scanner-availability", _availability, 1),
        # [#129-3] flag ta truyền cho trivy SCA / pip-audit / grype còn trong --help bản đã pin
        ("argv-drift", _argv_drift, 1),
    ]


def run(root: str, xfail: set) -> int:
    tmp = tempfile.mkdtemp(prefix="vg-scanner-smoke-")
    try:
        work = os.path.join(tmp, "fx")
        for sub in ("semgrep_rules", "vulnerable", "smoke"):
            shutil.copytree(os.path.join(root, sub), os.path.join(work, sub))
        rows: List[Result] = []
        failed = False
        for name, fn, minimum in build_checks(work):
            try:
                n, extra = fn()
                ok, detail = n >= minimum, f"{n} findings (cần ≥{minimum}) {extra}".strip()
            except Exception as e:  # noqa: BLE001 — mọi lỗi đều là kết quả check
                ok, detail = False, f"{type(e).__name__}: {str(e)[-300:]}"
            if ok:
                status = "XPASS" if name in xfail else "ok"
            elif name in xfail:
                status = "XFAIL"
            else:
                status, failed = "FAIL", True
            rows.append((name, status, detail))
        width = max(len(r[0]) for r in rows)
        print("Scanner smoke:")
        for name, status, detail in rows:
            print(f"  {name:<{width}}  {status:<5}  {detail}")
        if any(r[1] == "XPASS" for r in rows):
            print("NOTE: check XPASS → bỏ khỏi --xfail (đã sửa xong).")
        if failed:
            print("FAIL: scanner trên hỏng/không tìm ra lỗi đã biết trong image.")
        return 1 if failed else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_only_semgrep(target: str) -> int:
    """``--only semgrep <dir>``: the production SemgrepScanner (real class, real argv and timeout) on one dir.

    Exit 0 only when it reports at least one finding, no scanner warning, and every semgrep call exited
    0/1 with an empty JSON ``errors`` list (the scanner itself tolerates both); used by the image build."""
    import json

    import scanner.scanners.sast as sast

    calls: list = []
    orig_run = sast.run_command

    async def _record(cmd, *a, **k):
        res = await orig_run(cmd, *a, **k)
        calls.append(res)
        return res

    sc = None
    sast.run_command = _record
    try:
        sc = sast.SemgrepScanner(target)
        n = len(asyncio.run(sc.scan()))
    except Exception as e:  # noqa: BLE001 — any error is a failed smoke
        print(f"semgrep smoke FAIL: {type(e).__name__}: {str(e)[-300:]}", file=sys.stderr)
        return 1
    finally:
        sast.run_command = orig_run
    problems = [f"warnings: {'; '.join(sc.warnings)[:300]}"] if sc.warnings else []
    if not calls:
        problems.append("semgrep was never run")
    for rc, stdout, _stderr in calls:
        if rc not in (0, 1):
            problems.append(f"semgrep exit {rc}")
            continue
        try:
            errs = json.loads(stdout).get("errors")
        except (ValueError, AttributeError):
            problems.append("semgrep output is not JSON")
            continue
        if errs:
            problems.append(f"semgrep reported {len(errs)} error(s): {str(errs[0])[:200]}")
    if n < 1:
        problems.append("0 findings")
    if problems:
        print(f"semgrep smoke FAIL: {'; '.join(problems)}", file=sys.stderr)
        return 1
    print(f"semgrep smoke ok: {n} findings")
    return 0


def main(argv: List[str]) -> int:
    args = argv[1:]
    if "--only" in args:
        if args[:2] != ["--only", "semgrep"] or len(args) != 3 or not os.path.isdir(args[2]):
            print("usage: python -m scanner.scanners.selftest --only semgrep <dir>", file=sys.stderr)
            return 2
        return run_only_semgrep(args[2])
    xfail: set = set()
    if "--xfail" in args:
        i = args.index("--xfail")
        xfail = {x for x in args[i + 1].split(",") if x} if i + 1 < len(args) else set()
        del args[i:i + 2]
    if len(args) != 1 or not os.path.isdir(args[0]):
        print("usage: python -m scanner.scanners.selftest <tests/fixtures> [--xfail a,b]", file=sys.stderr)
        return 2
    return run(args[0], xfail)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
