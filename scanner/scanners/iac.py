"""
IaC Scanners:
- Checkov: Terraform, K8s, Dockerfile, Ansible, CloudFormation, ARM
- TFSec: Terraform deep-dive
- Trivy IaC: Terraform, K8s manifests

Kustomize (#198): checkov's kustomize framework does not read ``kustomization.yaml`` itself; it needs the
external ``kustomize`` binary to render overlays, and a render may fetch remote bases (network from a scanned
target's config). The image ships no such binary, so the framework is skipped (``--skip-framework kustomize``),
plain manifests are still scanned as Kubernetes, and the scan is reported as partial. Shipping a pinned binary
was considered and not done (owner default). See docs/wiki/Troubleshooting.md.
"""
import asyncio
import json
import logging
import os
import re
import shutil
import tempfile
import time
from typing import List, Dict, Any, Tuple

import yaml

from scanner.scanners.sca import _trivy_err, trivy_env
from scanner.scanners.base import (find_files, ScannerRunError, BaseScanner, run_command, normalize_severity,
                                   make_fingerprint, classify_failed_run, _setting,
                                   via_symlink, outside_link_warning)

logger = logging.getLogger(__name__)

_CFG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config")


def _checkov_crash_name(stderr: str) -> str:
    """Return a short exception name when stderr holds a Python traceback, else ''."""
    if "Traceback (most recent call last)" not in (stderr or ""):
        return ""
    lines = [ln.strip() for ln in stderr.splitlines() if ln.strip()]
    last = lines[-1] if lines else "unknown"
    return last.split(":", 1)[0][:200] or "unknown"


# checkov omits a framework with zero check records from its output, so a framework is only expected
# when the target holds input that is certain to produce records. Deliberately narrow: no false partial.
_TF_CHECKED_RESOURCE = re.compile(
    r'^[ \t]*resource[ \t]+"aws_(?:s3_bucket|security_group|db_instance|ebs_volume|instance)"[ \t]+"', re.M)
_DOCKER_FROM = re.compile(r"^[ \t]*FROM[ \t]+\S", re.M | re.I)
_K8S_POD_PATH = {
    "Pod": ("spec",),
    "Deployment": ("spec", "template", "spec"),
    "StatefulSet": ("spec", "template", "spec"),
    "DaemonSet": ("spec", "template", "spec"),
    "Job": ("spec", "template", "spec"),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
}
_PROBE_MAX_BYTES = 256 * 1024
# Bounds for the whole probe (all frameworks together), on top of the per-file and file-count caps.
_PROBE_TOTAL_BYTES = 8 * 1024 * 1024
_PROBE_MAX_S = 10

# Inputs that scale the checkov time budget.
_IAC_FILE_PATTERNS = ("*.tf", "*.yaml", "*.yml", "*.json", "Dockerfile*")
_IAC_COUNT_CAP = 5000
_KUSTOMIZE_FILES = ("kustomization.yaml", "kustomization.yml", "Kustomization")

_clock = time.monotonic


def _is_k8s_workload(text: str) -> bool:
    if "{{" in text or "apiVersion" not in text:
        return False
    try:
        docs = list(yaml.safe_load_all(text))
    except Exception:  # noqa: BLE001 - untrusted input; unparseable means "no expectation"
        return False
    # One malformed document makes checkov treat the file differently, so require all to be mappings.
    if not all(isinstance(d, dict) for d in docs):
        return False
    for doc in docs:
        kind, meta = doc.get("kind"), doc.get("metadata")
        if not (isinstance(kind, str) and kind in _K8S_POD_PATH and "apiVersion" in doc
                and isinstance(meta, dict) and meta.get("name")):
            continue
        node = doc
        for key in _K8S_POD_PATH[kind]:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict) and node.get("containers"):
            return True
    return False


# (framework, filename patterns, file cap, content probe); cheap probes first, YAML parsing last.
_FRAMEWORK_PROBES = (
    ("terraform", ("*.tf",), 200,
     lambda t: bool(_TF_CHECKED_RESOURCE.search(re.sub(r"/\*.*?\*/", "", t, flags=re.S)))),
    ("dockerfile", ("Dockerfile",), 200, lambda t: bool(_DOCKER_FROM.search(t))),
    ("kubernetes", ("*.yaml", "*.yml"), 100, _is_k8s_workload),
)


def _expected_frameworks(root: str) -> set:
    """Frameworks that must show up in checkov's output for this target. Blocking.

    Stops once the byte or time budget is spent; what was not probed is not expected. The time budget
    is checked between files, so the last parse can run past it by a few seconds."""
    expected = set()
    deadline = time.monotonic() + _PROBE_MAX_S
    bytes_left = _PROBE_TOTAL_BYTES
    for framework, patterns, max_files, probe in _FRAMEWORK_PROBES:
        files, _ = find_files(root, patterns, max_files)
        for path in files:
            # checkov ignores hidden files and directories.
            if any(part.startswith(".") for part in os.path.relpath(path, root).split(os.sep)):
                continue
            try:
                if not os.path.isfile(path):
                    continue
                size = os.path.getsize(path)
                if size > _PROBE_MAX_BYTES:
                    continue
                if size > bytes_left or time.monotonic() >= deadline:
                    logger.debug("checkov: framework probe stopped early at its byte/time budget")
                    return expected
                bytes_left -= size
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except (OSError, UnicodeDecodeError):
                continue
            if probe(text):
                expected.add(framework)
                break
    return expected


def _checkov_inputs(root: str) -> Tuple[int, int, bool]:
    """(terraform files, IaC files, kustomization present). Counts are capped. Blocking."""
    n_tf = len(find_files(root, ("*.tf",), _IAC_COUNT_CAP)[0])
    n_iac = max(len(find_files(root, _IAC_FILE_PATTERNS, _IAC_COUNT_CAP)[0]), n_tf)
    return n_tf, n_iac, bool(find_files(root, _KUSTOMIZE_FILES, 1)[0])


def _checkov_budget(n_iac: int) -> Tuple[int, int, int]:
    """(total, floor, upper) seconds for the checkov invocations of one scan.

    total = base + per_file * n_iac within [base, upper]. upper is iac_timeout_max_s, and 60 s under
    the per-scanner budget so checkov times out before the orchestrator cancels the scanner. floor is
    what each of two passes is guaranteed: the base (one pass never gets less than a whole scan's
    base). When upper cannot hold two bases (upper // 2 < base; with the default base,
    scanner_tool_budget_s < 660 or iac_timeout_max_s < 600) the scan is not split: one combined
    invocation, terraform included, gets total (so at least the base, or upper if that is lower)."""
    base = float(_setting("iac_timeout_s", 300))
    per_file = float(_setting("iac_timeout_per_file_s", 0.5))
    upper = max(2, int(min(float(_setting("iac_timeout_max_s", 1080)),
                           float(_setting("scanner_tool_budget_s", 1200)) - 60)))
    total = max(1, int(min(max(base + per_file * n_iac, base), upper)))
    floor = max(1, int(min(base, upper // 2)))
    return total, floor, upper


def _two_passes_fit(upper: int) -> bool:
    """Whether upper holds two passes of at least the base each."""
    return upper // 2 >= float(_setting("iac_timeout_s", 300))


def _first_pass_timeout(total: int, floor: int, upper: int) -> int:
    """The non-terraform pass may use the whole total, as long as terraform's floor still fits."""
    return max(1, min(total, upper - floor))


def _terraform_pass_timeout(total: int, floor: int, upper: int, elapsed: float) -> int:
    """What the first pass left of the total, at least the floor, never past upper."""
    return max(1, int(min(max(total - elapsed, floor), upper - elapsed)))


class CheckovScanner(BaseScanner):
    """Checkov — comprehensive IaC scanner."""
    scan_type = "IAC"
    tool_name = "checkov"

    async def _run_pass(self, framework_args: List[str], timeout: int):
        """One checkov invocation. Returns the list of report dicts, or "missing" / "timeout"."""
        with tempfile.TemporaryDirectory(prefix="vg-checkov-") as td:
            cmd = [
                "checkov",
                f"--directory={os.path.abspath(self.scan_path)}",
                "--output", "json",
                "--quiet",
                "--compact",
                "--skip-check", "CKV_DOCKER_2,CKV_DOCKER_3",  # Skip quá nhiều false positive
                # Kustomize overlays are not rendered: that needs an external binary which may
                # fetch remote bases. Plain manifests are still scanned as kubernetes.
                "--skip-framework", "kustomize",
                *framework_args,
            ]
            rc, stdout, stderr = await run_command(cmd, cwd=td, timeout=timeout, env={
                "CKV_EXTERNAL_CHECKS_PUBLIC_KEY": os.path.abspath(
                    os.path.join(_CFG_DIR, "checkov-external-checks.pub")),
                # Run framework runners sequentially: with fork workers (Linux default) a runner
                # that dies silently drops its findings while the run still exits normally.
                "CHECKOV_PARALLELIZATION_TYPE": "none",
            })

        kind = classify_failed_run(rc, stderr)
        if kind in ("missing", "timeout"):
            return kind
        if kind == "limit":
            raise ScannerRunError(f"checkov {kind}: {stderr[-300:]}")
        # checkov: exit 0 = sạch, 1 = có failed checks; mọi mã khác = tool hỏng.
        if rc not in (0, 1):
            raise ScannerRunError(f"checkov thất bại (exit {rc}): {stderr[-500:]}")

        if not stdout.strip():
            # Checkov với --output json LUÔN in một tài liệu JSON, kể cả khi sạch
            # (failed_checks: []). stdout rỗng — kể cả exit 0 — nghĩa là lượt quét
            # KHÔNG hoàn tất: ví dụ asteval ném BaseException khi render biến
            # terraform không tin cậy và giết tiến trình checkov (vẫn có thể thoát 0
            # sau khi run_command diệt process group). KHÔNG BAO GIỜ coi đây là
            # "sạch, 0 finding" — phải báo lỗi lượt quét. Xem #121.
            raise ScannerRunError(
                f"checkov không in output (exit {rc}) — coi là quét lỗi, "
                f"không phải sạch: {stderr[-500:]}")

        # A framework runner that crashed while others printed JSON must not read as fully OK (#121).
        crash = _checkov_crash_name(stderr)
        if crash:
            self.warnings.append(f"checkov: framework crashed: {crash}")

        # Checkov có thể in tiền tố/nhiều JSON objects
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            start = stdout.find("{")
            try:
                data = json.loads(stdout[start:]) if start >= 0 else None
            except json.JSONDecodeError:
                data = None
            if data is None:
                raise ScannerRunError(
                    f"checkov output không phải JSON (exit {rc}): {stderr[-500:]}") from None

        # Checkov có thể trả về dict hoặc list
        return data if isinstance(data, list) else [data]

    async def scan(self) -> List[Dict[str, Any]]:
        findings = []
        # Invariant: target files never configure the tool. The tool reads default config files
        # relative to the scanned directory (matched on the exact `--directory=` token) and cwd, so
        # pass the directory as ONE token and run from an empty private cwd.
        # keep: see test_checkov_ignores_target_config
        if any(os.path.lexists(os.path.join(self.scan_path, n)) for n in (".checkov.yaml", ".checkov.yml")):
            logger.info("checkov: target config file present and ignored")

        n_tf, n_iac, has_kustomize = await asyncio.to_thread(_checkov_inputs, self.scan_path)
        total, floor, upper = _checkov_budget(n_iac)
        # With terraform files, scan them in their own invocation so that one slow half does not
        # discard the findings of the other. Without, or when the budget is too small to give each
        # half the base, one invocation covers everything.
        # Terraform runs last so that it inherits the time the other pass did not use.
        split = bool(n_tf) and _two_passes_fit(upper)
        if split:
            passes = [("other", ["--skip-framework", "terraform"]),
                      ("terraform", ["--framework", "terraform"])]
        else:
            passes = [("other", [])]

        results_list: list = []
        timed_out: dict = {}
        started = _clock()
        for label, framework_args in passes:
            if label == "terraform":
                timeout = _terraform_pass_timeout(total, floor, upper, _clock() - started)
            else:
                timeout = _first_pass_timeout(total, floor, upper) if split else total
            outcome = await self._run_pass(framework_args, timeout)
            if outcome == "missing":
                if label != passes[0][0]:
                    raise ScannerRunError("checkov disappeared between passes")
                logger.info("checkov chưa cài — bỏ qua")
                return []
            if outcome == "timeout":
                timed_out[label] = timeout
                continue
            results_list += outcome

        if len(timed_out) == len(passes):
            raise ScannerRunError("checkov timeout: " + ", ".join(
                f"{label} pass after {t}s" for label, t in timed_out.items()))
        for label, t in timed_out.items():
            self.warnings.append(
                f"checkov: {label} pass timed out after {t}s; findings from the other pass kept")
        if has_kustomize:
            self.warnings.append(
                "checkov: kustomize overlays are not rendered; manifests were scanned as plain Kubernetes")

        reported = {r.get("check_type") for r in results_list
                    if isinstance(r, dict) and isinstance(r.get("check_type"), str)}
        expected = await asyncio.to_thread(_expected_frameworks, self.scan_path)
        # A timed-out pass already has its own warning; don't expect its frameworks as well.
        if "terraform" in timed_out:
            expected -= {"terraform"}
        if "other" in timed_out:
            expected &= {"terraform"}
        missing = sorted(expected - reported)
        if missing:
            self.warnings.append(f"checkov: no results for expected framework(s): {', '.join(missing)}")

        linked = []
        for results in results_list:
            if not isinstance(results, dict):
                continue

            summary = results.get("summary")
            perr = (summary if isinstance(summary, dict) else results).get("parsing_errors", 0)
            if isinstance(perr, int) and not isinstance(perr, bool) and perr > 0:
                self.warnings.append(f"checkov: {perr} file(s) could not be parsed")

            failed_checks = results.get("results", {}).get("failed_checks", [])

            for check in failed_checks:
                check_id = check.get("check_id", "")
                check_type = check.get("check_type", "terraform")
                file_path = check.get("repo_file_path", check.get("file_path", ""))
                # checkov reads symlinked files: drop what they gave
                on_disk = check.get("file_abs_path") or os.path.join(
                    self.scan_path, str(check.get("file_path", "")).lstrip("/"))
                if via_symlink(on_disk, self.scan_path):
                    linked.append(on_disk)
                    continue
                line_range = check.get("file_line_range", [0, 0])
                resource = check.get("resource", "")

                severity = "MEDIUM"  # Checkov default
                # Một số checks được classify là HIGH/CRITICAL
                if any(kw in check_id for kw in ["SECRET", "CRED", "PRIV", "ENCRYPT"]):
                    severity = "HIGH"
                if any(kw in check_id for kw in ["CKV_AWS_57", "CKV_AWS_18", "CKV_K8S_8"]):
                    severity = "CRITICAL"

                title = check.get("check_id", "") + ": " + check.get("check_type", "")
                check_result_detail = check.get("check_result", {})

                findings.append({
                    "tool": "checkov",
                    "scan_type": "IAC",
                    "rule_id": check_id,
                    "title": f"[{check_type.upper()}] {check_id}",
                    "description": check.get("check_result", {}).get("result", ""),
                    "severity": severity,
                    "file_path": file_path.replace(self.scan_path, "").lstrip("/"),
                    "line_start": line_range[0] if line_range else 0,
                    "line_end": line_range[1] if len(line_range) > 1 else line_range[0] if line_range else 0,
                    "fingerprint": make_fingerprint("checkov", check_id, file_path, line_range[0] if line_range else 0, resource),
                    "raw": check,
                })

        if warning := outside_link_warning("checkov", linked, self.scan_path):
            self.warnings.append(warning)

        return findings


class TrivyIaCScanner(BaseScanner):
    """Trivy IaC scan — Terraform, K8s manifests."""
    scan_type = "IAC"
    tool_name = "trivy-iac"

    def is_available(self) -> bool:
        # No binary named "trivy-iac": it is `trivy fs --scanners misconfig`.
        return shutil.which("trivy") is not None

    async def scan(self) -> List[Dict[str, Any]]:
        findings = []
        cmd = [
            "trivy", "fs",
            "--format", "json",
            "--scanners", "misconfig",
            "--severity", "CRITICAL,HIGH,MEDIUM,LOW",
            "--quiet",
            self.scan_path,
        ]

        rc, stdout, stderr = await run_command(cmd, timeout=300, env=trivy_env())

        kind = classify_failed_run(rc, stderr)
        if kind == "missing":
            logger.info("trivy chưa cài — bỏ qua IaC")
            return []
        if kind in ("timeout", "limit"):
            raise ScannerRunError(f"trivy-iac {kind}: {stderr[-300:]}")
        if rc != 0:
            raise ScannerRunError(_trivy_err(stderr, rc))
        if not stdout.strip():
            return []
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            raise ScannerRunError(f"trivy-iac output không phải JSON: {stderr[-500:]}") from None
        if not isinstance(data, dict):
            raise ScannerRunError("trivy-iac output không phải object JSON")

        for result in data.get("Results", []):
            target = result.get("Target", "")
            result_type = result.get("Type", "")

            for misconfig in result.get("Misconfigurations", []) or []:
                check_id = misconfig.get("ID", "")
                title = misconfig.get("Title", "")
                description = misconfig.get("Description", "")
                severity = normalize_severity(misconfig.get("Severity", "LOW"))
                resolution = misconfig.get("Resolution", "")

                findings.append({
                    "tool": "trivy-iac",
                    "scan_type": "IAC",
                    "rule_id": check_id,
                    "title": f"[{result_type}] {title}",
                    "description": f"{description}\n\nResolution: {resolution}",
                    "severity": severity,
                    "file_path": target.replace(self.scan_path, "").lstrip("/"),
                    "line_start": misconfig.get("CauseMetadata", {}).get("StartLine", 0),
                    "line_end": misconfig.get("CauseMetadata", {}).get("EndLine", 0),
                    "fingerprint": make_fingerprint("trivy-iac", check_id, target, 0, title),
                    "raw": misconfig,
                })

        return findings


class HadolintScanner(BaseScanner):
    """Hadolint — Dockerfile linter."""
    scan_type = "IAC"
    tool_name = "hadolint"

    async def scan(self) -> List[Dict[str, Any]]:
        findings = []
        dockerfiles, truncated = await asyncio.to_thread(
            find_files, self.scan_path, ("Dockerfile*", "dockerfile*"), 200)
        if truncated:
            self.warnings.append("hadolint: more than 200 Dockerfiles; only the first 200 were checked")

        errors: list = []
        for dockerfile in dockerfiles:
            cmd = ["hadolint", "--format", "json", dockerfile]
            rc, stdout, stderr = await run_command(cmd, timeout=30)

            kind = classify_failed_run(rc, stderr)
            if kind == "missing":
                logger.info("hadolint chưa cài — bỏ qua")
                return []
            if kind in ("timeout", "limit"):
                errors.append(f"{dockerfile}: {kind}")
                continue
            # hadolint: exit 0 = sạch, 1 = có findings; khác = hỏng.
            if rc not in (0, 1):
                errors.append(f"{dockerfile}: exit {rc}: {stderr[-200:]}")
                continue
            if not stdout.strip():
                if rc != 0:
                    errors.append(f"{dockerfile}: không có output (exit {rc})")
                continue

            try:
                issues = json.loads(stdout)
            except json.JSONDecodeError:
                errors.append(f"{dockerfile}: output không phải JSON")
                continue
            if not isinstance(issues, list):
                errors.append(f"{dockerfile}: output không phải list")
                continue

            for issue in issues:
                code = issue.get("code", "")
                level = issue.get("level", "warning")
                line = issue.get("line", 0)
                message = issue.get("message", "")

                findings.append({
                    "tool": "hadolint",
                    "scan_type": "IAC",
                    "rule_id": code,
                    "title": f"[Dockerfile] {code}: {message[:80]}",
                    "description": message,
                    "severity": "HIGH" if level == "error" else "MEDIUM" if level == "warning" else "LOW",
                    "file_path": dockerfile.replace(self.scan_path, "").lstrip("/"),
                    "line_start": line,
                    "fingerprint": make_fingerprint("hadolint", code, dockerfile, line, message[:50]),
                    "raw": issue,
                })

        # Một vài file hỏng vẫn giữ findings của file còn lại; hỏng TẤT CẢ → báo lỗi.
        if errors and len(errors) == len(dockerfiles):
            raise ScannerRunError("hadolint thất bại: " + "; ".join(errors[:3]))
        if errors:
            logger.warning("hadolint lỗi một phần: %s", "; ".join(errors[:3]))
            self.warnings.append(f"hadolint lỗi {len(errors)}/{len(dockerfiles)} file: " + "; ".join(errors[:3]))
        return findings
