"""
Secret Detection Scanners:
- Gitleaks: Git history + filesystem (binary, fast)
- DetectSecretsScanner: dùng Python API trực tiếp (bypass CLI filter bug)
"""
import asyncio
import json
import logging
import os
import re
import shutil
import tempfile
from typing import List, Dict, Any

from scanner.scanners.base import (ScannerRunError, BaseScanner, run_command, make_fingerprint,
                                   classify_failed_run, count_files_over)

logger = logging.getLogger(__name__)

_CFG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config")

# gitleaks 8.18.4 (detect/directory.go) skips a file when size // 1_000_000 > this value, without
# reporting it. _GITLEAKS_MAX_SCANNED_BYTES is the largest size it still reads.
_GITLEAKS_MAX_TARGET_MB = 25
_GITLEAKS_MAX_SCANNED_BYTES = (_GITLEAKS_MAX_TARGET_MB + 1) * 1_000_000 - 1
_PRECHECK_MAX_ENTRIES = 200_000

# 1.3: giảm false positive cho secret
_TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|__mocks__|fixtures?|mocks?|examples?|sample[s]?|e2e|spec)(/|$)"
    r"|\.(test|spec|example|sample|mock)\.|(^|/)\.env\.(example|sample|template)$", re.I)
# Giá trị công khai / placeholder → không phải secret thật
_PUBLIC_VALUE_RE = re.compile(
    r"\.apps\.googleusercontent\.com|change[_-]?me|placeholder|dummy|example|your[_-]|xxx+|"
    r"<[^>]+>|\$\{[^}]+\}|000000|test[_-]?(key|token|secret)", re.I)
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _reduce_secret_fp(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Hạ mức các finding nhiều khả năng là false positive (file test/fixture, giá trị công khai)."""
    for f in findings:
        path = f.get("file_path", "") or ""
        blob = (f.get("code_snippet", "") or "") + " " + (f.get("description", "") or "")
        note = None
        new_sev = f.get("severity", "HIGH")
        if _PUBLIC_VALUE_RE.search(blob):
            new_sev, note = "INFO", "Giá trị công khai/placeholder — nhiều khả năng không phải secret thật"
        elif _TEST_PATH_RE.search("/" + path):
            # Trong file test/fixture: hạ xuống LOW (secret thật trong test vẫn cần xem)
            if _SEV_RANK.get(new_sev, 3) > 1:
                new_sev, note = "LOW", "Nằm trong file test/fixture/example — rủi ro thường thấp"
        if note:
            f["severity"] = new_sev
            f["description"] = (f.get("description", "") or "") + f"\n[Giảm FP] {note}."
    return findings


class GitleaksScanner(BaseScanner):
    """Gitleaks — Scan hardcoded secrets, API keys, credentials."""
    scan_type = "SECRETS"
    tool_name = "gitleaks"

    async def scan(self) -> List[Dict[str, Any]]:
        findings = []

        # Count the files gitleaks will skip; reported below only if the tool itself ran.
        too_big, truncated = await asyncio.to_thread(
            count_files_over, self.scan_path, _GITLEAKS_MAX_SCANNED_BYTES, _PRECHECK_MAX_ENTRIES)

        # F3: report file RIÊNG cho mỗi lần quét — tránh các scan song song/liên tiếp
        # ghi đè & đọc lẫn kết quả của nhau (trước đây dùng chung /tmp/gitleaks-report.json).
        fd, report_path = tempfile.mkstemp(prefix="gitleaks-", suffix=".json")
        os.close(fd)
        results = []
        # Invariant: target files never configure the tool (owned config, empty ignore dir/cwd,
        # inline allow comments disabled). The tool always reads <source>/.gitleaksignore; that
        # case cannot be switched off, so it is reported as partial below.
        if os.path.lexists(os.path.join(self.scan_path, ".gitleaksignore")):
            self.warnings.append("target .gitleaksignore present; gitleaks 8.18.4 always applies it, "
                                 "so some findings may be hidden")
        td = tempfile.mkdtemp(prefix="vg-gitleaks-")
        cmd = [
            "gitleaks",
            "detect",
            "--source", os.path.abspath(self.scan_path),
            "--config", os.path.abspath(os.path.join(_CFG_DIR, "gitleaks.toml")),
            "--gitleaks-ignore-path", td,
            "--ignore-gitleaks-allow",
            "--max-target-megabytes", str(_GITLEAKS_MAX_TARGET_MB),
            "--report-format", "json",
            "--report-path", report_path,
            "--no-git",
            "--exit-code=0",   # Không fail khi tìm thấy secret (Gitleaks v8)
            "--redact",        # Che giá trị secret trong output
            "--log-level", "error",   # gitleaks 8.18.4 (pinned) rejects --quiet (exit 126)
        ]

        try:
            rc, stdout, stderr = await run_command(cmd, cwd=td, timeout=120)

            kind = classify_failed_run(rc, stderr)
            if kind == "missing":
                logger.info("gitleaks chưa cài — bỏ qua")
                return []
            if kind in ("timeout", "limit"):
                raise ScannerRunError(f"gitleaks {kind}: {stderr[-300:]}")
            # --exit-code=0: rc != 0 nghĩa là gitleaks hỏng (không phải "có secret").
            if rc != 0:
                raise ScannerRunError(f"gitleaks thất bại (exit {rc}): {stderr[-500:]}")

            if too_big:   # count only, never file names
                self.warnings.append(
                    f"gitleaks: {too_big} file(s) over {_GITLEAKS_MAX_TARGET_MB} MB were not scanned")
            if truncated:
                self.warnings.append(
                    "gitleaks: size pre-check stopped early; large files may have been skipped")

            # Report file: không tồn tại hoặc rỗng khi rc=0 = không có finding;
            # có nội dung mà không parse được = hỏng.
            if os.path.exists(report_path):
                with open(report_path, "r") as f:
                    content = f.read().strip()
                if content and content != "null":
                    try:
                        results = json.loads(content)
                    except json.JSONDecodeError:
                        raise ScannerRunError(
                            f"gitleaks report không phải JSON: {stderr[-300:]}") from None
                    if not isinstance(results, list):
                        raise ScannerRunError("gitleaks report không phải list JSON")
        finally:
            shutil.rmtree(td, ignore_errors=True)
            try:
                os.unlink(report_path)
            except OSError:
                pass

        for result in (results or []):
            rule_id = result.get("RuleID", "")
            description = result.get("Description", "")
            file_path = result.get("File", "")
            line = result.get("StartLine", 0)
            match = result.get("Match", "")
            commit = result.get("Commit", "")

            findings.append({
                "tool": "gitleaks",
                "scan_type": "SECRETS",
                "rule_id": rule_id,
                "title": f"[Secret] {description or rule_id}",
                "description": (
                    f"Phát hiện secret/credential trong file.\n"
                    f"Rule: {rule_id}\n"
                    f"Match: {match[:100] if match else 'N/A'}\n"
                    f"Commit: {commit[:12] if commit else 'filesystem'}"
                ),
                "severity": "CRITICAL",
                "file_path": file_path.replace(self.scan_path, "").lstrip("/"),
                "line_start": line,
                "code_snippet": match[:200] if match else "",
                "fingerprint": make_fingerprint("gitleaks", rule_id, file_path, line, description),
                "raw": result,
            })

        return _reduce_secret_fp(findings)


class DetectSecretsScanner(BaseScanner):
    """detect-secrets — Dùng Python API trực tiếp để tránh CLI filter bug.

    Bug: detect-secrets CLI v1.5+ mặc định bật filter
    `is_ignored_due_to_verification_policies` (min_level=2) khiến
    tất cả unverified secrets bị lọc bỏ.

    Fix: dùng Python API với transient_settings, chỉ giữ lại các
    heuristic filters cần thiết, bỏ verification filter.
    """
    scan_type = "SECRETS"
    tool_name = "detect-secrets"

    # Settings override — bỏ verification filter, giữ các filter heuristic an toàn
    SAFE_SETTINGS = {
        "plugins_used": [
            {"name": "AWSKeyDetector"},
            {"name": "AzureStorageKeyDetector"},
            {"name": "BasicAuthDetector"},
            {"name": "CloudantDetector"},
            {"name": "DiscordBotTokenDetector"},
            {"name": "GitHubTokenDetector"},
            {"name": "GitLabTokenDetector"},
            {"name": "HexHighEntropyString", "limit": 3.0},
            {"name": "Base64HighEntropyString", "limit": 4.5},
            {"name": "IbmCloudIamDetector"},
            {"name": "JwtTokenDetector"},
            {"name": "KeywordDetector", "keyword_exclude": ""},
            {"name": "MailchimpDetector"},
            {"name": "NpmDetector"},
            {"name": "OpenAIDetector"},
            {"name": "PrivateKeyDetector"},
            {"name": "SendGridDetector"},
            {"name": "SlackDetector"},
            {"name": "StripeDetector"},
            {"name": "TwilioKeyDetector"},
        ],
        "filters_used": [
            # Chỉ giữ các filter an toàn, BỎ is_ignored_due_to_verification_policies
            {"path": "detect_secrets.filters.allowlist.is_line_allowlisted"},
            {"path": "detect_secrets.filters.heuristic.is_lock_file"},
            {"path": "detect_secrets.filters.heuristic.is_not_alphanumeric_string"},
            {"path": "detect_secrets.filters.heuristic.is_potential_uuid"},
            {"path": "detect_secrets.filters.heuristic.is_prefixed_with_dollar_sign"},
            {"path": "detect_secrets.filters.heuristic.is_swagger_file"},
            {"path": "detect_secrets.filters.heuristic.is_templated_secret"},
        ],
    }

    # File extensions cần scan
    SCAN_EXTENSIONS = {
        ".py", ".js", ".ts", ".jsx", ".tsx",
        ".java", ".go", ".rb", ".php", ".cs",
        ".env", ".env.example", ".env.local",
        ".yaml", ".yml", ".json", ".toml", ".ini",
        ".cfg", ".conf", ".config", ".properties",
        ".sh", ".bash", ".zsh",
        ".tf", ".tfvars",
        ".xml", ".gradle",
        "Dockerfile",
    }

    async def scan(self) -> List[Dict[str, Any]]:
        try:
            from detect_secrets import SecretsCollection
            from detect_secrets.settings import transient_settings
        except ImportError:
            logger.info("detect-secrets chưa cài — bỏ qua")
            return []

        findings = []

        # Thu thập tất cả files cần scan
        files_to_scan = self._collect_files()
        if not files_to_scan:
            return []

        try:
            with transient_settings(self.SAFE_SETTINGS):
                secrets_collection = SecretsCollection()
                for file_path in files_to_scan:
                    try:
                        secrets_collection.scan_file(file_path)
                    except Exception as e:  # 1 file hỏng (binary/permission) không làm hỏng cả scan
                        logger.debug("detect-secrets bỏ qua %s: %s", file_path, e)
                        continue

            for filename, secret_set in secrets_collection.data.items():
                for secret in secret_set:
                    secret_type = secret.type
                    line_num = secret.line_number
                    is_verified = getattr(secret, "is_verified", False)

                    findings.append({
                        "tool": "detect-secrets",
                        "scan_type": "SECRETS",
                        "rule_id": secret_type,
                        "title": f"[Secret] {secret_type}",
                        "description": (
                            f"Possible {secret_type} detected in file.\n"
                            f"Verified: {'YES — Confirmed real secret!' if is_verified else 'Unconfirmed — manual review needed'}"
                        ),
                        "severity": "CRITICAL" if is_verified else "HIGH",
                        "file_path": filename.replace(self.scan_path, "").lstrip("/"),
                        "line_start": line_num,
                        "fingerprint": make_fingerprint(
                            "detect-secrets", secret_type, filename, line_num, ""
                        ),
                        "raw": {
                            "type": secret_type,
                            "line_number": line_num,
                            "is_verified": is_verified,
                            "filename": filename,
                        },
                    })

        except Exception as e:
            raise ScannerRunError(f"detect-secrets thất bại: {e}") from e

        return _reduce_secret_fp(findings)

    def _collect_files(self) -> List[str]:
        """Thu thập files phù hợp để scan."""
        files = []
        skip_dirs = {
            ".git", "node_modules", "__pycache__", ".tox",
            "venv", ".venv", "env", ".env_dir",
            "dist", "build", "target", ".gradle",
        }

        for root, dirs, file_list in os.walk(self.scan_path):
            # Bỏ qua các thư mục không cần scan
            dirs[:] = [d for d in dirs if d not in skip_dirs]

            for fname in file_list:
                _, ext = os.path.splitext(fname)
                # Include nếu extension match HOẶC filename là Dockerfile/Makefile
                if ext in self.SCAN_EXTENSIONS or fname in self.SCAN_EXTENSIONS:
                    full = os.path.join(root, fname)
                    if not os.path.islink(full):   # a link target is not part of the tree
                        files.append(full)

        return files
