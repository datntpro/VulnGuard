"""
SAST Scanners:
- Semgrep: Multi-language — dùng bundled rules (offline) + online registry (nếu cache)
- Bandit: Python-specific
"""
import json
import logging
import os
import re
import socket
import tempfile
import asyncio
import urllib.request
from typing import List, Dict, Any

from scanner.scanners.base import ScannerRunError, BaseScanner, run_command, normalize_severity, make_fingerprint, classify_failed_run, via_symlink, outside_link_warning

logger = logging.getLogger(__name__)

# Thư mục chứa bundled semgrep rules (luôn hoạt động, không cần internet)
BUNDLED_RULES_DIR = os.path.normpath(
    os.path.join(os.path.dirname(__file__), "..", "rules")
)


def _has_internet(host: str = "semgrep.dev", port: int = 443, timeout: float = 3.0) -> bool:
    """Kiểm tra nhanh có kết nối internet không (tránh timeout 120s của semgrep)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False



# Guard cho CVE-2026-132276 (wcmatch ReDoS): glob `paths:` của rule registry có nhiều '*' giữa literal + tên file
# do kẻ tấn công đặt = CPU DoS. Glob registry thật hiện có tối đa 3 ký tự đại diện; >3 thì bỏ lượt registry (bundled vẫn chạy, scan = partial).
MAX_REGISTRY_GLOB_STARS = 3
_CFG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config")

# Built-in default ignores that `--x-ignore-semgrepignore-files` also drops; kept for result parity
# (the remaining defaults are already covered by EXCLUDE_DIR_NAMES).
SEMGREP_DEFAULT_IGNORES = [
    "test", "tests", "testsuite", "*_test.go", "*.min.js", ".svn", "_darcs", ".env",
    ".yarn", ".npm", "_opam", "_build", "_cargo",
]

_REGISTRY_URL = "https://semgrep.dev/c/{}"
_REGISTRY_MAX_BYTES = 30 * 1024 * 1024


GLOB_MAX_LEN = 200  # glob dài bất thường → coi là rủi ro ngay, khỏi đếm

_GLOB_OTHER_RE = re.compile(r"\?|\[|\{|\(")


def glob_wildcards(glob: str) -> int:
    """Điểm rủi ro ReDoS của một glob wcmatch (8.5.2, CVE-2026-132276).

    wcmatch biên dịch MỖI '*' trong một segment thành một `[^/]*?` riêng, nên mỗi '*' tính 1
    (kể cả trong '**' kẹp giữa literal hay '******'). Ngoại lệ duy nhất: segment CHỈ gồm '**'
    (globstar thật: đầu 'x/', giữa '/x/', cuối '/x'), rẻ nên không tính — trừ các globstar LIÊN TIẾP
    sau cái đầu ('**/**/**' tính 2). Cộng thêm mỗi '?', '[', '{' và '(' (extglob). Glob dài hơn GLOB_MAX_LEN được tính là rủi ro ngay (trả về GLOB_MAX_LEN).
    Chỉ dùng thao tác chuỗi/regex, không gọi wcmatch."""
    g = str(glob)
    if len(g) > GLOB_MAX_LEN:
        return GLOB_MAX_LEN
    n = 0
    prev_globstar = False
    for seg in g.split("/"):
        if seg == "**":
            n += prev_globstar
            prev_globstar = True
            continue
        prev_globstar = False
        n += seg.count("*") + len(_GLOB_OTHER_RE.findall(seg))
    return n


def risky_registry_globs(rules_yaml: str, limit: int = MAX_REGISTRY_GLOB_STARS) -> List[str]:
    """Các glob `paths.include/exclude` trong YAML rule có glob_wildcards > `limit`."""
    import yaml
    try:
        doc = yaml.safe_load(rules_yaml) or {}
    except yaml.YAMLError:
        return []
    bad: List[str] = []
    for rule in (doc.get("rules") or []) if isinstance(doc, dict) else []:
        paths = rule.get("paths") if isinstance(rule, dict) else None
        if not isinstance(paths, dict):
            continue
        for key in ("include", "exclude"):
            for g in paths.get(key) or []:
                if isinstance(g, str) and glob_wildcards(g) > limit:
                    bad.append(g)
    return bad


def _fetch_ruleset_yaml(ruleset: str, timeout: float = 20.0) -> str:
    req = urllib.request.Request(_REGISTRY_URL.format(ruleset), headers={"User-Agent": "scanner-client"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - fixed https host
        return resp.read(_REGISTRY_MAX_BYTES).decode("utf-8", errors="replace")


class SemgrepScanner(BaseScanner):
    """Semgrep SAST scanner.

    Strategy:
    1. Luôn chạy bundled rules (scanner/rules/*.yaml) — hoạt động offline
    2. Thử thêm online registry rules (p/python, p/security-audit, p/owasp-top-ten)
       — chỉ có kết quả nếu đã cache từ Docker build hoặc có internet
    3. Gộp findings, dedup theo fingerprint
    """
    scan_type = "SAST"
    tool_name = "semgrep"

    # Ruleset đa ngôn ngữ luôn chạy
    BASE_RULESETS = ["p/security-audit", "p/owasp-top-ten"]
    # Ánh xạ ngôn ngữ → registry ruleset (1.4: SAST hiểu JS/TS, không chỉ Python)
    LANG_RULESETS = {
        "python": ["p/python"],
        "javascript": ["p/javascript", "p/nodejs"],
        "typescript": ["p/typescript"],
        "react": ["p/react"],
        "java": ["p/java"],
        "go": ["p/golang"],
        "php": ["p/php"],
        "ruby": ["p/ruby"],
    }
    _LANG_EXT = {
        ".py": "python", ".js": "javascript", ".jsx": "react", ".mjs": "javascript",
        ".cjs": "javascript", ".ts": "typescript", ".tsx": "react", ".java": "java",
        ".go": "go", ".php": "php", ".rb": "ruby",
    }

    def _detect_languages(self) -> set:
        """Quét nhanh phần mở rộng file để chọn ruleset đúng ngôn ngữ."""
        langs = set()
        skip = {"node_modules", ".git", "venv", ".venv", "dist", "build", "__pycache__"}
        try:
            for root, dirs, files in os.walk(self.scan_path):
                dirs[:] = [d for d in dirs if d not in skip]
                for fn in files:
                    lang = self._LANG_EXT.get(os.path.splitext(fn)[1].lower())
                    if lang:
                        langs.add(lang)
                        if lang in ("javascript", "typescript", "react"):
                            langs.add("react")  # bật p/react khi có JS/TS front-end
                if len(langs) >= 6:
                    break
        except Exception:
            pass
        return langs

    def _online_rulesets(self) -> List[str]:
        langs = self._detect_languages()
        rulesets = list(self.BASE_RULESETS)
        for lang in langs:
            for rs in self.LANG_RULESETS.get(lang, []):
                if rs not in rulesets:
                    rulesets.append(rs)
        # Không nhận ra ngôn ngữ nào → mặc định Python (giữ hành vi cũ)
        if not langs:
            rulesets.append("p/python")
        return rulesets

    async def scan(self) -> List[Dict[str, Any]]:
        all_findings: List[Dict[str, Any]] = []
        seen_fps: set = set()

        def add_findings(new_findings):
            for f in new_findings:
                fp = f.get("fingerprint")
                if fp and fp in seen_fps:
                    continue
                if fp:
                    seen_fps.add(fp)
                all_findings.append(f)

        # ── Bước 1: Bundled rules (luôn hoạt động, không cần internet) ──────
        bundled_rules = os.path.join(BUNDLED_RULES_DIR, "python-security.yaml")
        if os.path.exists(bundled_rules):
            logger.info("Semgrep: chạy bundled rules...")
            add_findings(await self._run_semgrep(["--config", bundled_rules]))
        else:
            logger.warning(f"Semgrep: bundled rules không tìm thấy tại {bundled_rules}")

        # ── Bước 2: Online/cached registry rules (chỉ khi có internet) ──────
        # Kiểm tra internet trước để tránh treo 120s khi offline
        if _has_internet():
            rulesets = self._online_rulesets()
            logger.info(f"Semgrep: có internet — chạy ruleset theo ngôn ngữ: {', '.join(rulesets)}")
            config_args = []
            for ruleset in rulesets:
                config_args += ["--config", ruleset]
            if not await self._registry_globs_safe(rulesets):
                return all_findings
            try:
                online = await self._run_semgrep(config_args, timeout=120)
                add_findings(online)
            except ScannerRunError as e:
                # Lượt online lỗi (timeout, tool hỏng...) không làm mất findings của bundled:
                # trả findings đã có và đánh dấu partial qua warnings.
                short = str(e).replace("\n", " ")[:200]
                logger.warning(f"Semgrep online pass failed: {short}")
                self.warnings.append(f"semgrep registry pass failed: {short}")
        else:
            logger.info("Semgrep: không có internet — bỏ qua online registry rules (offline mode)")

        return all_findings

    async def _registry_globs_safe(self, rulesets: List[str], fetch=None) -> bool:
        """False (bỏ lượt registry, giữ bundled) nếu rule registry có glob `paths:` > MAX_REGISTRY_GLOB_STARS sao.
        Không tải được ruleset → fail closed: không kiểm được thì không chạy lượt registry (giữ bundled, scan 'partial')."""
        fetch = fetch or _fetch_ruleset_yaml
        for rs in rulesets:
            try:
                text = await asyncio.to_thread(fetch, rs)
            except Exception as e:  # noqa: BLE001 - mọi lỗi tải đều làm guard không kết luận được
                logger.warning(f"Semgrep: registry pass skipped — cannot check globs of {rs}: {type(e).__name__}")
                self.warnings.append("semgrep registry pass skipped: ruleset could not be checked")
                return False
            bad = await asyncio.to_thread(risky_registry_globs, text)
            if bad:
                logger.warning(f"Semgrep: registry pass skipped — {rs} has risky globs "
                               f"(> {MAX_REGISTRY_GLOB_STARS} wildcards): {bad[:3]}")
                self.warnings.append("semgrep registry pass skipped: risky glob (CVE-2026-132276)")
                return False
        return True

    async def _run_semgrep(self, config_args: List[str], timeout: int = 90) -> List[Dict[str, Any]]:
        """Chạy semgrep với config args đã cho."""
        from scanner.scanners.base import EXCLUDE_DIR_NAMES
        exclude_args = []
        for d in EXCLUDE_DIR_NAMES:
            exclude_args += ["--exclude", d]
        cmd = [
            "semgrep",
            *config_args,
            "--json",
            "--dataflow-traces",   # xuất đường đi source→sink (đồ thị data-flow GĐ3)
            "--metrics=off",
            "--timeout", "30",
            "--max-memory", "1500",
            "--no-git-ignore",
            "--x-ignore-semgrepignore-files",   # target ignore files never configure the tool
            *exclude_args,         # loại thư viện bên thứ ba / venv
            *[a for pat in SEMGREP_DEFAULT_IGNORES for a in ("--exclude", pat)],
            "--quiet",
            self.scan_path,
        ]

        rc, stdout, stderr = await run_command(cmd, timeout=timeout)
        if rc == -1 and "timeout" in stderr.lower():
            raise ScannerRunError(f"semgrep timeout sau {timeout}s")
        if classify_failed_run(rc, stderr) == "limit":
            raise ScannerRunError(f"semgrep limit: {stderr[-300:]}")

        if not stdout.strip():
            # Với --json, semgrep chạy đúng luôn in JSON (kể cả khi sạch / rc 1).
            # stdout rỗng = tool hỏng (vd ImportError) → KHÔNG phải "0 findings".
            raise ScannerRunError(f"semgrep không in output (exit {rc}): {stderr[-500:]}")

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            raise ScannerRunError(
                f"semgrep output không phải JSON (exit {rc}): {stderr[-500:]}"
            ) from None

        if not isinstance(data, dict) or "results" not in data:
            raise ScannerRunError(f"semgrep output thiếu 'results' (exit {rc}): {stderr[-500:]}")

        if rc >= 2 or rc < 0:
            errors = data.get("errors") or []
            if not data.get("results"):
                first = errors[0].get("message", "") if errors else stderr[-500:]
                raise ScannerRunError(f"semgrep thất bại (exit {rc}): {first}")
            logger.warning(f"Semgrep exit {rc} nhưng có kết quả — giữ findings ({len(errors)} lỗi)")

        findings = []
        for result in data.get("results", []):
            extra = result.get("extra", {})
            metadata = extra.get("metadata", {})
            severity_raw = extra.get("severity", "WARNING")

            file_path = result.get("path", "")
            line = result.get("start", {}).get("line", 0)
            rule_id = result.get("check_id", "")
            title = rule_id.split(".")[-1].replace("-", " ").title()

            findings.append({
                "tool": "semgrep",
                "scan_type": "SAST",
                "rule_id": rule_id,
                "title": title,
                "description": extra.get("message", ""),
                "severity": normalize_severity(severity_raw),
                "file_path": file_path.replace(self.scan_path, "").lstrip("/"),
                "line_start": line,
                "line_end": result.get("end", {}).get("line", line),
                "code_snippet": extra.get("lines", ""),
                "cwe": str(metadata.get("cwe", "")),
                "cve": str(metadata.get("cve", "")) if metadata.get("cve") else "",
                "fingerprint": make_fingerprint("semgrep", rule_id, file_path, line, title),
                "raw": result,
            })

        return findings


class BanditScanner(BaseScanner):
    """Python-specific security linter."""
    scan_type = "SAST"
    tool_name = "bandit"

    async def scan(self) -> List[Dict[str, Any]]:
        findings = []
        from scanner.scanners.base import EXCLUDE_GLOBS
        cmd = [
            "bandit",
            "--ini", os.path.abspath(os.path.join(_CFG_DIR, "bandit.ini")),
            "-r", os.path.abspath(self.scan_path),
            "-f", "json",
            "-ll",    # Minimum level: LOW
            "--quiet",
            # Loại thư viện bên thứ ba / venv khỏi scan (tránh ngập site-packages)
            "--exclude", ",".join(EXCLUDE_GLOBS),
        ]

        # Owned ini + empty private cwd: target `.bandit` files are never read.
        with tempfile.TemporaryDirectory(prefix="vg-bandit-") as td:
            rc, stdout, stderr = await run_command(cmd, cwd=td, timeout=120)

        # Bandit exit 1 = có findings, NHƯNG một bandit bị crash (ImportError...) cũng exit 1.
        # Với -f json bandit luôn in JSON ra stdout → chỉ coi là thành công khi parse được
        # JSON có khóa "results"; còn lại là tool hỏng.
        if not stdout.strip():
            raise ScannerRunError(f"bandit không in output (exit {rc}): {stderr[-500:]}")

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            raise ScannerRunError(
                f"bandit output không phải JSON (exit {rc}): {stderr[-500:]}"
            ) from None
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ScannerRunError(f"bandit output thiếu 'results' (exit {rc}): {stderr[-500:]}")

        try:
            n_nosec = int(((data.get("metrics") or {}).get("_totals") or {}).get("nosec", 0) or 0)
        except (TypeError, ValueError):
            n_nosec = 0
        if n_nosec > 0:
            logger.info("bandit: %d lines suppressed by inline # nosec", n_nosec)

        linked = []
        for result in data.get("results", []):
            file_path = result.get("filename", "")
            # bandit has no no-follow option and reads symlinked files: drop what they gave
            if via_symlink(file_path, self.scan_path):
                linked.append(file_path)
                continue
            line = result.get("line_number", 0)
            rule_id = result.get("test_id", "")
            title = result.get("test_name", "").replace("_", " ").title()

            findings.append({
                "tool": "bandit",
                "scan_type": "SAST",
                "rule_id": rule_id,
                "title": f"[Python] {title}",
                "description": result.get("issue_text", ""),
                "severity": normalize_severity(result.get("issue_severity", "LOW")),
                "file_path": file_path.replace(self.scan_path, "").lstrip("/"),
                "line_start": line,
                "line_end": line,
                "code_snippet": result.get("code", ""),
                "cwe": str(result.get("issue_cwe", {}).get("id", "")) if result.get("issue_cwe") else "",
                "fingerprint": make_fingerprint("bandit", rule_id, file_path, line, title),
                "raw": result,
            })

        if warning := outside_link_warning("bandit", linked, self.scan_path):
            self.warnings.append(warning)

        return findings
