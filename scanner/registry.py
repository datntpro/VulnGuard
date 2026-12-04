"""
Scanner registry — scan_type → scanner classes, tool name → display label.

Builtin scanners register when this module is imported. Additional scanners
register through register_scanner() until freeze() is called.
"""
from typing import Dict, List

from scanner.scanners.sast import SemgrepScanner, BanditScanner
from scanner.scanners.sonarqube import SonarQubeScanner
from scanner.scanners.sca import TrivySCAScanner, PipAuditScanner
from scanner.scanners.container import TrivyContainerScanner, GrypeScanner
from scanner.scanners.iac import CheckovScanner, TrivyIaCScanner, HadolintScanner
from scanner.scanners.secrets import GitleaksScanner, DetectSecretsScanner

# Insertion order is the run/display order.
_scanners: Dict[str, List[type]] = {}
_labels: Dict[str, str] = {}
_frozen = False


def _add(scan_type: str, cls: type, tool_name: str, label: str) -> None:
    if _frozen:
        raise RuntimeError("scanner registry is frozen")
    if tool_name in _labels:
        raise ValueError(f"scanner already registered: {tool_name}")
    _scanners.setdefault(scan_type.upper(), []).append(cls)
    _labels[tool_name] = label


def register_scanner(scan_type: str, cls: type, *, tool_name: str, label: str) -> None:
    """Register a scanner class under scan_type.

    tool_name must equal cls.tool_name: progress, logs and the enable/disable
    config are keyed by the class attribute.
    """
    if getattr(cls, "tool_name", None) != tool_name:
        raise ValueError(f"tool_name {tool_name!r} does not match {cls.__name__}.tool_name")
    _add(scan_type, cls, tool_name, label)


def scanner_map() -> Dict[str, List[type]]:
    """The live scan_type → scanner classes mapping (do not mutate)."""
    return _scanners


def tool_labels() -> Dict[str, str]:
    """The live tool name → label mapping (do not mutate)."""
    return _labels


def tool_label(tool_name: str) -> str:
    return _labels.get(tool_name, tool_name)


def freeze() -> None:
    """Reject any further registration."""
    global _frozen
    _frozen = True


# ── Builtins (order matters) ────────────────────────────────────────────
# TrivyContainerScanner shares cls.tool_name "trivy" with TrivySCAScanner but
# has its own label key, so builtins go through _add() directly.
for _scan_type, _cls, _tool, _label in (
    ("SAST",      BanditScanner,         "bandit",          "Bandit (Python SAST)"),
    ("SAST",      SemgrepScanner,        "semgrep",         "Semgrep (Multi-lang SAST)"),
    ("SAST",      SonarQubeScanner,      "sonar-scanner",   "SonarQube (Community SAST)"),
    ("SCA",       TrivySCAScanner,       "trivy",           "Trivy (SCA/Dependencies)"),
    ("SCA",       PipAuditScanner,       "pip-audit",       "pip-audit (Python Deps)"),
    ("CONTAINER", TrivyContainerScanner, "trivy-container", "Trivy (Container Images)"),
    ("CONTAINER", GrypeScanner,          "grype",           "Grype (Container)"),
    ("IAC",       CheckovScanner,        "checkov",         "Checkov (IaC)"),
    ("IAC",       TrivyIaCScanner,       "trivy-iac",       "Trivy (IaC)"),
    ("IAC",       HadolintScanner,       "hadolint",        "Hadolint (Dockerfile)"),
    ("SECRETS",   GitleaksScanner,       "gitleaks",        "Gitleaks (Secrets)"),
    ("SECRETS",   DetectSecretsScanner,  "detect-secrets",  "detect-secrets (Secrets)"),
):
    _add(_scan_type, _cls, _tool, _label)
