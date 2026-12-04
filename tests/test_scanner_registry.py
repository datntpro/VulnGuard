"""Scanner registry: builtin surface is unchanged; registration rules."""
import pytest

from scanner import orchestrator, registry
from scanner.scanners.base import BaseScanner

# Literal copy of the public surface at f12e343 ("no plugins" golden).
GOLDEN_MAP = [
    ("SAST",      ["BanditScanner", "SemgrepScanner", "SonarQubeScanner"]),
    ("SCA",       ["TrivySCAScanner", "PipAuditScanner"]),
    ("CONTAINER", ["TrivyContainerScanner", "GrypeScanner"]),
    ("IAC",       ["CheckovScanner", "TrivyIaCScanner", "HadolintScanner"]),
    ("SECRETS",   ["GitleaksScanner", "DetectSecretsScanner"]),
]
GOLDEN_LABELS = [
    ("bandit",          "Bandit (Python SAST)"),
    ("semgrep",         "Semgrep (Multi-lang SAST)"),
    ("sonar-scanner",   "SonarQube (Community SAST)"),
    ("trivy",           "Trivy (SCA/Dependencies)"),
    ("pip-audit",       "pip-audit (Python Deps)"),
    ("trivy-container", "Trivy (Container Images)"),
    ("grype",           "Grype (Container)"),
    ("checkov",         "Checkov (IaC)"),
    ("trivy-iac",       "Trivy (IaC)"),
    ("hadolint",        "Hadolint (Dockerfile)"),
    ("gitleaks",        "Gitleaks (Secrets)"),
    ("detect-secrets",  "detect-secrets (Secrets)"),
]


class FakeScanner(BaseScanner):
    tool_name = "fake-tool"

    async def scan(self):
        return []


@pytest.fixture
def isolated_registry(monkeypatch):
    """Snapshot the live dicts in place (SCANNER_MAP is the same object) and restore."""
    scanners = {k: list(v) for k, v in registry._scanners.items()}
    labels = dict(registry._labels)
    monkeypatch.setattr(registry, "_frozen", False)
    yield registry
    registry._scanners.clear()
    registry._scanners.update(scanners)
    registry._labels.clear()
    registry._labels.update(labels)


def test_builtin_map_matches_golden():
    got = [(k, [c.__name__ for c in v]) for k, v in orchestrator.SCANNER_MAP.items()]
    assert got == GOLDEN_MAP
    for classes in orchestrator.SCANNER_MAP.values():
        for cls in classes:
            assert getattr(orchestrator, cls.__name__) is cls


def test_builtin_labels_match_golden():
    assert list(orchestrator.TOOL_LABELS.items()) == GOLDEN_LABELS
    assert registry.tool_label("bandit") == "Bandit (Python SAST)"
    assert registry.tool_label("nope") == "nope"


def test_unknown_scan_type_returns_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(orchestrator, "_load_enabled_tools", lambda: {})
    assert orchestrator.Orchestrator(str(tmp_path), ["NOPE"]).get_scanner_list() == []


def test_duplicate_tool_name_raises(isolated_registry):
    class Dup(FakeScanner):
        tool_name = "bandit"

    with pytest.raises(ValueError):
        isolated_registry.register_scanner("NEWTYPE", Dup, tool_name="bandit", label="x")
    assert "NEWTYPE" not in orchestrator.SCANNER_MAP
    assert orchestrator.TOOL_LABELS["bandit"] == "Bandit (Python SAST)"


def test_mismatched_tool_name_raises(isolated_registry):
    class Shadow(FakeScanner):
        tool_name = "bandit"

    with pytest.raises(ValueError):
        isolated_registry.register_scanner("NEWTYPE", Shadow, tool_name="other", label="x")
    assert "NEWTYPE" not in orchestrator.SCANNER_MAP
    assert "other" not in orchestrator.TOOL_LABELS


def test_registered_scanner_shows_up(isolated_registry, tmp_path, monkeypatch):
    monkeypatch.setattr(orchestrator, "_load_enabled_tools", lambda: {})
    isolated_registry.register_scanner("newtype", FakeScanner, tool_name="fake-tool", label="Fake")

    assert orchestrator.Orchestrator(str(tmp_path), ["newtype"]).get_scanner_list() == [
        {"tool": "fake-tool", "label": "Fake", "scan_type": "newtype"}
    ]
    assert "NEWTYPE" in orchestrator.Orchestrator(str(tmp_path)).scan_types


def test_frozen_registry_rejects_registration(isolated_registry):
    isolated_registry.freeze()
    with pytest.raises(RuntimeError):
        isolated_registry.register_scanner("NEWTYPE", FakeScanner, tool_name="fake-tool", label="x")
    assert "NEWTYPE" not in orchestrator.SCANNER_MAP
