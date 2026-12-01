"""[#129] Contract cho scanner smoke:
  1. Rule semgrep bundled đối chiếu MANIFEST chính xác (xoá 1 rule → đỏ, không còn 'N/N' tự co).
  2. is_available() của từng scanner (bắt lớp lỗi 'trivy-iac luôn bị skip').
  3. Argv-drift: flag ta truyền cho trivy SCA / pip-audit / grype còn trong --help bản đã pin.
"""
import os
import shutil
import tempfile

import pytest
import yaml

from scanner.scanners import selftest as st


# ── 1. MANIFEST rule ─────────────────────────────────────────────────────────
def test_semgrep_manifest_matches_shipped_rules():
    from scanner.scanners.sast import BUNDLED_RULES_DIR
    with open(os.path.join(BUNDLED_RULES_DIR, "python-security.yaml"), encoding="utf-8") as f:
        file_ids = {r["id"] for r in yaml.safe_load(f)["rules"]}
    assert file_ids == set(st.SEMGREP_RULE_MANIFEST), (
        "bundled rule set lệch manifest — nếu cố ý thêm/bớt rule thì cập nhật SEMGREP_RULE_MANIFEST; "
        "nếu không, một bundled rule vừa bị xoá/đổi id")
    assert len(st.SEMGREP_RULE_MANIFEST) == len(set(st.SEMGREP_RULE_MANIFEST)), "manifest có id trùng"


# ── 2. is_available() của từng scanner ───────────────────────────────────────
def test_smoke_list_includes_trivy_iac():
    from scanner.scanners.iac import TrivyIaCScanner
    assert TrivyIaCScanner in st.smoke_scanner_classes()


def test_trivy_iac_is_available_probes_trivy_not_trivy_iac(monkeypatch):
    import scanner.scanners.iac as iac
    seen = []
    monkeypatch.setattr(iac.shutil, "which", lambda n: seen.append(n) or ("/usr/bin/trivy" if n == "trivy" else None))
    assert iac.TrivyIaCScanner(".").is_available() is True
    assert "trivy" in seen and "trivy-iac" not in seen       # không dò binary 'trivy-iac' (không tồn tại)
    monkeypatch.setattr(iac.shutil, "which", lambda n: None)
    assert iac.TrivyIaCScanner(".").is_available() is False   # thiếu trivy → False


def test_availability_reports_unavailable_scanner(monkeypatch):
    class _Ok:
        def __init__(self, p): pass
        def is_available(self): return True

    class _Bad:
        def __init__(self, p): pass
        def is_available(self): return False

    monkeypatch.setattr(st, "smoke_scanner_classes", lambda: [_Ok, _Bad])
    with pytest.raises(RuntimeError) as ei:
        st._availability()
    assert "_Bad" in str(ei.value) and "_Ok" not in str(ei.value)
    monkeypatch.setattr(st, "smoke_scanner_classes", lambda: [_Ok])
    n, _ = st._availability()
    assert n == 1


# ── 3. Argv-drift contract ───────────────────────────────────────────────────
def test_flag_in_help_boundaries():
    help_text = "Usage:\n  --format string\n  --skip-dirs strings\n  --quiet\n  -o, --output string\n"
    assert st.flag_in_help("--format", help_text)
    assert st.flag_in_help("--skip-dirs", help_text)
    assert st.flag_in_help("-o", help_text)
    assert not st.flag_in_help("--scanners", help_text)      # flag đã drift → phát hiện
    assert not st.flag_in_help("--quie", help_text)          # không khớp một phần của --quiet
    assert not st.flag_in_help("-o", "--output")             # -o không khớp nhầm bên trong --output


@pytest.mark.parametrize("idx", [0, 1, 2])
def test_scanner_argv_flags_exist_in_pinned_help(idx):
    td = tempfile.mkdtemp(prefix="vg-argv-ct-")
    try:
        name, cls, module, target, help_cmd, binary = st.argv_specs(td)[idx]
        if shutil.which(binary) is None:
            pytest.skip(f"{binary} chưa cài ở gate — contract này chạy thật trong image smoke")
        flags = st.argv_flags(st._capture_argv(cls, module, target))
        assert flags, f"{name}: không bắt được flag nào từ scan()"
        gone = [f for f in flags if not st.flag_in_help(f, st._help_text(help_cmd))]
        assert not gone, f"{name}: flag đã drift khỏi `{' '.join(help_cmd)}`: {gone}"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_argv_flags_splits_equals_form():
    assert st.argv_flags(["trivy", "--format=json", "--quiet", "path"]) == ["--format", "--quiet"]


def test_load_rule_manifest_skips_comments(tmp_path):
    p = tmp_path / "m.manifest"
    p.write_text("# header\na\n\nb\n")
    assert st.load_rule_manifest(str(p)) == ("a", "b")
