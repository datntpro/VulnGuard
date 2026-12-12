"""[#157] netpin dùng thuộc tính private của httpx: cận trên httpx trong requirements phải khớp mức đã kiểm."""
import pathlib
import re

import httpx
import yaml

from scanner.pentest.netpin import HTTPX_VERIFIED_BELOW

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _v(s):
    return tuple(int(x) for x in s.split(".")[:2])


def test_requirements_upper_bound_matches_verified_range():
    line = next(l for l in (ROOT / "api/requirements.in").read_text().splitlines() if l.startswith("httpx"))
    m = re.search(r"<\s*([\d.]+)", line)
    assert m, f"httpx phải giữ cận trên (netpin dùng _pool): {line}"
    assert _v(m.group(1)) == _v(HTTPX_VERIFIED_BELOW), line


def test_installed_httpx_is_within_verified_range():
    assert _v(httpx.__version__) < _v(HTTPX_VERIFIED_BELOW), httpx.__version__


def test_dependabot_has_no_pip_entry_so_httpx_only_moves_through_relock():
    cfg = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text())
    pip = [u["directory"] for u in cfg["updates"] if u["package-ecosystem"] == "pip"]
    # httpx minor/major bumps are blocked by the `<0.30` cap in api/requirements.in (test above).
    assert pip == [], pip
