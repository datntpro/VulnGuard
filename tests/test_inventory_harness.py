"""The shared P1 harness itself: client_as, make_kb, freeze_now, fixture files."""
import json
from datetime import datetime

import pytest

from scanner.knowledge import store
from tests._inventory import FIXTURES, client_as, freeze_now, make_kb


def test_client_as_roles():
    for role, status in (("ADMIN", 200), ("ANALYST", 200), ("VIEWER", 200)):
        c, _ = client_as(role)
        assert c.get("/api/auth/me").status_code == status
    viewer, _ = client_as("VIEWER")
    assert viewer.post("/api/assets/recompute").status_code == 403


def test_make_kb(tmp_path):
    p = make_kb(tmp_path,
                advisories=[{"id": "GHSA-x", "cve": "CVE-2024-1", "ecosystem": "pypi", "package": "django",
                             "fixed": "3.2.20"}],
                epss=[{"cve": "CVE-2024-1", "epss": 0.5, "percentile": 0.9, "score_date": "2026-01-01"}],
                kev=[{"cve": "CVE-2024-1", "date_added": "2026-01-01", "due_date": "2026-01-22"}])
    assert store.lookup_package("PyPI", "Django", p)[0]["fixed"] == "3.2.20"
    assert store.lookup_epss("CVE-2024-1", p)["epss"] == 0.5
    assert store.lookup_kev("CVE-2024-1", p)["due_date"] == "2026-01-22"
    p2 = make_kb(tmp_path / "x", ranges=[{"adv_id": "A", "cve": "CVE-2024-1", "ecosystem": "PyPI", "package": "django",
                                          "range_type": "ECOSYSTEM", "introduced": "0", "fixed": "3.2.20"}])
    assert store.lookup_ranges("PyPI", "django", p2)[0]["fixed"] == "3.2.20"


def test_freeze_now(monkeypatch):
    from scanner.assets import service
    t = freeze_now(monkeypatch, datetime(2026, 3, 1, 12, 0))
    assert service.datetime.utcnow() == t == datetime(2026, 3, 1, 12, 0)


def test_fixtures_are_valid():
    for name in ("cyclonedx_1_5_app.json", "cyclonedx_1_6_os.json", "cyclonedx_nested.json", "cyclonedx_bad.json",
                 "wazuh_packages.json", "osv_ranges_multi.json", "osv_ranges_distro.json"):
        json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    bad = (FIXTURES / "assets_import_bad.csv").read_bytes()
    assert bad.startswith(b"\xef\xbb\xbf") and b"\x00" in bad and b"=HYPERLINK" in bad
