"""KB v2: affected_range rows (full ecosystem with release, ordered intervals, versions lists), safe zip ingest,
v1 compatibility (no table -> lookup_ranges == [])."""
import io
import json
import os
import sqlite3
import tempfile
import zipfile

import pytest

from scanner.knowledge import build as kb_build
from scanner.knowledge.store import bulk_insert, bulk_insert_ranges, get_meta, init_db, lookup_ranges
from tests._inventory import load_fixture

MULTI = {r["id"]: r for r in load_fixture("osv_ranges_multi.json")}
DISTRO = {r["id"]: r for r in load_fixture("osv_ranges_distro.json")}


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, v in members.items():
            z.writestr(n, v if isinstance(v, str) else json.dumps(v))
    return buf.getvalue()


def _ivals(rows):
    return [(r["range_type"], r["introduced"], r["fixed"], r["last_affected"]) for r in rows]


def test_multiple_ranges_become_ordered_intervals():
    rows = kb_build.parse_osv_ranges(MULTI["OSV-2024-0001"])
    assert _ivals(rows) == [("ECOSYSTEM", "3.2", "3.2.20", None), ("ECOSYSTEM", "4.0", "4.1.10", None)]
    assert {r["ecosystem"] for r in rows} == {"PyPI"} and {r["package"] for r in rows} == {"django"}
    assert rows[0]["adv_id"] == "OSV-2024-0001"


def test_last_affected_and_open_ended_ranges():
    assert _ivals(kb_build.parse_osv_ranges(MULTI["OSV-2024-0002"])) == [("SEMVER", "0", None, "4.17.20")]
    rec = {"id": "X", "affected": [{"package": {"ecosystem": "PyPI", "name": "a"},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}]}]}]}
    assert _ivals(kb_build.parse_osv_ranges(rec)) == [("ECOSYSTEM", "1.0", None, None)]


def test_versions_list_and_git_ranges():
    rows = kb_build.parse_osv_ranges(MULTI["OSV-2024-0003"])
    ver = [r for r in rows if r["range_type"] == "VERSIONS"]
    assert json.loads(ver[0]["versions_json"]) == ["9.0.0", "9.1.0"]
    assert kb_build.parse_osv_ranges(MULTI["OSV-2024-0004"]) == []          # GIT only


def test_distro_releases_stay_separate():
    r11 = kb_build.parse_osv_ranges(DISTRO["DSA-2024-0011"])
    r12 = kb_build.parse_osv_ranges(DISTRO["DSA-2024-0012"])
    assert r11[0]["ecosystem"] == "Debian:11" and r12[0]["ecosystem"] == "Debian:12"
    a11 = kb_build.parse_osv(DISTRO["DSA-2024-0011"])[0]
    a12 = kb_build.parse_osv(DISTRO["DSA-2024-0012"])[0]
    assert a11["id"] != a12["id"] and a11["ecosystem"] == a12["ecosystem"] == "debian"   # v1 view unchanged


def test_caps_on_hostile_records():
    events = [{"introduced": str(i)} if i % 2 == 0 else {"fixed": str(i)} for i in range(100_000)]
    rec = {"id": "BIG", "affected": [{"package": {"ecosystem": "npm", "name": "x"},
                                      "ranges": [{"type": "SEMVER", "events": events}],
                                      "versions": [str(i) for i in range(50_000)]}]}
    rows = kb_build.parse_osv_ranges(rec)
    assert len(rows) <= kb_build.MAX_RANGES_PER_AFFECTED + 1
    ver = [r for r in rows if r["range_type"] == "VERSIONS"][0]
    assert len(json.loads(ver["versions_json"])) == kb_build.MAX_VERSIONS_PER_AFFECTED
    assert kb_build.parse_osv_ranges({"affected": [{"package": {"ecosystem": "npm"}}, "junk"][:1]}) == []


def test_zip_slip_and_oversize_members_are_skipped(monkeypatch):
    monkeypatch.setattr(kb_build, "MAX_ENTRY_BYTES", 2000)
    ok = {"id": "A", "aliases": ["CVE-2024-1"], "affected": [{"package": {"ecosystem": "npm", "name": "p"},
                                                              "ranges": [{"type": "SEMVER", "events": [{"fixed": "1"}]}]}]}
    big = dict(ok, id="BIG", summary="x" * 5000)
    data = _zip({"ok.json": ok, "../evil.json": ok, "/abs.json": ok, "a/../../b.json": ok, "big.json": big,
                 "bad.json": "{nope", "readme.txt": "x"})
    ranges = []
    rows = kb_build.ingest_osv_zip(data, ranges)
    assert [r["id"].split("::")[0] for r in rows] == ["A"] and len(ranges) == 1


def test_build_v2_and_lookup(tmp_path):
    data = _zip({"a.json": DISTRO["DSA-2024-0011"], "b.json": DISTRO["DSA-2024-0012"]})
    p = str(tmp_path / "kb.sqlite")
    res = kb_build.build(p, ecosystems=["Debian", "Rocky Linux"], _fetch=lambda url: data)
    assert res["range_total"] == 4            # 2 records x 1 interval x 2 fetched ecosystems
    meta = get_meta(p)
    assert meta["schema_version"] == 2 and meta["range_count"] == res["range_total"]
    r12 = lookup_ranges("Debian:12", "openssl", p)
    assert r12 and all(r["ecosystem"] == "Debian:12" for r in r12)
    assert {r["adv_id"] for r in lookup_ranges("Debian:11", "openssl", p)} == {"DSA-2024-0011"}
    assert lookup_ranges("Debian:12", "nope", p) == [] and lookup_ranges("", "openssl", p) == []


def test_v1_kb_has_no_ranges_and_lookup_degrades(tmp_path):
    p = str(tmp_path / "v1.sqlite")
    c = sqlite3.connect(p)
    c.executescript("CREATE TABLE advisory (id TEXT PRIMARY KEY, source TEXT, cve TEXT, ghsa TEXT, summary TEXT, "
                    "severity TEXT, cvss REAL, cwe TEXT, ecosystem TEXT, package TEXT, introduced TEXT, fixed TEXT, "
                    "refs TEXT, published TEXT, modified TEXT); CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);")
    c.commit(); c.close()
    assert lookup_ranges("Debian:12", "openssl", p) == []
    assert get_meta(p)["range_count"] == 0
    assert lookup_ranges("Debian:12", "openssl", str(tmp_path / "missing.sqlite")) == []


def test_selected_ecosystems_env(monkeypatch):
    monkeypatch.delenv("KB_ECOSYSTEMS", raising=False)
    assert "Debian" in kb_build.selected_ecosystems() and "Rocky Linux" in kb_build.selected_ecosystems()
    monkeypatch.setenv("KB_ECOSYSTEMS", " PyPI , Alpine ,,")
    assert kb_build.selected_ecosystems() == ["PyPI", "Alpine"]


def test_download_url_quotes_ecosystem_names():
    seen = []
    kb_build.build(os.path.join(tempfile.mkdtemp(), "kb.sqlite"), ecosystems=["Rocky Linux"],
                   _fetch=lambda url: (seen.append(url), _zip({}))[1])
    assert seen[0].endswith("/Rocky%20Linux/all.zip")


def test_pypi_names_are_normalised_in_ranges():
    rec = {"id": "P", "affected": [{"package": {"ecosystem": "PyPI", "name": "Foo_Bar.baz"},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1"}]}]}]}
    assert kb_build.parse_osv_ranges(rec)[0]["package"] == "foo-bar-baz"


def test_download_cap_is_configurable(monkeypatch):
    from api.config import settings
    from scanner.knowledge import updater
    monkeypatch.setattr(settings, "kb_max_download_mb", 7)
    assert updater._max_download() == 7 << 20
