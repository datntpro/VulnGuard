"""Wazuh syscollector packages: PURL + ecosystem per host, bounded, failures reported, not silent."""
from api.asset_models import AssetSoftware
from scanner.connectors import wazuh
from tests._inventory import load_fixture, run_async, fresh_db, FakeConnector, run_sync_with

PKGS = load_fixture("wazuh_packages.json")["data"]["affected_items"]


def _conn(monkeypatch, routes, **config):
    w = wazuh.WazuhConnector("https://w.invalid", config, {"username": "u", "password": "p"})
    calls = []

    async def fake_get(path):
        calls.append(path)
        for prefix, val in routes:
            if path.startswith(prefix):
                if isinstance(val, Exception):
                    raise val
                return val(path) if callable(val) else val
        return []
    monkeypatch.setattr(w, "_get", fake_get)
    return w, calls


AGENTS = [{"id": "000", "name": "mgr"}, {"id": "001", "name": "deb-1", "ip": "10.0.0.1",
                                         "os": {"platform": "debian", "version": "12"}},
          {"id": "002", "name": "rocky-1", "ip": "10.0.0.2", "os": {"platform": "rocky", "version": "9.3"}}]


def test_packages_get_purl_and_ecosystem(monkeypatch):
    deb = [p for p in PKGS if p["format"] == "deb"]
    rpm = [p for p in PKGS if p["format"] == "rpm"]
    w, calls = _conn(monkeypatch, [
        ("/agents", AGENTS),
        ("/syscollector/001/os", [{"os": {"platform": "debian", "version": "12.4"}}]),
        ("/syscollector/001/packages", deb),
        ("/syscollector/002/packages", rpm + [p for p in PKGS if p["format"] in ("win", "msi")]),
    ])
    assets = {a.hostname: a for a in run_async(w.fetch_assets())}
    d = {s.name: s for s in assets["deb-1"].software}
    assert d["openssl"].purl == "pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=amd64&distro=debian-12"
    assert d["libssl3"].source_name is None or d["libssl3"].source_name == "openssl"
    assert "upstream=openssl" in d["libssl3"].purl
    r = {s.name: s for s in assets["rocky-1"].software}
    assert r["bash"].version == "1:5.1.8-1.el9"
    assert "epoch=1" in r["bash"].purl and "distro=rocky-9.3" in r["bash"].purl and r["bash"].source_name is None
    assert r["Mozilla Firefox 120"].purl is None and r["Contoso Agent"].version == "4.2.0"
    assert not w.warnings
    assert any(c.startswith("/syscollector/001/os") for c in calls)


def test_package_failure_is_a_warning_not_a_sync_failure(monkeypatch):
    w, _ = _conn(monkeypatch, [("/agents", AGENTS), ("/syscollector/001/packages", RuntimeError("500")),
                               ("/syscollector/002/packages", [PKGS[0]])])
    assets = {a.hostname: a for a in run_async(w.fetch_assets())}
    assert assets["deb-1"].software == [] and len(assets["rocky-1"].software) == 1
    assert any("1 agent" in m for m in w.warnings)


def test_fetch_packages_false_makes_no_syscollector_call(monkeypatch):
    w, calls = _conn(monkeypatch, [("/agents", AGENTS)], fetch_packages="false")
    run_async(w.fetch_assets())
    assert not [c for c in calls if "syscollector" in c]


def test_per_agent_cap_and_paging(monkeypatch):
    big = [{"name": f"p{i}", "version": "1", "format": "deb", "architecture": "amd64"} for i in range(wazuh.PKG_PAGE)]

    def pkgs(path):
        off = int(path.split("offset=")[1].split("&")[0])
        return big if off < 3 * wazuh.PKG_PAGE else big[:10]
    w, calls = _conn(monkeypatch, [("/agents", AGENTS[:2]), ("/syscollector/001/packages", pkgs)],
                     max_packages_per_agent="1200")
    a = run_async(w.fetch_assets())[0]
    assert len(a.software) == 1200 and len([c for c in calls if "/packages" in c]) == 3
    assert any("cut" in m for m in w.warnings)


def test_hostile_package_items_are_cleaned(monkeypatch):
    items = [{"name": "ev\u202eil\n", "version": "1\x00", "format": "deb", "architecture": "a b"}, "junk",
             {"name": ["x"]}, {"name": "ok", "version": 5, "format": "deb", "source": "src\nx"}]
    w, _ = _conn(monkeypatch, [("/agents", AGENTS[:2]), ("/syscollector/001/packages", items)])
    sw = run_async(w.fetch_assets())[0].software
    with fresh_db() as db:
        from scanner.assets.service import replace_software, upsert_asset
        a = upsert_asset(db, {"hostname": "x"}, "wazuh")
        replace_software(db, a, [{"name": s.name, "version": s.version, "purl": s.purl, "source_name": s.source_name}
                                 for s in sw], "wazuh")
        names = sorted(r.name for r in db.query(AssetSoftware))
        assert names == ["evil", "ok"] and all("\n" not in (r.source_name or "") for r in db.query(AssetSoftware))
