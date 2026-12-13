"""Asset list in SQL: search, filters, sorting, paging, aggregates, MCP, PATCH no-op rules, audit tag cap."""
import logging
from contextlib import contextmanager

import pytest

from api.asset_models import Asset, AssetType, AssetVuln, Criticality, Exposure
from api.database import get_db
from api.main import app
from scanner.assets.query import AssetFilter, asset_aggregates, asset_count, asset_query
from scanner.assets.scoring import band
from tests._inventory import client_as, fresh_db

N = 300


def _seed(db, n=N):
    rows = []
    for i in range(n):
        rows.append({
            "id": f"a{i:04d}", "dedup_key": f"host:h{i}.corp.local", "hostname": f"H{i}.corp.local",
            "hostname_short": f"h{i}", "ip": f"10.1.{i // 250}.{i % 250}", "mac": None,
            "asset_type": AssetType.SERVER if i % 3 == 0 else AssetType.WORKSTATION,
            "os": "Debian" if i % 2 else "Windows", "owner": f"team-{i % 4}" if i % 5 else None,
            "criticality": [Criticality.LOW, Criticality.HIGH][i % 2], "exposure": [Exposure.INTERNET, Exposure.INTERNAL][i % 2],
            "tags": ["prod", "pci"] if i % 7 == 0 else (["Prod"] if i % 3 == 0 else []),
            "sources": ["wazuh"] if i % 2 else ["wazuh", "qualys_vmdr"],
            "risk_score": float((i * 7) % 101) if i % 11 else 0.0,
            "active_alert_count": 1 if i % 13 == 0 else 0,
        })
    db.bulk_insert_mappings(Asset, rows)
    db.commit()
    return rows


@contextmanager
def api_on(db):
    app.dependency_overrides[get_db] = lambda: db
    try:
        yield
    finally:
        app.dependency_overrides.pop(get_db, None)


def _ids(db, **kw):
    return [a.id for a in asset_query(db, AssetFilter(limit=1000, **kw)).all()]


def test_filter_matrix():
    with fresh_db() as db:
        rows = _seed(db)
        py = lambda pred: sorted(r["id"] for r in rows if pred(r))  # noqa: E731
        assert sorted(_ids(db, source="qualys_vmdr")) == py(lambda r: "qualys_vmdr" in r["sources"])
        assert sorted(_ids(db, min_risk=50)) == py(lambda r: r["risk_score"] >= 50)
        assert sorted(_ids(db, owner="TEAM-1")) == py(lambda r: r["owner"] == "team-1")
        assert sorted(_ids(db, asset_type="SERVER")) == py(lambda r: r["asset_type"] == AssetType.SERVER)
        assert sorted(_ids(db, criticality="HIGH")) == py(lambda r: r["criticality"] == Criticality.HIGH)
        assert sorted(_ids(db, exposure="INTERNET")) == py(lambda r: r["exposure"] == Exposure.INTERNET)
        assert sorted(_ids(db, tag=["PROD"])) == py(lambda r: "prod" in [t.lower() for t in r["tags"]])
        assert sorted(_ids(db, tag=["prod", "pci"])) == py(lambda r: r["tags"] == ["prod", "pci"])
        for b in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            assert sorted(_ids(db, band=b)) == py(lambda r: band(r["risk_score"]) == b), b
        assert sorted(_ids(db, q="h12.corp")) == ["a0012"]
        assert sorted(_ids(db, q="DEBIAN")) == py(lambda r: r["os"] == "Debian")
        assert asset_count(db, AssetFilter(source="wazuh", limit=5)) == N     # total ignores paging


def test_like_wildcards_match_literally():
    with fresh_db() as db:
        db.bulk_insert_mappings(Asset, [
            {"id": "x1", "dedup_key": "host:100%", "hostname": "100%done", "ip": "10.0.0.1"},
            {"id": "x2", "dedup_key": "host:a_b", "hostname": "a_b", "ip": "10.0.0.2"},
            {"id": "x3", "dedup_key": "host:axb", "hostname": "axb", "ip": "10.0.0.3"},
            {"id": "x4", "dedup_key": "host:back\\slash", "hostname": "back\\slash", "ip": "10.0.0.4"},
            {"id": "x5", "dedup_key": "host:plain", "hostname": "plain", "ip": "10.0.0.5"}])
        db.commit()
        assert _ids(db, q="%") == ["x1"]
        assert _ids(db, q="_") == ["x2"]
        assert _ids(db, q="\\") == ["x4"]
        assert sorted(_ids(db, q="a_b")) == ["x2"]


def test_tag_with_quotes_and_unicode():
    with fresh_db() as db:
        db.bulk_insert_mappings(Asset, [
            {"id": "t1", "dedup_key": "k1", "hostname": "t1", "tags": ['we"ird', "Tiếng-Việt"]},
            {"id": "t2", "dedup_key": "k2", "hostname": "t2", "tags": ["plain"]}])
        db.commit()
        assert _ids(db, tag=['we"ird']) == ["t1"]
        assert _ids(db, tag=["tiếng-việt"]) == ["t1"]
        assert _ids(db, tag=["x') OR 1=1 --"]) == []


def test_cve_query_matches_open_vulns_only():
    with fresh_db() as db:
        db.bulk_insert_mappings(Asset, [{"id": "c1", "dedup_key": "k1", "hostname": "c1"},
                                        {"id": "c2", "dedup_key": "k2", "hostname": "c2"},
                                        {"id": "c3", "dedup_key": "k3", "hostname": "c3"}])
        db.bulk_insert_mappings(AssetVuln, [
            {"id": "v1", "asset_id": "c1", "cve": "CVE-2024-0001", "status": "OPEN"},
            {"id": "v2", "asset_id": "c2", "cve": "CVE-2024-0001", "status": "CLOSED"}])
        db.commit()
        assert _ids(db, q="cve-2024-0001") == ["c1"]


def test_sort_is_stable_across_pages():
    with fresh_db() as db:
        _seed(db)
        for sort in ("risk", "hostname", "last_seen", "first_seen"):
            for order in ("asc", "desc"):
                seen = []
                for off in range(0, N, 50):
                    seen += [a.id for a in asset_query(db, AssetFilter(sort=sort, order=order, limit=50, offset=off))]
                assert len(seen) == N and len(set(seen)) == N, (sort, order)
        top = asset_query(db, AssetFilter(limit=3)).all()
        assert [a.risk_score for a in top] == sorted((a.risk_score for a in top), reverse=True)


def test_route_paging_headers_and_validation():
    c, _ = client_as("VIEWER")
    with fresh_db() as db:
        _seed(db)
        with api_on(db):
            r = c.get("/api/assets", params={"limit": 25, "offset": 275})
            assert r.status_code == 200 and len(r.json()) == 25 and r.headers["X-Total-Count"] == str(N)
            r = c.get("/api/assets", params={"offset": 100000})
            assert r.json() == [] and r.headers["X-Total-Count"] == str(N)
            assert len(c.get("/api/assets").json()) == N                       # default limit 500 > 300
            for bad in ({"limit": 0}, {"limit": 5000}, {"offset": -1}, {"sort": "risk;DROP"}, {"order": "up"},
                        {"q": "x" * 101}, {"min_risk": 101}, {"band": "NOPE"}, {"asset_type": "TOASTER"},
                        ):
                assert c.get("/api/assets", params=bad).status_code == 422, bad
            assert c.get("/api/assets", params={"_": "123", "surprise": "1"}).status_code == 200   # unknown params ignored
            assert c.get("/api/assets", params=[("tag", f"t{i}") for i in range(6)]).status_code == 422
            assert c.get("/api/assets", params=[("tag", "t")] * 1000).status_code == 422
            assert c.get("/api/assets", params={"q": "%"}).json() == []


def test_summary_matches_python_computation():
    c, _ = client_as("VIEWER")
    with fresh_db() as db:
        rows = _seed(db)
        with api_on(db):
            j = c.get("/api/assets/summary").json()
    bands = {b: 0 for b in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for r in rows:
        bands[band(r["risk_score"])] += 1
    assert j["total"] == N and j["by_band"] == bands
    assert j["with_active_alerts"] == sum(1 for r in rows if r["active_alert_count"] > 0)
    assert len(j["top_risk"]) == 10 and j["top_risk"][0]["risk_score"] == max(r["risk_score"] for r in rows)
    assert asset_aggregates.__name__


def _plan(db, f):
    """EXPLAIN QUERY PLAN of the SQL the app really sends for ``f`` (compiled, parameters bound)."""
    stmt = asset_query(db, f).statement
    comp = stmt.compile(dialect=db.get_bind().dialect, compile_kwargs={"literal_binds": True})
    with db.get_bind().connect() as c:
        return " | ".join(str(r[-1]) for r in c.exec_driver_sql("EXPLAIN QUERY PLAN " + str(comp)))


def test_app_queries_use_indexes():
    with fresh_db() as db:
        _seed(db)
        assert "ix_assets_risk_score" in _plan(db, AssetFilter())                      # default sort
        assert "ix_assets_last_seen" in _plan(db, AssetFilter(sort="last_seen"))
        assert "ix_assets_owner_lower" in _plan(db, AssetFilter(owner="Team-1"))      # case-insensitive owner filter


def test_owner_filter_is_case_insensitive_for_ascii_only():
    """SQLite lower() folds ASCII only (documented): an upper-case non-ASCII owner is not found by a lower-case search."""
    with fresh_db() as db:
        db.bulk_insert_mappings(Asset, [{"id": "o1", "dedup_key": "k1", "hostname": "o1", "owner": "Alice"},
                                        {"id": "o2", "dedup_key": "k2", "hostname": "o2", "owner": "NGUYỄN"}])
        db.commit()
        assert _ids(db, owner="ALICE") == ["o1"]
        assert _ids(db, owner="nguyễn") == []            # stored upper-case non-ASCII is not folded by SQLite


def test_hostname_sort_defaults_to_a_to_z():
    with fresh_db() as db:
        db.bulk_insert_mappings(Asset, [{"id": f"s{i}", "dedup_key": f"k{i}", "hostname": h}
                                        for i, h in enumerate(["b-host", "A-host", "c-host"])])
        db.commit()
        names = [a.hostname for a in asset_query(db, AssetFilter(sort="hostname"))]
        assert names == ["A-host", "b-host", "c-host"]
        assert [a.hostname for a in asset_query(db, AssetFilter(sort="hostname", order="desc"))][0] == "c-host"


def test_migration_m0018_is_idempotent():
    import importlib
    m = importlib.import_module("api.pentest_migrations.m0018_asset_list_indexes")
    with fresh_db() as db:
        eng = db.get_bind()
        with eng.begin() as c:
            for _ in range(2):
                for stmt in m.DDL:
                    c.exec_driver_sql(stmt)


def test_mcp_query_assets_is_limited(monkeypatch):
    from mcp_server import server
    with fresh_db() as db:
        _seed(db)
        monkeypatch.setattr(server, "_db", lambda: db)
        out = server.query_assets(min_risk=0, limit=5000)
        assert len(out) == 200 and out[0]["risk_score"] >= out[-1]["risk_score"]
        assert len(server.query_assets(limit=7, source="qualys_vmdr")) == 7
        s = server.asset_risk_summary()
        assert s["total"] == N and len(s["top_risk"]) == 10


# ── PATCH no-op rules (#269 item 5) and audit tag cap (item 6) ──
def _asset(db, **kw):
    a = Asset(id="p1", dedup_key="host:p1", hostname="p1", owner="alice", tags=["a"], **kw)
    db.add(a)
    db.commit()
    return a


@pytest.mark.parametrize("body", [{"owner": "  alice  "}, {"owner": "alice", "tags": ["a"]},
                                  {"criticality": "", "exposure": ""}, {"tags": ["A".lower()]}])
def test_patch_equal_values_do_not_lock_or_audit(body, caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    c, _ = client_as("ANALYST")
    with fresh_db() as db:
        _asset(db, criticality=Criticality.MEDIUM)
        with api_on(db):
            r = c.patch("/api/assets/p1", json=body)
    assert r.status_code == 200 and r.json()["user_set_fields"] == []
    line = [r.getMessage() for r in caplog.records if r.name == "vulnguard.audit.assets"][-1]
    assert "fields='none'" in line and "owner_new" not in line and "tags_added" not in line


def test_patch_whitespace_owner_when_unset_is_not_a_change():
    c, _ = client_as("ANALYST")
    with fresh_db() as db:
        db.add(Asset(id="p2", dedup_key="host:p2", hostname="p2"))
        db.commit()
        with api_on(db):
            r = c.patch("/api/assets/p2", json={"owner": "   "})
    assert r.status_code == 200 and r.json()["user_set_fields"] == []


def test_audit_lists_20_tags_and_the_exact_count(caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    c, _ = client_as("ANALYST")
    tags = [f"tag-{i:02d}-" + "x" * 50 for i in range(50)]
    with fresh_db() as db:
        db.add(Asset(id="p3", dedup_key="host:p3", hostname="p3"))
        db.commit()
        with api_on(db):
            assert c.patch("/api/assets/p3", json={"tags": tags}).status_code == 200
    line = [r.getMessage() for r in caplog.records if r.name == "vulnguard.audit.assets"][-1]
    assert "tags_added_count=" in line and "'50'" in line
    assert "tag-19-" in line and "tag-20-" not in line
