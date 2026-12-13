"""Links between assets and projects / domains / images, and projection of their CVE findings (inventory P1-13)."""
from datetime import datetime, timedelta

import pytest

import api.domain_models  # noqa: F401  (register tables for fresh_db)
import api.models  # noqa: F401
import api.webscan_models  # noqa: F401
from api.asset_models import Asset, AssetLink, AssetVuln
from api.auth_models import UserRole
from api.domain_models import Domain
from api.models import Project, Scan, ScanStatus, ScanType, Severity, VulnStatus, Vulnerability, Waiver
from api.webscan_models import WebFinding, WebScan, WebScanStatus
from scanner.assets.service import upsert_asset, upsert_vuln
from scanner.inventory import links as L
from tests._authutil import bearer, login, make_user, new_client
from tests._inventory import fresh_db

T0 = datetime(2026, 1, 1)


def _asset(db, host="lk-1", ip="10.20.0.1"):
    a = upsert_asset(db, {"hostname": host, "ip": ip}, "manual")
    db.commit()
    return a


def _project(db, name="p1"):
    p = Project(name=name)
    db.add(p)
    db.commit()
    return p


_n = [0]


def _scan(db, project, cves, scan_type=ScanType.SCA, summary=None, scan_types=None, status=VulnStatus.OPEN,
          image=None, waive=False):
    _n[0] += 1
    s = Scan(project_id=project.id, scan_number=_n[0], scan_path="/x", scan_types=scan_types or [scan_type.value],
             status=ScanStatus.COMPLETED, completed_at=T0 + timedelta(minutes=_n[0]), summary=summary or {})
    db.add(s)
    db.flush()
    for cve in cves:
        title = f"[Image:{image}] pkg@1 — {cve}" if image else f"{cve} in pkg"
        v = Vulnerability(scan_id=s.id, tool="trivy", scan_type=scan_type, title=title, severity=Severity.HIGH,
                          cve=cve, cvss_score="7.5", package_name="pkg", package_version="1", status=status,
                          file_path=f"image:{image}/t" if image else "pom.xml")
        db.add(v)
        db.flush()
        if waive:
            db.add(Waiver(vulnerability_id=v.id, approver_name="a", reason="r"))
    db.commit()
    return s


def _link(db, asset, kind, target_id="", image_ref="", all_tags=False):
    l = AssetLink(asset_id=asset.id, kind=kind, target_id=target_id, image_ref=image_ref, match_all_tags=all_tags)
    db.add(l)
    db.commit()
    return l


def _open(db, asset):
    db.expire_all()
    return sorted(v.cve for v in db.query(AssetVuln).filter(AssetVuln.asset_id == asset.id,
                                                            AssetVuln.status == "OPEN"))


# ── projection ──
def test_project_scan_projects_cves_and_next_scan_closes_dropped():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        link = _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"])
        L.project_target(db, "project", p.id)
        assert _open(db, a) == ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
        v = db.query(AssetVuln).first()
        assert v.source == f"vgp:{p.id}" and v.cvss_score == 7.5 and v.severity == "high"
        _scan(db, p, ["CVE-2024-0001", "CVE-2024-0002"])
        L.project_target(db, "project", p.id)
        assert _open(db, a) == ["CVE-2024-0001", "CVE-2024-0002"]


def test_partial_scan_closes_nothing():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0001", "CVE-2024-0002"])
        L.project_target(db, "project", p.id)
        _scan(db, p, ["CVE-2024-0001"], summary={"tools_errored": ["trivy"]})
        L.project_target(db, "project", p.id)
        assert len(_open(db, a)) == 2


def test_false_positive_waived_and_non_cve_not_projected():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0001"], status=VulnStatus.FALSE_POSITIVE)
        _scan(db, p, ["CVE-2024-0002"], waive=True)
        _scan(db, p, ["GHSA-xxxx", "not-a-cve"])
        L.project_target(db, "project", p.id)
        assert _open(db, a) == []


def test_sast_findings_are_not_projected():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0001"], scan_type=ScanType.SAST)
        L.project_target(db, "project", p.id)
        assert _open(db, a) == []


def test_two_assets_linked_to_one_project_both_get_vulns():
    with fresh_db() as db:
        a, b, p = _asset(db), _asset(db, "lk-2", "10.20.0.2"), _project(db)
        _link(db, a, "project", p.id)
        _link(db, b, "project", p.id)
        _scan(db, p, ["CVE-2024-0001"])
        L.project_target(db, "project", p.id)
        assert _open(db, a) == _open(db, b) == ["CVE-2024-0001"]


def test_link_removed_closes_its_reports_but_not_other_reporters():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        link = _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0001", "CVE-2024-0002"])
        L.project_target(db, "project", p.id)
        upsert_vuln(db, a, "CVE-2024-0001", 9.0, "t", "qualys_vmdr")           # another reporter of one row
        db.commit()
        L.remove_links(db, [link])
        assert _open(db, a) == ["CVE-2024-0001"]
        assert db.query(AssetLink).count() == 0


def test_new_scan_without_link_projects_nothing_and_link_projects_latest():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        _scan(db, p, ["CVE-2024-0001"])
        L.project_target(db, "project", p.id)                      # no link yet
        assert _open(db, a) == []
        link = _link(db, a, "project", p.id)
        L.project_link(db, link)                                   # creating the link projects the latest scan
        assert _open(db, a) == ["CVE-2024-0001"]


def test_domain_projection_and_timeout_does_not_close():
    with fresh_db() as db:
        a = _asset(db)
        d = Domain(name="d", url="https://d.example")
        db.add(d)
        db.commit()
        _link(db, a, "domain", d.id)

        def scan(cves, summary=None, status="OPEN"):
            s = WebScan(domain_id=d.id, status=WebScanStatus.COMPLETED, completed_at=datetime.utcnow(),
                        summary=summary or {})
            db.add(s)
            db.flush()
            for c in cves:
                db.add(WebFinding(scan_id=s.id, template_id="t", name="n", severity="high", cve=c, cvss_score="8.1",
                                  status=status))
            db.commit()
        scan(["CVE-2024-0100", "CVE-2024-0101"])
        L.project_target(db, "domain", d.id)
        assert _open(db, a) == ["CVE-2024-0100", "CVE-2024-0101"]
        assert db.query(AssetVuln).first().source == f"vgd:{d.id}"
        scan(["CVE-2024-0100"], summary={"timed_out": True})
        L.project_target(db, "domain", d.id)
        assert len(_open(db, a)) == 2
        scan(["CVE-2024-0100"])
        L.project_target(db, "domain", d.id)
        assert _open(db, a) == ["CVE-2024-0100"]


def test_image_link_projection_and_tag_matching():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        exact = _link(db, a, "image", image_ref=L.normalize_image_ref("nginx:1.25"))
        b = _asset(db, "lk-3", "10.20.0.3")
        alltags = _link(db, b, "image", image_ref=L.split_image("nginx")[0], all_tags=True)
        _scan(db, p, ["CVE-2024-0200"], scan_type=ScanType.CONTAINER, image="nginx:1.25")
        _scan(db, p, ["CVE-2024-0201"], scan_type=ScanType.CONTAINER, image="docker.io/library/nginx:1.26")
        L.project_link(db, exact)
        L.project_link(db, alltags)
        # only the latest CONTAINER scan counts: it holds nginx:1.26
        assert _open(db, b) == ["CVE-2024-0201"]
        assert _open(db, a) == []


def test_image_not_in_any_scan_closes_nothing():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        link = _link(db, a, "image", image_ref=L.normalize_image_ref("redis:7"))
        _scan(db, p, ["CVE-2024-0300"], scan_type=ScanType.CONTAINER, image="redis:7")
        L.project_link(db, link)
        assert _open(db, a) == ["CVE-2024-0300"]
        _scan(db, p, ["CVE-2024-0301"], scan_type=ScanType.CONTAINER, image="other:1")
        L.project_link(db, link)
        assert _open(db, a) == ["CVE-2024-0300"]


@pytest.mark.parametrize("ref,expected", [
    ("nginx", "docker.io/library/nginx"),
    ("nginx:1.25", "docker.io/library/nginx:1.25"),
    ("NGINX:1.25", "docker.io/library/nginx:1.25"),
    ("library/nginx:1.25", "docker.io/library/nginx:1.25"),
    ("docker.io/nginx:1.25", "docker.io/library/nginx:1.25"),
    ("index.docker.io/library/nginx:1.25", "docker.io/library/nginx:1.25"),
    ("myorg/app:v1", "docker.io/myorg/app:v1"),
    ("ghcr.io/Org/App:Dev", "ghcr.io/org/app:Dev"),
    ("localhost:5000/app:1", "localhost:5000/app:1"),
    ("registry.local:5000/team/app@sha256:" + "a" * 64, "registry.local:5000/team/app@sha256:" + "a" * 64),
])
def test_image_normalisation(ref, expected):
    assert L.normalize_image_ref(ref) == expected


@pytest.mark.parametrize("ref", ["", " ", "a" * 301, "bad ref", "x;rm -rf", "a\nb", "<script>", "ünï", "-nginx"])
def test_invalid_image_refs(ref):
    assert not L.valid_image_ref(ref)


def test_source_names_fit_the_column():
    with fresh_db() as db:
        a = _asset(db)
        for l in (_link(db, a, "project", "p" * 36), _link(db, a, "domain", "d" * 36),
                  _link(db, a, "image", image_ref="x/y:1")):
            assert len(L.link_source(l)) <= 50


# ── API ──
def _client(role):
    email, _ = make_user(role)
    c = new_client()
    return c, bearer(login(c, email))


def _api_asset():
    from api.database import SessionLocal
    db = SessionLocal()
    try:
        a = upsert_asset(db, {"hostname": f"api-{_n[0]}-{datetime.utcnow().timestamp()}", "ip": "10.99.%d.%d" % (
            (_n[0] * 7) % 250, int(datetime.utcnow().timestamp() * 1000) % 250)}, "manual")
        db.commit()
        return a.id
    finally:
        db.close()


def _api_project():
    from api.database import SessionLocal
    db = SessionLocal()
    try:
        p = Project(name=f"lp-{datetime.utcnow().timestamp()}")
        db.add(p)
        db.commit()
        return p.id
    finally:
        db.close()


def test_link_crud_rbac_and_validation():
    aid, pid = _api_asset(), _api_project()
    viewer, hv = _client(UserRole.VIEWER)
    analyst, ha = _client(UserRole.ANALYST)
    assert viewer.post(f"/api/assets/{aid}/links", json={"kind": "project", "target_id": pid}, headers=hv).status_code == 403
    r = analyst.post(f"/api/assets/{aid}/links", json={"kind": "project", "target_id": pid}, headers=ha)
    assert r.status_code == 201, r.text
    lid = r.json()["id"]
    assert analyst.post(f"/api/assets/{aid}/links", json={"kind": "project", "target_id": pid}, headers=ha).status_code == 409
    assert viewer.get(f"/api/assets/{aid}/links", headers=hv).json()[0]["id"] == lid
    assert viewer.get(f"/api/assets/{aid}/linked-findings", headers=hv).status_code == 200
    assert analyst.post(f"/api/assets/{aid}/links", json={"kind": "project", "target_id": "nope"}, headers=ha).status_code == 404
    assert analyst.post(f"/api/assets/{aid}/links", json={"kind": "domain", "target_id": "nope"}, headers=ha).status_code == 404
    assert analyst.post("/api/assets/zzz/links", json={"kind": "project", "target_id": pid}, headers=ha).status_code == 404
    for bad in ("a" * 5000, "a" * 5001, "bad ref", "a\nb", ""):
        assert analyst.post(f"/api/assets/{aid}/links", json={"kind": "image", "image_ref": bad}, headers=ha).status_code == 422
    assert viewer.delete(f"/api/assets/{aid}/links/{lid}", headers=hv).status_code == 403
    assert analyst.delete(f"/api/assets/{aid}/links/{lid}", headers=ha).status_code == 204
    assert analyst.delete(f"/api/assets/{aid}/links/{lid}", headers=ha).status_code == 404


def test_51st_link_is_rejected():
    aid = _api_asset()
    analyst, ha = _client(UserRole.ANALYST)
    for i in range(L.MAX_LINKS_PER_ASSET):
        assert analyst.post(f"/api/assets/{aid}/links", json={"kind": "image", "image_ref": f"app/svc{i}:1"},
                            headers=ha).status_code == 201
    assert analyst.post(f"/api/assets/{aid}/links", json={"kind": "image", "image_ref": "app/extra:1"},
                        headers=ha).status_code == 422


def test_audit_and_cleanup_on_project_and_asset_delete(caplog):
    import logging
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    aid, pid = _api_asset(), _api_project()
    analyst, ha = _client(UserRole.ANALYST)
    admin, hd = _client(UserRole.ADMIN)
    assert analyst.post(f"/api/assets/{aid}/links", json={"kind": "project", "target_id": pid}, headers=ha).status_code == 201
    assert any(r.getMessage().startswith("asset.link.add") for r in caplog.records)
    assert admin.delete(f"/api/projects/{pid}", headers=hd).status_code == 204
    assert analyst.get(f"/api/assets/{aid}/links", headers=ha).json() == []
    pid2 = _api_project()
    analyst.post(f"/api/assets/{aid}/links", json={"kind": "project", "target_id": pid2}, headers=ha)
    assert admin.delete(f"/api/assets/{aid}", headers=hd).status_code == 204
    from api.database import SessionLocal
    db = SessionLocal()
    try:
        assert db.query(AssetLink).filter(AssetLink.asset_id == aid).count() == 0
    finally:
        db.close()


def test_linked_findings_counts():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0001", "CVE-2024-0002"])
        out = L.linked_findings(db, a.id)
        assert out["projects"][0]["counts"] == {"trivy": {"high": 2}}


def test_hook_never_raises(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(L, "project_target", boom)
    L.after_scan("project", "whatever")


# ── verify round 1 (#278) ──
def test_sast_only_rescan_does_not_close_sca_reports():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0001", "CVE-2024-0002"])
        L.project_target(db, "project", p.id)
        _scan(db, p, [], scan_type=ScanType.SAST)
        L.project_target(db, "project", p.id)
        assert len(_open(db, a)) == 2


def test_sca_rescan_closes_only_its_own_dropped_cve_and_keeps_container_ones():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0010"], scan_type=ScanType.CONTAINER, image="app:1")
        _scan(db, p, ["CVE-2024-0011", "CVE-2024-0012"])
        L.project_target(db, "project", p.id)
        assert len(_open(db, a)) == 3
        _scan(db, p, ["CVE-2024-0011"])                       # SCA rescan drops 0012; the container scan is older
        L.project_target(db, "project", p.id)
        assert _open(db, a) == ["CVE-2024-0010", "CVE-2024-0011"]
        _scan(db, p, [], scan_type=ScanType.CONTAINER, image="app:1")        # a clean container rescan closes 0010
        L.project_target(db, "project", p.id)
        assert _open(db, a) == ["CVE-2024-0011"]


def test_web_scan_with_engine_error_closes_nothing():
    with fresh_db() as db:
        a = _asset(db)
        d = Domain(name="d2", url="https://d2.example")
        db.add(d)
        db.commit()
        _link(db, a, "domain", d.id)

        def scan(cves, err=None):
            s = WebScan(domain_id=d.id, status=WebScanStatus.COMPLETED, completed_at=datetime.utcnow(),
                        summary={}, error_message=err)
            db.add(s)
            db.flush()
            for c in cves:
                db.add(WebFinding(scan_id=s.id, template_id="t", name="n", severity="high", cve=c))
            db.commit()
        scan(["CVE-2024-0400"])
        L.project_target(db, "domain", d.id)
        scan([], err="nuclei failed")
        L.project_target(db, "domain", d.id)
        assert _open(db, a) == ["CVE-2024-0400"]


def test_crash_mid_projection_then_rerun_converges(monkeypatch):
    monkeypatch.setattr(L, "BATCH", 2)
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        link = _link(db, a, "project", p.id)
        _scan(db, p, [f"CVE-2024-{7100 + i}" for i in range(7)])
        real, n = L.upsert_vuln, [0]

        def crashing(*args, **kw):
            n[0] += 1
            if n[0] == 5:
                raise RuntimeError("process died")
            return real(*args, **kw)
        monkeypatch.setattr(L, "upsert_vuln", crashing)
        with pytest.raises(RuntimeError):
            L.project_link(db, link)
        db.rollback()
        assert 0 < len(_open(db, a)) < 7                      # batches already committed are kept, nothing closed
        monkeypatch.setattr(L, "upsert_vuln", real)
        L.project_link(db, db.get(AssetLink, link.id))
        assert len(_open(db, a)) == 7                         # re-run is idempotent and converges


def test_projection_racing_an_unlink_leaves_nothing_open(monkeypatch):
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        link = _link(db, a, "project", p.id)
        _scan(db, p, [f"CVE-2024-{7000 + i}" for i in range(5)])
        other = db.session_factory()
        real = L.upsert_vuln
        calls = []

        def racing(*args, **kw):
            if not calls:                                       # the unlink commits while the projection writes
                calls.append(1)
                other.delete(other.get(AssetLink, link.id))
                other.commit()
            return real(*args, **kw)
        monkeypatch.setattr(L, "upsert_vuln", racing)
        L.project_link(db, link)
        other.close()
        assert _open(db, a) == []


def test_project_target_skips_a_link_deleted_meanwhile(monkeypatch):
    with fresh_db() as db:
        a, b, p = _asset(db), _asset(db, "lk-9", "10.20.0.9"), _project(db)
        l1, l2 = _link(db, a, "project", p.id), _link(db, b, "project", p.id)
        _scan(db, p, ["CVE-2024-0600"])
        real = L.project_link
        done = []

        def deleting(d, link, *args, **kw):
            if not done:                                        # while the first link is projected the second is deleted
                done.append(1)
                s2 = db.session_factory()
                s2.delete(s2.get(AssetLink, l2.id))
                s2.commit()
                s2.close()
            return real(d, link, *args, **kw)
        monkeypatch.setattr(L, "project_link", deleting)
        L.project_target(db, "project", p.id)
        assert _open(db, a) == ["CVE-2024-0600"] and _open(db, b) == []


def test_projection_commits_in_batches(monkeypatch):
    monkeypatch.setattr(L, "BATCH", 100)
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        link = _link(db, a, "project", p.id)
        _scan(db, p, [f"CVE-2024-{8000 + i}" for i in range(450)])
        commits = []
        real = db.commit
        monkeypatch.setattr(db, "commit", lambda: (commits.append(1), real())[1])
        out = L.project_link(db, link)
        assert out["written"] == 450 and len(commits) >= 5
        assert len(_open(db, a)) == 450


def test_link_add_and_remove_defer_the_work_until_after_the_response(monkeypatch):
    called = []
    monkeypatch.setattr(L, "project_link_bg", lambda lid: called.append(("add", lid)))
    monkeypatch.setattr(L, "close_source_bg", lambda aid, src: called.append(("close", aid, src)))
    aid, pid = _api_asset(), _api_project()
    analyst, ha = _client(UserRole.ANALYST)
    r = analyst.post(f"/api/assets/{aid}/links", json={"kind": "project", "target_id": pid}, headers=ha)
    assert r.status_code == 201 and called == [("add", r.json()["id"])]
    assert analyst.delete(f"/api/assets/{aid}/links/{r.json()['id']}", headers=ha).status_code == 204
    assert called[-1][0] == "close" and called[-1][2] == f"vgp:{pid}"


def test_deferred_close_closes_the_reports_of_a_removed_link():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        link = _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0700", "CVE-2024-0701"])
        L.project_link(db, link)
        pending = []
        L.remove_links(db, [link], defer=lambda fn, *args: pending.append((fn, args)))
        assert db.query(AssetLink).count() == 0 and len(_open(db, a)) == 2       # link gone, reports closed later
        fn, args = pending[0]
        assert fn is L.close_source_bg and args == (a.id, f"vgp:{p.id}")
        L.close_source_reports(db, *args)
        assert _open(db, a) == []


def test_image_projection_uses_a_fixed_number_of_queries():
    from sqlalchemy import event
    with fresh_db() as db:
        a = _asset(db)
        for i in range(15):
            _link(db, a, "image", image_ref=L.normalize_image_ref(f"app/svc{i}:1"))
        for i in range(5):
            _scan(db, _project(db, f"pp{i}"), [f"CVE-2024-{9000 + i}"], scan_type=ScanType.CONTAINER,
                  image=f"app/svc{i}:1")
        n = []
        event.listen(db.get_bind(), "before_cursor_execute", lambda *args: n.append(1))
        L.project_images_after_project_scan(db)
        assert len(n) < 400, len(n)                            # was projects x links queries per hook
        assert len(_open(db, a)) == 5


def test_expired_waiver_does_not_hide_a_finding():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0500"], waive=True)
        db.query(Waiver).first().expiry_date = datetime.utcnow() - timedelta(days=1)
        db.commit()
        L.project_target(db, "project", p.id)
        assert _open(db, a) == ["CVE-2024-0500"]


def test_partial_sca_scan_keeps_sca_reports_while_a_clean_container_scan_still_reconciles():
    with fresh_db() as db:
        a, p = _asset(db), _project(db)
        _link(db, a, "project", p.id)
        _scan(db, p, ["CVE-2024-0800", "CVE-2024-0801"])                                  # SCA
        _scan(db, p, ["CVE-2024-0810", "CVE-2024-0811"], scan_type=ScanType.CONTAINER, image="app:1")
        L.project_target(db, "project", p.id)
        assert len(_open(db, a)) == 4
        _scan(db, p, ["CVE-2024-0800"], summary={"tools_errored": ["trivy"]})             # partial SCA rescan
        _scan(db, p, ["CVE-2024-0810"], scan_type=ScanType.CONTAINER, image="app:1")      # clean container rescan
        L.project_target(db, "project", p.id)
        # SCA: not judged (0801 stays); container: 0811 dropped and closed
        assert _open(db, a) == ["CVE-2024-0800", "CVE-2024-0801", "CVE-2024-0810"]
