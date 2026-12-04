"""[OC-4] Report kind registry: builtin surface unchanged, extra kinds, custom template confinement."""
import os
from pathlib import Path

import pytest
from fastapi import HTTPException

from api.auth_models import UserRole
from api.routes import pdf_jobs
from api.services import pdf_export as px
from scanner.pdf import engine, report_registry as rr, selftest
from scanner.pdf.errors import PdfInvalidInput, UnsafeRoot
from tests._authutil import bearer, login, make_user, new_client
from tests._pdf_helpers import norm, pdf_text

BUILTIN_KINDS = ("scan", "pentest", "webscan", "docreview")   # as at f12e343
TEMPLATE = (
    '#let d = json(bytes(sys.inputs.at("data")))\n'
    '#set text(font: "Be Vietnam Pro", fallback: false)\n'
    'PLUGIN-TEMPLATE #d.kind #d.title\n'
)


@pytest.fixture(autouse=True)
def _isolated_registry(monkeypatch):
    monkeypatch.setattr(rr, "_kinds", dict(rr._kinds))
    monkeypatch.setattr(rr, "_frozen", False)


def _prepare(rid, db, user, options):
    return px.Prepared(1, lambda: ({"title": f"doc {rid}"}, "stem", "stem", "sample"))


@pytest.fixture
def plugin(tmp_path):
    """(plugin_root, template_dir) with a minimal report.typ."""
    root = tmp_path / "plugin"
    tpl = root / "templates"
    tpl.mkdir(parents=True)
    (tpl / "report.typ").write_text(TEMPLATE, encoding="utf-8")
    return root, tpl


# ── no plugins: the old public surface ──
def test_golden_builtin_surface():
    assert rr.kinds() == engine.KINDS == px.KINDS == BUILTIN_KINDS
    assert tuple(px._BUILTIN_PREPARERS) == BUILTIN_KINDS
    for kind in BUILTIN_KINDS:
        entry = rr.get(kind)
        assert entry.prepare_fn is None and entry.template_dir is None
        assert engine._workspace_args(entry) == {}   # same workspace as before the registry
    assert pdf_jobs.PdfJobIn.model_json_schema()["properties"]["kind"] == {
        "enum": list(BUILTIN_KINDS), "title": "Kind", "type": "string"}
    assert [(r.path, sorted(r.methods)) for r in pdf_jobs.router.routes] == [
        ("/api/reports/pdf-jobs", ["POST"]),
        ("/api/reports/pdf-jobs/{job_id}", ["GET"]),
        ("/api/reports/pdf-jobs/{job_id}/file", ["GET"]),
    ]


def test_builtin_scan_selftest_renders_the_same_document():
    pdf = selftest.check_render()
    selftest.check_text(pdf)
    selftest.check_fonts(pdf)


@pytest.mark.parametrize("kind", ["evil", "", None, 5, ["scan"]])
def test_unknown_kind_keeps_the_same_errors(kind):
    with pytest.raises(PdfInvalidInput, match="unknown report kind") as ei:
        engine.render(kind, {})
    assert ei.value.code == "pdf_invalid_input"
    with pytest.raises(HTTPException) as he:
        px.prepare(kind, "x", None, None, {})
    assert he.value.status_code == 404 and he.value.detail == "Loại báo cáo không hợp lệ"


# ── registration ──
@pytest.mark.parametrize("kind", ["scan", "docreview", "sample"])
def test_duplicate_kind_raises(kind):
    if kind == "sample":
        rr.register_report_kind(kind, _prepare)
    before = rr.get(kind)
    with pytest.raises(ValueError, match="already registered"):
        rr.register_report_kind(kind, _prepare)
    assert rr.get(kind) is before


def test_frozen_registry_rejects():
    rr.freeze()
    with pytest.raises(RuntimeError, match="frozen"):
        rr.register_report_kind("sample", _prepare)


@pytest.mark.parametrize("kind", ["", "Sample", "a b", "a/b", "../x", "x\n", "k" * 33, None])
def test_invalid_kind_name_rejected(kind):
    with pytest.raises(ValueError):
        rr.register_report_kind(kind, _prepare)


def test_prepare_fn_and_plugin_root_required(plugin):
    _root, tpl = plugin
    with pytest.raises(ValueError):
        rr.register_report_kind("sample", None)
    with pytest.raises(ValueError, match="plugin_root"):
        rr.register_report_kind("sample", _prepare, tpl)
    assert rr.get("sample") is None


# ── template_dir confinement ──
def _rejected(template_dir, root):
    with pytest.raises(ValueError):
        rr.register_report_kind("sample", _prepare, template_dir, plugin_root=root)
    assert rr.get("sample") is None


def test_template_dir_dotdot_rejected(plugin):
    root, tpl = plugin
    _rejected(tpl / ".." / "templates", root)     # even though it resolves inside
    _rejected("templates/../templates", root)
    _rejected(root / ".." / "plugin" / "templates", root)


def test_template_dir_outside_root_rejected(plugin, tmp_path):
    root, _tpl = plugin
    outside = tmp_path / "plugin-evil"            # shares the root's name as a string prefix
    outside.mkdir()
    (outside / "report.typ").write_text("x")
    _rejected(outside, root)
    _rejected(engine.TEMPLATES_DIR, root)
    (root / "report.typ").write_text("x")
    _rejected(root, root)                         # must be strictly inside


@pytest.mark.parametrize("where", ["dir", "parent", "entry", "file", "subdir", "points_inside"])
def test_template_dir_symlink_rejected(plugin, tmp_path, where):
    root, tpl = plugin
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "report.typ").write_text("x")
    target = tpl
    if where == "dir":
        target = root / "linked"
        os.symlink(outside, target)
    elif where == "parent":
        os.symlink(tmp_path, root / "up")
        target = root / "up" / "outside"
    elif where == "entry":
        (tpl / "report.typ").unlink()
        os.symlink(outside / "report.typ", tpl / "report.typ")
    elif where == "file":
        os.symlink(outside / "report.typ", tpl / "extra.typ")
    elif where == "subdir":
        os.symlink(outside, tpl / "lib")
    else:
        target = root / "alias"
        os.symlink(tpl, target)
    _rejected(target, root)


def test_template_dir_needs_report_typ(plugin):
    root, tpl = plugin
    (tpl / "report.typ").rename(tpl / "other.typ")
    _rejected(tpl, root)
    _rejected(root / "missing", root)


# ── extra kinds ──
@pytest.mark.parametrize("relative", [False, True])
def test_custom_template_is_copied_never_used_as_root(plugin, monkeypatch, relative):
    root, tpl = plugin
    rr.register_report_kind("sample", _prepare, "templates" if relative else tpl, plugin_root=root)
    seen = []
    real = engine.run_worker

    def spy(ws, *a, **k):
        seen.append(ws.root.resolve())
        return real(ws, *a, **k)

    monkeypatch.setattr(engine, "run_worker", spy)
    pdf = engine.render("sample", {"title": "Báo cáo"}, generated_at=0)
    assert "PLUGIN-TEMPLATE" in pdf_text(pdf) and norm("Báo cáo") in norm(pdf_text(pdf))
    assert root.resolve() not in seen[0].parents and seen[0] != tpl.resolve()
    assert not seen[0].exists()                   # workspace removed after the render


def test_symlink_added_after_registration_refused_at_render(plugin, tmp_path):
    root, tpl = plugin
    rr.register_report_kind("sample", _prepare, tpl, plugin_root=root)
    (tmp_path / "secret.typ").write_text("SECRET")
    os.symlink(tmp_path / "secret.typ", tpl / "leak.typ")
    with pytest.raises(UnsafeRoot):
        engine.render("sample", {"title": "x"})


def test_kind_without_template_dir_uses_builtin_template():
    rr.register_report_kind("sample", _prepare)
    assert engine.render("sample", {"title": "x", "findings": []}, generated_at=0).startswith(b"%PDF-")


def test_prepare_dispatches_to_registered_preparer():
    rr.register_report_kind("sample", _prepare)
    assert px.prepare("sample", "r1", None, None, {}).build()[0] == {"title": "doc r1"}


# ── job API ──
def _auth_client():
    email, _ = make_user(UserRole.VIEWER)
    c = new_client()
    return c, bearer(login(c, email))


def test_job_api_422_for_unregistered_kind_same_body():
    c, h = _auth_client()
    r = c.post("/api/reports/pdf-jobs", json={"kind": "sample", "id": "x"}, headers=h)
    assert r.status_code == 422
    assert r.json() == {"detail": [{"type": "literal_error", "loc": ["body", "kind"],
                                    "msg": "Input should be 'scan', 'pentest', 'webscan' or 'docreview'"}]}


def test_job_api_accepts_registered_kind(monkeypatch):
    rr.register_report_kind("sample", _prepare)
    created = []
    monkeypatch.setattr(px, "_ensure_worker", lambda: None)
    monkeypatch.setattr(px, "_Q", type("Q", (), {"put": staticmethod(created.append)}))
    monkeypatch.setattr(px, "_JOBS", {})
    c, h = _auth_client()
    r = c.post("/api/reports/pdf-jobs", json={"kind": "sample", "id": "x"}, headers=h)
    assert r.status_code == 202 and r.json()["kind"] == "sample" and created == [r.json()["job_id"]]
