"""OC-7: sidebar registry (web/nav-registry.js) and its wiring into web/index.html."""
import json
import pathlib
import re
import shutil
import subprocess

import pytest

from api.plugins import routes as core_routes
from tests._authutil import new_client

WEB = pathlib.Path(__file__).resolve().parents[1] / "web"
JS = (WEB / "nav-registry.js").read_text(encoding="utf-8")
INDEX = (WEB / "index.html").read_text(encoding="utf-8")
_ENTRY = re.compile(r"\{ id: '([a-z]+)', page: '([a-z]+)', feature: (null|'[a-z_]+'), adminOnly: (true|false) \}")


def _nav():
    return [{"id": i, "page": p, "feature": None if f == "null" else f.strip("'"), "admin_only": a == "true"}
            for i, p, f, a in _ENTRY.findall(JS)]


def test_every_sidebar_item_has_a_registry_entry_in_order():
    items = re.findall(r'class="nav-item[^"]*"[^>]*id="nav-([a-z]+)"', INDEX)
    assert items and items == [e["page"] for e in _nav()]


def test_registry_matches_server_core_nav():
    assert _nav() == core_routes.core_nav()


def test_admin_only_items_hidden_in_static_html():
    for entry in _nav():
        tag = re.search(rf'<div class="nav-item[^>]*id="nav-{entry["page"]}"[^>]*>', INDEX).group(0)
        assert ('style="display:none"' in tag) == entry["admin_only"], tag


def test_no_html_sinks():
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in JS


def test_index_wiring_and_script_served():
    script = '<script src="/static/nav-registry.js"></script>'
    assert INDEX.index(script) < INDEX.index("function navigate(")
    for call in ("VGNav.applyRole(", "VGNav.isBlocked(", "VGNav.applyFeatures("):
        assert call in INDEX
    assert "ADMIN_NAV" not in INDEX and "disabledNav" not in INDEX
    r = new_client().get("/static/nav-registry.js")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]


# ── behaviour, run in node against a minimal fake DOM ───────────────────────
_DOM = r"""
const els = [];
class El {
  constructor(tag) { this.tag = tag; this.style = {}; this.attrs = {}; this.children = []; this.textContent = ''; }
  setAttribute(k, v) { this.attrs[k] = v; }
  appendChild(c) { this.children.push(c); return c; }
  remove() { const i = els.indexOf(this); if (i >= 0) els.splice(i, 1); }
  before(n) { els.splice(els.indexOf(this), 0, n); }
}
const footer = new El('footer');
for (const page of PAGES) { const e = new El('div'); e.id = 'nav-' + page; els.push(e); }
for (const page of ['coworker', 'fileassistant']) els.find(e => e.id === 'nav-' + page).style.display = 'none';
els.push(footer);
const document = {
  getElementById: id => els.find(e => e.id === id) || null,
  querySelector: () => footer,
  createElement: tag => new El(tag),
  createElementNS: (_, tag) => new El(tag),
};
"""
_DUMP = r"""
const shown = () => els.filter(e => e !== footer && e.style.display !== 'none').map(e => e.id || '#' + e.textContent);
const links = () => els.filter(e => e.tag === 'a').map(e => ({id: e.id, href: e.attrs.href, label: e.children[1].textContent}));
"""


def _run(scenario: str):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    pages = json.dumps([e["page"] for e in _nav()])
    src = f"const PAGES = {pages};\n{_DOM}\n{JS}\n{_DUMP}\n{scenario}"
    out = subprocess.run([node, "-"], input=src, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


_ALL_ON = {"docreview": True, "coworker": True, "file_assistant": True, "plugins": []}


@pytest.mark.parametrize("is_admin", [True, False])
def test_role_visibility_without_plugins(is_admin):
    out = _run(f"VGNav.applyFeatures({json.dumps(_ALL_ON)}, {json.dumps(is_admin)});"
               "console.log(JSON.stringify({shown: shown(), count: els.length,"
               " blocked: PAGES.filter(p => VGNav.isBlocked(p, %s))}));" % json.dumps(is_admin))
    hidden = [] if is_admin else ["coworker", "fileassistant"]
    assert out["shown"] == [f"nav-{e['page']}" for e in _nav() if e["page"] not in hidden]
    assert out["blocked"] == hidden
    assert out["count"] == len(_nav()) + 1          # nothing added to the sidebar


def test_disabled_flags_hide_items_even_for_admin():
    off = {"docreview": False, "coworker": False, "file_assistant": False}
    out = _run(f"VGNav.applyFeatures({json.dumps(off)}, true); VGNav.applyRole(true);"
               "console.log(JSON.stringify({shown: shown(),"
               " blocked: PAGES.filter(p => VGNav.isBlocked(p, true))}));")
    assert not {"nav-docreview", "nav-coworker", "nav-fileassistant"} & set(out["shown"])
    assert out["blocked"] == ["coworker", "fileassistant"]     # docreview keeps its old behaviour


def test_plugin_entries_render_as_safe_links():
    evil = '<img src=x onerror=alert(1)>'
    nav = [{"id": "home", "page": "index", "label": evil, "admin_only": False},
           {"id": "adm", "page": "admin", "label": "Admin", "admin_only": True},
           {"id": "bad", "page": "../x", "label": "x"},
           {"id": 'a"b', "page": "ok", "label": "x"},
           {"id": "bad2", "page": "javascript:alert(1)", "label": "x"},
           None]
    features = dict(_ALL_ON, plugins=[
        {"id": "sample", "status": "loaded", "nav": nav},
        {"id": "../evil", "status": "loaded", "nav": nav},
        {"id": "off", "status": "disabled", "nav": nav},
        None])
    out = _run(f"const f = {json.dumps(features)};"
               "VGNav.applyFeatures(f, false); const first = shown();"
               "VGNav.applyRole(true); VGNav.applyFeatures(f, true);"       # idempotent
               "console.log(JSON.stringify({first, admin: shown(), links: links()}));")
    assert out["links"] == [
        {"id": "nav-p-sample-home", "href": "/static/p/sample/index.html", "label": evil},
        {"id": "nav-p-sample-adm", "href": "/static/p/sample/admin.html", "label": "Admin"}]
    assert out["first"][-2:] == ["#Plugin", "nav-p-sample-home"]
    assert out["admin"][-3:] == ["#Plugin", "nav-p-sample-home", "nav-p-sample-adm"]


def test_section_heading_hidden_when_no_entry_is_visible():
    features = {"plugins": [{"id": "sample", "status": "loaded",
                             "nav": [{"id": "adm", "page": "admin", "label": "A", "admin_only": True}]}]}
    out = _run(f"VGNav.applyFeatures({json.dumps(features)}, false); console.log(JSON.stringify(shown()));")
    assert "#Plugin" not in out and "nav-p-sample-adm" not in out
