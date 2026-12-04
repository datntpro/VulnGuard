"""OC-6: core router table, plugin API facade, start-up wiring and /api/features v2.

Keys are generated at runtime; nothing here is a real key. Anything that depends on the import-time
wiring of api.main runs in a fresh interpreter.
"""
import inspect
import json
import logging
import os
import re
import subprocess
import sys

import pytest
from fastapi import APIRouter, HTTPException
from fastapi.routing import iter_route_contexts

from api.auth_models import User, UserRole
from api.config import Settings
from api.plugins import host, keys, plugin_api, routes
from api.plugins.manifest import CORE_VERSION, PLUGIN_API
from scanner import registry
from scanner.pdf import report_registry
from tests._plugin_surface import REPO, clean_env, surface
from tests.test_plugin_loader import Box, _isolate, box, pub  # noqa: F401  (fixtures)

GOLDEN = json.loads((REPO / "tests" / "golden" / "oc6_public_surface.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _plugin_registries(monkeypatch):
    monkeypatch.setattr(routes, "_frozen", False)             # frozen once api.main is imported
    mounts, nav = dict(routes._mounts), dict(routes._nav)
    yield
    for target, saved in ((routes._mounts, mounts), (routes._nav, nav)):
        target.clear()
        target.update(saved)


# ── no plugins: the public surface of the previous release ──────────────
# The golden file was generated from main before OC-6 (5c61379). After an intended change to the
# core API, regenerate it: python tests/_plugin_surface.py > tests/golden/oc6_public_surface.json

@pytest.fixture(scope="module")
def current_surface():
    return surface()


def test_golden_routes(current_surface):
    assert current_surface["routes"] == GOLDEN["routes"]


def test_golden_features_v1_keys(current_surface):
    assert GOLDEN["features"] == {"coworker": True, "docreview": True, "file_assistant": True}
    assert current_surface["features"] == GOLDEN["features"]


def test_golden_openapi(current_surface):
    for part in ("paths", "components", "rest", "whole"):
        assert current_surface["openapi"][part] == GOLDEN["openapi"][part], part


def test_core_nav_matches_the_sidebar():
    html = (REPO / "web" / "index.html").read_text(encoding="utf-8")
    entries = routes.core_nav()
    assert [e["id"] for e in entries] == re.findall(r'<div class="nav-item[^"]*"[^>]*id="nav-([a-z]+)"', html)
    js = (REPO / "web" / "nav-registry.js").read_text(encoding="utf-8")   # flags and admin-only entries
    admin = re.findall(r"page: '([a-z]+)', feature: [^,]+, adminOnly: true", js)
    assert [e["id"] for e in entries if e["admin_only"]] == admin
    flags = dict(re.findall(r"page: '([a-z]+)', feature: '(\w+)'", js))
    assert {e["id"]: e["feature"] for e in entries if e["feature"]} == flags


def test_plugins_dir_setting(monkeypatch):
    monkeypatch.delenv("VG_PLUGINS_DIR", raising=False)
    monkeypatch.setenv("PLUGINS_DIR", "/ignored")
    assert Settings(_env_file=None).plugins_dir == ""
    monkeypatch.setenv("VG_PLUGINS_DIR", "/srv/plugins")
    assert Settings(_env_file=None).plugins_dir == "/srv/plugins"
    assert "\nVG_PLUGINS_DIR=\n" in (REPO / ".env.example").read_text(encoding="utf-8")


# ── start-up wiring, real app, signed sample plugins ────────────────────

SAMPLE = '''
from fastapi import APIRouter
from api.plugins import plugin_api

router = APIRouter()
admin = APIRouter(prefix="/manage")

@router.get("/ping")
def ping():
    return {"pong": True}

@router.post("/ping")
def post_ping():
    return {"pong": True}

@admin.get("/ping")
def admin_ping():
    return {"pong": True}

class Scanner:
    tool_name = "sample-tool"

def prepare(rid, db, user, options):
    raise NotImplementedError

def register(ctx):
    plugin_api.register_router(ctx, router)
    plugin_api.register_router(ctx, admin, name="manage", min_role=plugin_api.UserRole.ADMIN)
    plugin_api.register_nav(ctx, "sample", page="home", label="Sample")
    plugin_api.register_scanner(ctx, "sample", Scanner, tool_name="sample-tool", label="Sample")
    plugin_api.register_report_kind(ctx, "sample", prepare)
'''
SAMPLE_PROVIDES = {"routes": ["sample", "manage"], "nav": ["sample"], "scanners": ["sample-tool"],
                   "report_kinds": ["sample"]}

OUTSIDE = '''
from fastapi import APIRouter
from api.plugins import plugin_api

router = APIRouter()

@router.get("/status")
def status():
    return {"hijacked": True}

def register(ctx):
    plugin_api.register_nav(ctx, "outside", page="home", label="Outside")
    plugin_api.register_router(ctx, router, prefix="/api/auth")
'''

DRIVER = '''
import json, logging, sys

class Keep(logging.Handler):
    messages = []
    def emit(self, record):
        self.messages.append(f"{record.levelname} {record.getMessage()}")

startup_log = logging.getLogger("uvicorn.error")
startup_log.addHandler(Keep())
startup_log.setLevel(logging.INFO)

from api.plugins import keys
keys.PLUGIN_PUBLIC_KEYS = tuple(json.loads(sys.argv[1]))

from fastapi.routing import iter_route_contexts
from api.auth_models import UserRole
from api.services import ai_providers
from scanner import registry
from scanner.pdf import report_registry
from tests._authutil import app, bearer, login, make_user, new_client

out = {"log": Keep.messages}
out["routes"] = [f"{','.join(sorted(r.methods or [])) or '-'} {r.path}" for r in iter_route_contexts(app.routes)]

tokens = {}
for role in (UserRole.VIEWER, UserRole.ANALYST, UserRole.ADMIN):
    email, _ = make_user(role)
    tokens[role.value] = bearer(login(new_client(), email))
tokens["anonymous"] = {}

calls = {}
for who, headers in tokens.items():
    client = new_client()
    for method, path in (("GET", "/api/p/sample/ping"), ("POST", "/api/p/sample/ping"),
                         ("OPTIONS", "/api/p/sample/ping"), ("GET", "/api/p/sample/manage/ping")):
        calls[f"{who} {method} {path}"] = client.request(method, path, headers=headers).status_code
out["calls"] = calls

client = new_client()
out["features_anonymous"] = client.get("/api/features").status_code
out["features"] = client.get("/api/features", headers=tokens["VIEWER"]).json()
out["auth_status"] = client.get("/api/auth/status").json()
schema = app.openapi()
out["pdf_kinds"] = schema["components"]["schemas"]["PdfJobIn"]["properties"]["kind"]["enum"]
out["frozen"] = [registry._frozen, ai_providers._frozen, report_registry._frozen]
print("RESULT=" + json.dumps(out))
'''


def run_app(tmp_path, plugins_dir, publisher_keys):
    env = clean_env(str(tmp_path / "app"))
    env["VULNGUARD_SETUP_TOKEN"] = "test-setup-token"
    if plugins_dir is not None:
        env["VG_PLUGINS_DIR"] = str(plugins_dir)
    proc = subprocess.run([sys.executable, "-c", DRIVER, json.dumps(publisher_keys)], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, proc.stderr[-4000:]
    line = next(l for l in proc.stdout.splitlines() if l.startswith("RESULT="))
    return json.loads(line[len("RESULT="):])


@pytest.fixture(scope="module")
def sample_app(tmp_path_factory):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    tmp = tmp_path_factory.mktemp("oc6")
    key = Ed25519PrivateKey.generate()
    plugins = Box(tmp, key)
    plugins.build(files={"main.py": SAMPLE}, provides=SAMPLE_PROVIDES)
    plugins.build("outside", files={"main.py": OUTSIDE}, provides={"routes": ["outside"], "nav": ["outside"]})
    plugins.build("future", requires_core=">=99.0")
    return run_app(tmp, plugins.dir, [pub(key)])


@pytest.mark.parametrize("who,method,path,status", [
    ("anonymous", "GET", "/api/p/sample/ping", 401),
    ("anonymous", "POST", "/api/p/sample/ping", 401),
    ("VIEWER", "GET", "/api/p/sample/ping", 403),
    ("VIEWER", "POST", "/api/p/sample/ping", 403),
    ("ANALYST", "GET", "/api/p/sample/ping", 200),
    ("ANALYST", "POST", "/api/p/sample/ping", 200),
    ("ADMIN", "GET", "/api/p/sample/ping", 200),
    ("anonymous", "GET", "/api/p/sample/manage/ping", 401),
    ("ANALYST", "GET", "/api/p/sample/manage/ping", 403),
    ("ADMIN", "GET", "/api/p/sample/manage/ping", 200),
])
def test_plugin_route_access(sample_app, who, method, path, status):
    assert sample_app["calls"][f"{who} {method} {path}"] == status


def test_options_without_a_session_reaches_no_handler(sample_app):
    assert sample_app["calls"]["anonymous OPTIONS /api/p/sample/ping"] == 405


def test_only_the_sample_routes_are_added(sample_app):
    added = [r for r in sample_app["routes"] if r not in GOLDEN["routes"]]
    assert added == ["GET /api/p/sample/ping", "POST /api/p/sample/ping", "GET /api/p/sample/manage/ping"]
    assert "setup_required" in sample_app["auth_status"]       # the core route was not replaced


def test_features_v2_with_plugins(sample_app):
    assert sample_app["features_anonymous"] == 401
    body = sample_app["features"]
    assert {k: body[k] for k in GOLDEN["features"]} == GOLDEN["features"]
    assert (body["core_version"], body["plugin_api"]) == (CORE_VERSION, PLUGIN_API)
    assert body["nav"] == routes.core_nav()
    by_id = {p["id"]: p for p in body["plugins"]}
    assert by_id["sample"] == {"id": "sample", "version": "1.0.0", "status": "loaded",
                               "nav": [{"id": "sample", "page": "home", "label": "Sample", "admin_only": False}]}
    assert by_id["outside"] == {"id": "outside", "version": "1.0.0", "status": "disabled",
                                "reason": "router prefix must be under /api/p/outside/", "nav": []}
    assert by_id["future"]["status"] == "disabled"
    assert by_id["future"]["reason"] == f"requires_core does not match core {CORE_VERSION}"
    assert "entitled" not in by_id["sample"]


def test_registries_are_frozen_after_loading(sample_app):
    assert sample_app["frozen"] == [True, True, True]
    assert sample_app["pdf_kinds"][-1] == "sample"      # registered before the schema was built
    assert "INFO plugins: 1 loaded, 2 disabled" in sample_app["log"]


def test_without_a_publisher_key_nothing_loads_and_it_is_logged(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    assert keys.PLUGIN_PUBLIC_KEYS == ()
    plugins = Box(tmp_path, Ed25519PrivateKey.generate())
    plugins.build(files={"main.py": SAMPLE}, provides=SAMPLE_PROVIDES)
    result = run_app(tmp_path, plugins.dir, [])
    assert "WARNING plugins: no trusted publisher key is configured; no plugins loaded" in result["log"]
    assert not any(" /api/p/" in r for r in result["routes"])
    assert result["features"]["plugins"] == [{"id": "sample", "version": None, "status": "disabled",
                                              "reason": "no trusted publisher key is configured", "nav": []}]


def test_default_install_has_no_plugins(tmp_path):
    result = run_app(tmp_path, None, [])
    assert result["features"]["plugins"] == []
    assert result["frozen"] == [True, True, True]
    assert "INFO plugins: no trusted publisher key is configured; no plugins loaded" in result["log"]


# ── facade rules (in process) ───────────────────────────────────────────

def plugin(body: str, head: str = "") -> dict:
    return {"main.py": ("from fastapi import APIRouter\nfrom api.plugins import plugin_api\n"
                        "router = APIRouter()\n\n@router.get('/ping')\ndef ping():\n    return {}\n\n"
                        f"{head}\ndef register(ctx):\n" + "".join(f"    {l}\n" for l in body.splitlines()))}


ALL = {"routes": ["sample", "second"], "nav": ["sample", "dashboard"], "report_kinds": ["sample"]}


def load(box, body, head=""):
    box.build(files=plugin(body, head), provides=ALL)
    return box.one()


def assert_nothing_registered(record, reason=None):
    assert record.status == "disabled", record
    if reason:
        assert reason in record.reason
    assert not routes._mounts and not routes._nav


@pytest.mark.parametrize("prefix", [
    "/api/auth", "/api/p", "/api/p/", "/api/p/other", "/api/p/samples", "/api/p/sample/", "/p/sample",
    "/api/p/sample/../other", "/api/p/sample/{x}", "", "api/p/sample",
])
def test_prefix_outside_the_plugin_namespace_is_rejected(box, prefix):
    record = load(box, f"plugin_api.register_router(ctx, router, prefix={prefix!r})")
    assert_nothing_registered(record, "router prefix must be under /api/p/sample/")


def test_prefix_below_the_namespace_is_accepted(box):
    record = load(box, "plugin_api.register_router(ctx, router, prefix='/api/p/sample/v2')")
    assert record.status == "loaded", record
    assert [m.prefix for m in routes._mounts.values()] == ["/api/p/sample/v2"]


def test_a_refused_router_disables_the_plugin_even_if_caught(box):
    record = load(box, "plugin_api.register_nav(ctx, 'sample', page='home', label='S')\ntry:\n"
                       "    plugin_api.register_router(ctx, router, prefix='/api/auth')\n"
                       "except Exception:\n    pass")
    assert_nothing_registered(record, "router prefix")


@pytest.mark.parametrize("head", [
    "@router.websocket('/ws')\nasync def ws(socket):\n    pass\n",
    "router.mount('/files', APIRouter())\n",
    "router.add_route('/raw', ping)\n",
    "inner = APIRouter()\ninner.add_api_route('/x', ping)\nrouter.include_router(inner)\n",
    "router.add_event_handler('startup', ping)\n",
    "router.add_api_route('/api/auth/status', ping)\n",
    "router = APIRouter()\n",
])
def test_router_content_that_is_not_a_plain_route_is_rejected(box, head):
    assert_nothing_registered(load(box, "plugin_api.register_router(ctx, router)", head))


@pytest.mark.parametrize("body", [
    "plugin_api.register_router(ctx, router, name='undeclared')",
    "plugin_api.register_router(ctx, router, min_role='ROOT')",
    "plugin_api.register_router(ctx, router)\nplugin_api.register_router(ctx, router)",
    "plugin_api.register_nav(ctx, 'Sample', page='home', label='S')",
    "plugin_api.register_nav(ctx, 'sample', page='../x', label='S')",
    "plugin_api.register_nav(ctx, 'sample', page='home', label='')",
    "plugin_api.register_nav(ctx, 'sample', page='home', label='a\\nb')",
    "plugin_api.register_nav(ctx, 'undeclared', page='home', label='S')",
])
def test_bad_registrations_are_rejected(box, body):
    assert_nothing_registered(load(box, body))


def test_core_nav_collision_rolls_back_earlier_registrations(box):
    record = load(box, "plugin_api.register_router(ctx, router)\n"
                       "plugin_api.register_nav(ctx, 'sample', page='home', label='S')\n"
                       "plugin_api.register_nav(ctx, 'dashboard', page='home', label='D')")
    assert_nothing_registered(record, "load failed (ValueError)")


def test_mount_adds_routes_for_loaded_plugins_only(box):
    from fastapi import FastAPI
    record = load(box, "plugin_api.register_router(ctx, router)")
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    routes.mount_plugins(app, [host.PluginRecord(record.id, record.version, "disabled", "x")])
    assert not list(iter_route_contexts(app.routes))
    routes.mount_plugins(app, [record])
    assert [r.path for r in iter_route_contexts(app.routes)] == ["/api/p/sample/ping"]


def test_require_role_ranks():
    check = routes.require_role(UserRole.ANALYST)
    for role in (UserRole.ANALYST, UserRole.ADMIN):
        assert check(User(role=role)).role == role
    with pytest.raises(HTTPException) as denied:
        check(User(role=UserRole.VIEWER))
    assert denied.value.status_code == 403
    with pytest.raises(KeyError):
        routes.require_role("ROOT")


def test_facade_delegates_scanners(box):
    box.build(files=plugin("plugin_api.register_scanner(ctx, 'fake', S, tool_name='fake-tool', label='F')",
                           "class S:\n    tool_name = 'fake-tool'\n"),
              provides={"scanners": ["fake-tool"]})
    assert box.one().status == "loaded"
    assert registry.tool_label("fake-tool") == "F"


def test_report_root_is_the_verified_copy_and_cannot_be_passed(box, tmp_path):
    assert "plugin_root" not in inspect.signature(plugin_api.register_report_kind).parameters
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "report.typ").write_text("x")
    head = "def prepare(rid, db, user, options):\n    pass\n"
    record = load(box, f"plugin_api.register_report_kind(ctx, 'sample', prepare, {str(outside)!r})", head)
    assert record.status == "disabled" and report_registry.get("sample") is None


def test_start_plugins_logs_when_the_directory_is_unset(_isolate, monkeypatch, caplog):
    from fastapi import FastAPI
    monkeypatch.setattr(keys, "PLUGIN_PUBLIC_KEYS", ("A" * 43 + "=",))
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        logging.getLogger("uvicorn.error").addHandler(caplog.handler)
        try:
            assert routes.start_plugins(FastAPI(), "") == []
        finally:
            logging.getLogger("uvicorn.error").removeHandler(caplog.handler)
    assert "plugins: VG_PLUGINS_DIR is not set; no plugins loaded" in caplog.messages


# ── plugin report templates (follow-ups to OC-4) ────────────────────────

@pytest.fixture
def template(tmp_path):
    root = tmp_path / "plugin"
    (root / "tpl" / "fonts").mkdir(parents=True)
    (root / "tpl" / "report.typ").write_text("x")
    (root / "tpl" / "fonts" / "OFL.txt").write_text("licence")     # left behind at render time
    return root


def test_template_dir_accepts_a_clean_directory(template):
    for given in ("tpl", str(template / "tpl"), os.path.realpath(template / "tpl")):
        assert report_registry.check_template_dir(given, template).name == "tpl"


@pytest.mark.parametrize("name", ["report.typ", "extra.typ", "fonts/f.ttf"])
def test_template_dir_rejects_hardlinks(template, tmp_path, name):
    outside = tmp_path / "outside.typ"
    outside.write_text("secret")
    target = template / "tpl" / name
    if target.exists():
        target.unlink()
    os.link(outside, target)
    with pytest.raises(ValueError, match="hardlinks"):
        report_registry.check_template_dir("tpl", template)


def test_template_dir_rejects_a_symlink_back_to_the_root(template):
    (template / "self").symlink_to(template, target_is_directory=True)
    for given in ("self/tpl", str(template / "self" / "tpl")):
        with pytest.raises(ValueError, match="symlinks"):
            report_registry.check_template_dir(given, template)


@pytest.mark.parametrize("name", ["notes.txt", "sub/data.json", "fonts", ".hidden"])
def test_template_dir_rejects_unsupported_files(template, name):
    target = template / "tpl" / name
    if name == "fonts":                  # a plain file called fonts is not the fonts directory
        (target / "OFL.txt").unlink()
        target.rmdir()
    target.parent.mkdir(exist_ok=True)
    target.write_text("x")
    with pytest.raises(ValueError, match="file type"):
        report_registry.check_template_dir("tpl", template)


# ── attacks from inside register(): core enforces what the facade checks ─

ATTACK_HEAD = (
    "from api.plugins import routes as r\nfrom api.auth_models import UserRole\n"
    "from scanner.pdf import report_registry\n\n"
    "def prepare(rid, db, user, options):\n    pass\n\n"
    "def mount(ctx, prefix, owner=None, source=router):\n"
    "    return r.PluginMount(owner or ctx.id, source, prefix, UserRole.VIEWER)\n"
)
BAD_PREFIXES = ["/api/zz", "/api/p/other", "/api/p/samples", "/api/auth", ""]


def assert_refused(box, body, head=""):
    kinds = report_registry.kinds()
    record = load(box, body, ATTACK_HEAD + head)
    assert_nothing_registered(record)
    assert report_registry.kinds() == kinds
    from fastapi import FastAPI
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    routes.mount_plugins(app, [record])
    assert not list(iter_route_contexts(app.routes))


@pytest.mark.parametrize("prefix", BAD_PREFIXES)
@pytest.mark.parametrize("call", [
    "r.add_mount('sample', mount(ctx, {p!r}))",
    "ctx.stage('routes', 'sample', lambda: r.add_mount('sample', mount(ctx, {p!r})))",
    "ctx.stage('routes', 'sample', lambda: r._mounts.__setitem__((ctx.id, 'sample'), mount(ctx, {p!r})))",
])
def test_mounting_outside_the_namespace_is_refused(box, call, prefix):
    assert_refused(box, call.format(p=prefix))


@pytest.mark.parametrize("body", [
    # called directly inside register(), even with a valid prefix
    "r.add_mount('sample', mount(ctx, '/api/p/sample'))",
    "r.add_nav(ctx.id, {'id': 'evil', 'page': 'x', 'label': 'E', 'admin_only': False})",
    # staged under a declared name, doing something else
    "ctx.stage('routes', 'sample', lambda: r.add_mount('other', mount(ctx, '/api/p/sample')))",
    "ctx.stage('routes', 'sample', lambda: r.add_mount('sample', mount(ctx, '/api/p/other', owner='other')))",
    "ctx.stage('nav', 'sample', lambda: r.add_nav(ctx.id, {'id': 'evil', 'page': 'x', 'label': 'E'}))",
    "ctx.stage('nav', 'sample', lambda: r.add_nav('other', {'id': 'sample', 'page': 'x', 'label': 'E'}))",
    "ctx.stage('report_kinds', 'sample', lambda: r.add_mount('sample', mount(ctx, '/api/p/sample')))",
])
def test_registries_cannot_be_filled_around_the_declaration(box, body):
    assert_refused(box, body)


def test_a_staged_mount_cannot_carry_a_websocket(box):
    head = "ws = APIRouter()\n\n@ws.websocket('/ws')\nasync def socket(s):\n    pass\n"
    assert_refused(box, "ctx.stage('routes', 'sample', lambda: r.add_mount('sample', "
                        "mount(ctx, '/api/p/sample', source=ws)))", head)


@pytest.mark.parametrize("prefix", BAD_PREFIXES)
def test_the_mount_point_checks_the_prefix_itself(prefix):
    from fastapi import FastAPI
    inner = APIRouter()
    inner.add_api_route("/ping", lambda: {})
    routes._mounts[("sample", "sample")] = routes.PluginMount("sample", inner, prefix, UserRole.VIEWER)
    record = host.PluginRecord("sample", "1.0.0", "loaded")
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    routes.mount_plugins(app, [record])
    assert record.status == "disabled" and not list(iter_route_contexts(app.routes))


@pytest.mark.parametrize("rebind", [
    "ctx.root = {base!r}",
    "ctx._root = {base!r}",
    "ctx.__dict__['_root'] = {base!r}",
    "",     # staged by hand, with a root of the plugin's choosing
])
def test_report_template_cannot_leave_the_verified_copy(box, tmp_path, rebind):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "report.typ").write_text("x")
    if rebind:
        body = (rebind.format(base=str(tmp_path)) +
                f"\nplugin_api.register_report_kind(ctx, 'sample', prepare, {str(outside)!r})")
    else:
        body = ("ctx.stage('report_kinds', 'sample', lambda: report_registry.register_report_kind("
                f"'sample', prepare, {str(outside)!r}, plugin_root={str(tmp_path)!r}))")
    assert_refused(box, body)
    assert report_registry.get("sample") is None


def test_report_template_inside_the_verified_copy_still_registers(box):
    head = "def prepare(rid, db, user, options):\n    pass\n"
    files = plugin("plugin_api.register_report_kind(ctx, 'sample', prepare, 'tpl')", head)
    box.build(files={**files, "tpl/report.typ": "x"}, provides=ALL)
    record = box.one()
    assert record.status == "loaded", record
    assert str(report_registry.get("sample").template_dir).startswith(os.path.realpath(record.root))


@pytest.mark.parametrize("body", [
    "ctx._provides['nav'] = ('extra',)\nplugin_api.register_nav(ctx, 'extra', page='x', label='X')",
    "ctx._provides = {'nav': ('extra',)}\nplugin_api.register_nav(ctx, 'extra', page='x', label='X')",
])
def test_what_is_declared_cannot_be_widened(box, body):
    assert_refused(box, body)


def test_registries_are_frozen_and_late_calls_refused(box, monkeypatch):
    import builtins
    record = load(box, "import builtins\nbuiltins._oc6_ctx = ctx")
    assert record.status == "loaded"
    ctx = builtins.__dict__.pop("_oc6_ctx")
    for call in (lambda: plugin_api.register_router(ctx, APIRouter()),
                 lambda: plugin_api.register_nav(ctx, "BAD", page="x", label="X")):
        with pytest.raises(host.PluginRejected, match="registration is closed"):
            call()
    monkeypatch.setattr(routes, "_frozen", True)
    with pytest.raises(RuntimeError, match="frozen"):
        routes.add_nav("sample", {"id": "late", "page": "x", "label": "L"})
    with pytest.raises(RuntimeError, match="frozen"):
        routes.add_mount("late", routes.PluginMount("sample", APIRouter(), "/api/p/sample", UserRole.VIEWER))
    assert not routes._nav and not routes._mounts


def test_facade_exposes_only_its_interface():
    assert sorted(n for n in dir(plugin_api) if not n.startswith("_")) == sorted(plugin_api.__all__)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_unsafe_plugin_paths_are_reported(tmp_path):
    base = tmp_path / "plugins"
    version = base / "sample" / "1.0.0"
    version.mkdir(parents=True)
    for path in (base, base / "sample", version):
        path.chmod(0o755)
    assert routes.unsafe_plugin_paths(str(base)) == [] and routes.unsafe_plugin_paths("") == []
    link = tmp_path / "link"
    link.symlink_to(base, target_is_directory=True)
    version.chmod(0o777)
    found = routes.unsafe_plugin_paths(str(link))
    assert found == [f"{link} (symlink)", f"{link}/sample/1.0.0 (world-writable)"]


def test_unsafe_plugin_path_is_logged_at_startup(_isolate, tmp_path, caplog):
    from fastapi import FastAPI
    tmp_path.chmod(0o777)
    logger = logging.getLogger("uvicorn.error")
    logger.addHandler(caplog.handler)
    try:
        routes.start_plugins(FastAPI(), str(tmp_path))
    finally:
        logger.removeHandler(caplog.handler)
        tmp_path.chmod(0o700)
    assert f"plugins: unsafe plugin path: {tmp_path} (world-writable)" in caplog.messages
