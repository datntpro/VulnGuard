"""OC-5: plugin loader behaviour. Keys are generated at runtime; nothing here is a real key."""
import base64
import builtins
import hashlib
import json
import os
import re
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from api.plugins import host, keys, manifest as manifest_mod, state
from api.services import ai_providers
from scanner import registry
from scanner.knowledge import updater
from scanner.pdf import report_registry
from scanner.signing import is_safe_public_key

REPO = Path(__file__).resolve().parents[1]
CODE = "def register(ctx):\n    pass\n"


def pub(key) -> str:
    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def sign(key, data: bytes) -> bytes:
    return base64.b64encode(key.sign(data))


class Box:
    """A plugins directory, a state file and a throwaway publisher key."""

    def __init__(self, tmp_path: Path, key):
        self.dir = tmp_path / "plugins"
        self.dir.mkdir()
        self.state = str(tmp_path / "state" / "plugin_state.json")
        self.key = key

    def build(self, plugin_id="sample", version="1.0.0", files=None, key=None, raw=None, listed=None,
              **fields) -> Path:
        """Write and sign a plugin. `listed` replaces the manifest's "files" without writing them."""
        files = {"main.py": CODE} if files is None else files
        root = self.dir / plugin_id / version
        root.mkdir(parents=True, exist_ok=True)
        hashes = {}
        for rel, text in files.items():
            data = text.encode() if isinstance(text, str) else text
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(data)
            hashes[rel] = hashlib.sha256(data).hexdigest()
        doc = {"schema": 1, "id": plugin_id, "version": version, "plugin_api": 1,
               "requires_core": ">=1.0.0,<2.0", "publisher": "vulnguard", "entry": "main:register",
               "files": hashes, "permissions": [], "provides": {}}
        doc.update(fields)
        if listed is not None:
            doc["files"] = listed
        self.write_manifest(root, json.dumps(doc).encode() if raw is None else raw, key)
        return root

    def write_manifest(self, root: Path, raw: bytes, key=None):
        (root / manifest_mod.MANIFEST_NAME).write_bytes(raw)
        (root / manifest_mod.SIG_NAME).write_bytes(sign(key or self.key, raw))

    def load(self):
        for name in [m for m in sys.modules if m.startswith(host.MODULE_PREFIX)]:
            del sys.modules[name]                      # each call acts like a fresh process
        return host.load_all(str(self.dir), self.state)

    def one(self):
        records = self.load()
        assert len(records) == 1, records
        return records[0]


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    for module in (registry, ai_providers, report_registry):    # frozen once api.main is imported
        monkeypatch.setattr(module, "_frozen", False)
    snapshot = host._core_snapshot()
    yield
    host._core_restore(snapshot)
    for name in [m for m in sys.modules if m.startswith(host.MODULE_PREFIX)]:
        del sys.modules[name]


@pytest.fixture
def box(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(keys, "PLUGIN_PUBLIC_KEYS", (pub(key),))
    return Box(tmp_path, key)


def entry(body: str) -> dict:
    return {"main.py": "def register(ctx):\n" + "".join(f"    {line}\n" for line in body.splitlines())}


SCANNER_BODY = """class Fake:
    tool_name = "fake-tool"
ctx.register_scanner("fake", Fake, tool_name="fake-tool", label="Fake")"""


# ── no plugins: behaviour unchanged ─────────────────────────────────────

@pytest.mark.parametrize("value", [None, "", "   "])
def test_unset_or_empty_dir_loads_nothing(monkeypatch, value):
    if value is None:
        monkeypatch.delenv(host.ENV_PLUGINS_DIR, raising=False)
    else:
        monkeypatch.setenv(host.ENV_PLUGINS_DIR, value)
    before = host._core_snapshot()
    assert host.load_all() == []
    assert host._core_snapshot() == before


def test_empty_or_missing_directory(tmp_path):
    assert host.load_all(str(tmp_path), str(tmp_path / "s.json")) == []
    assert host.load_all(str(tmp_path / "nope"), str(tmp_path / "s.json")) == []
    assert not (tmp_path / "s.json").exists()


def test_env_directory_is_used(box, monkeypatch):
    box.build()
    monkeypatch.setenv(host.ENV_PLUGINS_DIR, str(box.dir))
    assert [r.status for r in host.load_all(state_path=box.state)] == ["loaded"]


def test_shipped_keys_are_public_keys_distinct_from_kb_keys():
    for key in keys.PLUGIN_PUBLIC_KEYS:
        assert len(base64.b64decode(key, validate=True)) == 32
        assert is_safe_public_key(key)
    assert not set(keys.PLUGIN_PUBLIC_KEYS) & set(updater.KB_PUBLIC_KEYS)


def test_core_version_matches_the_app():
    source = (REPO / "api" / "main.py").read_text()
    assert re.search(r'^\s*version="([^"]+)",', source, re.M).group(1) == manifest_mod.CORE_VERSION


# ── loading ─────────────────────────────────────────────────────────────

def test_loads_signed_plugin_from_a_private_copy(box):
    files = {"__init__.py": "NAME = 'pkg'\n", "util/__init__.py": "", "util/h.py": "V = 7\n",
             "main.py": "from . import NAME\nfrom .util.h import V\n\n"
                        "def register(ctx):\n    assert (NAME, V, ctx.id) == ('pkg', 7, 'sample')\n"}
    source = box.build(files=files, permissions=["net"])
    path_before = list(sys.path)
    record = box.one()
    assert (record.status, record.version, record.permissions) == ("loaded", "1.0.0", ("net",))
    assert record.root != str(source) and os.path.isfile(os.path.join(record.root, "util", "h.py"))
    if os.name == "posix":
        assert os.stat(record.root).st_mode & 0o777 == 0o700
    assert sys.modules["vg_plugin_sample.main"].__file__.startswith(record.root)
    assert sys.path == path_before
    assert state.read_state(box.state) == {"sample": "1.0.0"}


def test_registers_scanner_and_ai_provider(box):
    body = SCANNER_BODY + """
ctx.register_ai_provider("fake_ai", family_fn=lambda s: ("m", "openai"), client_builder=lambda c, h: None)"""
    box.build(files=entry(body), provides={"scanners": ["fake-tool"], "ai_providers": ["fake_ai"]})
    record = box.one()
    assert record.status == "loaded", record.reason
    assert record.registered == {"scanners": ["fake-tool"], "ai_providers": ["fake_ai"]}
    assert registry.tool_label("fake-tool") == "Fake" and "FAKE" in registry.scanner_map()
    assert ai_providers.get("fake_ai") is not None


def test_stage_extension_point_applies_after_register(box):
    body = """import builtins
from api.services import ai_providers
def apply():
    builtins.__dict__.setdefault("_vg_stage", []).append(1)
    ai_providers.register_provider("staged", family_fn=print, client_builder=print)
ctx.stage("ai_providers", "staged", apply)
assert ai_providers.get("staged") is None"""
    box.build(files=entry(body), provides={"ai_providers": ["staged"]})
    try:
        assert box.one().registered == {"ai_providers": ["staged"]}
        assert builtins.__dict__["_vg_stage"] == [1]
    finally:
        builtins.__dict__.pop("_vg_stage", None)


@pytest.mark.parametrize("fields", [{"plugin_api": 2}, {"requires_core": ">=2.0"},
                                    {"requires_core": "==1.*"}, {"requires_core": ""}])
def test_incompatible_plugin_is_disabled(box, fields):
    box.build(**fields)
    record = box.one()
    assert record.status == "disabled" and record.reason
    assert not os.path.exists(box.state)


def test_incompatible_top_version_does_not_fall_back(box):
    box.build(version="1.0.0")
    box.build(version="1.1.0", requires_core=">=9")
    assert (box.one().version, box.one().status) == ("1.1.0", "disabled")


@pytest.mark.parametrize("spec,ok", [(">=1.0", True), ("~=1.0", True), ("~=1.0.0", True),
                                     ("!=1.0.0", False), ("<1", False), (">0.9, <=1.0.0", True),
                                     ("==1.0", True), (">1.0.0", False)])
def test_core_specifiers(spec, ok):
    assert manifest_mod.core_satisfies(spec, "1.0.0") is ok


def test_registers_report_kind_with_template_from_the_verified_copy(box):
    body = "ctx.register_report_kind('plug_kind', lambda *a: None, 'tpl')"
    box.build(files={**entry(body), "tpl/report.typ": "ok\n"}, provides={"report_kinds": ["plug_kind"]})
    record = box.one()
    assert record.status == "loaded", record.reason
    registered = report_registry.get("plug_kind")
    assert registered.template_dir == Path(record.root).resolve() / "tpl"


@pytest.mark.parametrize("kind,template", [("scan", "None"), ("plug_kind", "'..'"),
                                           ("plug_kind", "'/etc'"), ("plug_kind", "'missing'")])
def test_refused_report_kind(box, kind, template):
    before = host._core_snapshot()
    box.build(files=entry(f"ctx.register_report_kind('{kind}', lambda *a: None, {template})"),
              provides={"report_kinds": [kind]})
    assert box.one().status == "disabled"
    assert host._core_snapshot() == before


# ── robustness ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("files", [
    {"main.py": "def register(ctx):\n    raise RuntimeError('boom\\nSECOND-LINE-DETAIL')\n"},
    {"main.py": "raise ImportError('x')\n"},
    {"main.py": "def register(ctx):\n    raise SystemExit(3)\n"},
    {"main.py": "def (:\n"},
    {"main.py": "X = 1\n"},                                         # no register()
])
def test_failing_plugin_is_disabled_and_the_rest_load(box, files, caplog):
    box.build("broken", files=files)
    box.build("sample")
    records = {r.id: r for r in box.load()}
    assert records["broken"].status == "disabled" and "load failed" in records["broken"].reason
    assert records["sample"].status == "loaded"
    assert "SECOND-LINE-DETAIL" not in caplog.text
    assert state.read_state(box.state) == {"sample": "1.0.0"}
    assert not [m for m in sys.modules if m.startswith("vg_plugin_broken")]


@pytest.mark.parametrize("body,provides", [
    (SCANNER_BODY, {}),                                                      # not declared
    ("try:\n    ctx.stage('nav', 'x', lambda: None)\nexcept Exception:\n    pass", {}),  # swallowed
    (SCANNER_BODY.replace("fake-tool", "bandit"), {"scanners": ["bandit"]}),   # collides with core
    (SCANNER_BODY + "\nctx.register_ai_provider('openai', family_fn=None, client_builder=None)",
     {"scanners": ["fake-tool"], "ai_providers": ["openai"]}),                 # second one collides
    (SCANNER_BODY + "\nraise RuntimeError('after')", {"scanners": ["fake-tool"]}),
    (SCANNER_BODY + "\nctx.register_scanner('fake', Fake, tool_name='fake-tool', label='x')",
     {"scanners": ["fake-tool"]}),                                             # twice
    ("from scanner import registry\nclass F:\n    tool_name = 'sneaky'\n"
     "registry.register_scanner('SAST', F, tool_name='sneaky', label='s')", {}),  # bypasses ctx
    ("from api.services import ai_providers\nai_providers._REGISTRY.pop('openai')", {}),
])
def test_bad_registration_rejects_plugin_and_leaves_core_unchanged(box, body, provides):
    before = host._core_snapshot()
    maps = (registry.scanner_map(), registry.tool_labels())
    box.build(files=entry(body), provides=provides)
    record = box.one()
    assert record.status == "disabled", record
    assert host._core_snapshot() == before
    assert registry.scanner_map() is maps[0] and registry.tool_labels() is maps[1]
    assert not os.path.exists(box.state)


def test_failed_apply_undoes_earlier_staged_registrations(box):
    body = """import builtins
log = builtins.__dict__.setdefault("_vg_log", [])
from api.services import ai_providers
def first():
    log.append("apply")
    ai_providers.register_provider("a", family_fn=print, client_builder=print)
    return lambda: log.append("undo")
def second():
    raise ValueError("collision")
ctx.stage("ai_providers", "a", first)
ctx.stage("nav", "b", second)"""
    box.build(files=entry(body), provides={"ai_providers": ["a"], "nav": ["b"]})
    try:
        assert box.one().status == "disabled"
        assert builtins.__dict__["_vg_log"] == ["apply", "undo"]
        assert ai_providers.get("a") is None
    finally:
        builtins.__dict__.pop("_vg_log", None)


def test_context_is_closed_after_register(box):
    box.build(files={"main.py": "SAVED = []\ndef register(ctx):\n    SAVED.append(ctx)\n"},
              provides={"nav": ["late"]})
    assert box.one().status == "loaded"
    ctx = sys.modules["vg_plugin_sample.main"].SAVED[0]
    with pytest.raises(host.PluginRejected):
        ctx.stage("nav", "late", lambda: None)


def test_second_load_in_one_process_is_refused(box):
    box.build()
    assert box.one().status == "loaded"
    assert host.load_all(str(box.dir), box.state)[0].reason == "already loaded in this process"
    assert "vg_plugin_sample.main" in sys.modules


def test_unwritable_state_disables_the_plugin(box, monkeypatch):
    box.build(files=entry(SCANNER_BODY), provides={"scanners": ["fake-tool"]})

    def fail(*_a):
        raise OSError("read-only")

    monkeypatch.setattr(state, "record_version", fail)
    assert box.one().status == "disabled"
    assert "FAKE" not in registry.scanner_map()


def test_default_state_path_is_under_storage():
    from api.config import settings
    assert host._default_state_path() == os.path.join(settings.storage_dir, "plugin_state.json")


def test_state_never_lowers(tmp_path):
    path = str(tmp_path / "s.json")
    state.record_version(path, "aa", "2.0.0")
    state.record_version(path, "bb", "1.0.0")
    state.record_version(path, "aa", "1.0.0")
    assert state.read_state(path) == {"aa": "2.0.0", "bb": "1.0.0"}
    assert [p.name for p in tmp_path.iterdir()] == ["s.json"]
