"""OC-5: attacks on the plugin signature, payload, versioning and paths. Throwaway keys only."""
import base64
import json
import os
import subprocess
import sys
import textwrap

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from api.plugins import host, keys, manifest as manifest_mod, state
from api.services import ai_providers
from scanner import registry
from scanner.knowledge import updater
from scanner.pdf import report_registry
from scanner.signing import is_safe_public_key, verify_ed25519
from tests.test_plugin_loader import CODE, REPO, Box, _isolate, box, pub, sign  # noqa: F401

MANIFEST, SIG = manifest_mod.MANIFEST_NAME, manifest_mod.SIG_NAME
H = "0" * 64


def rejected(box, contains=None):
    record = box.one()
    assert record.status == "disabled", record
    if contains:
        assert contains in record.reason, record.reason
    assert not os.path.exists(box.state)
    assert not [m for m in sys.modules if m.startswith(host.MODULE_PREFIX)]
    return record


def edit(root, change):
    """Rewrite the manifest WITHOUT re-signing it."""
    raw = (root / MANIFEST).read_bytes()
    (root / MANIFEST).write_bytes(change(raw))


# ── tampered manifest ───────────────────────────────────────────────────

@pytest.mark.parametrize("change", [
    lambda raw: bytes([raw[0]]) + bytes([raw[1] ^ 1]) + raw[2:],
    lambda raw: raw + b" ",
    lambda raw: raw.replace(b'"version": "1.0.0"', b'"version": "1.0.1"'),
    lambda raw: json.dumps({**json.loads(raw), "files": {"main.py": H}}).encode(),
], ids=["byte", "whitespace", "version", "file-hash"])
def test_tampered_manifest(box, change):
    edit(box.build(), change)
    rejected(box, "invalid signature")


def test_signature_is_checked_before_parsing(box, monkeypatch):
    edit(box.build(), lambda raw: b"{not json")
    monkeypatch.setattr(host, "parse_manifest", lambda raw: pytest.fail("parsed unauthenticated bytes"))
    rejected(box, "invalid signature")


# ── tampered payload ────────────────────────────────────────────────────

@pytest.mark.parametrize("attack", [
    lambda r: (r / "main.py").write_text(CODE + "# changed\n"),
    lambda r: (r / "extra.py").write_text("X = 1\n"),
    lambda r: (r / "evil.pth").write_text("import os\n"),
    lambda r: (r / "__init__.py").write_text("X = 1\n"),
    lambda r: ((r / "__pycache__").mkdir(), (r / "__pycache__" / "main.pyc").write_bytes(b"x")),
    lambda r: (r / "main.py").unlink(),
], ids=["modified", "extra-py", "extra-pth", "extra-init", "extra-pyc", "deleted"])
def test_tampered_payload(box, attack):
    attack(box.build())
    rejected(box)


# ── wrong key ───────────────────────────────────────────────────────────

def test_random_key(box):
    box.build(key=Ed25519PrivateKey.generate())
    rejected(box, "invalid signature")


def test_kb_key_cannot_sign_plugins(box, monkeypatch):
    kb = Ed25519PrivateKey.generate()
    monkeypatch.setattr(updater, "KB_PUBLIC_KEYS", [pub(kb)])
    box.build(key=kb)
    rejected(box, "invalid signature")


def test_plugin_key_cannot_sign_the_kb(box, monkeypatch):
    monkeypatch.setattr(updater, "KB_PUBLIC_KEYS", [pub(Ed25519PrivateKey.generate())])
    assert not updater.verify_manifest_signature(b"kb", sign(box.key, b"kb"))
    kb = Ed25519PrivateKey.generate()
    monkeypatch.setattr(updater, "KB_PUBLIC_KEYS", [pub(kb)])
    assert updater.verify_manifest_signature(b"kb", sign(kb, b"kb"))


def test_signature_of_another_plugin(box):
    a = box.build("alpha")
    b = box.build("beta")
    (b / SIG).write_bytes((a / SIG).read_bytes())
    records = {r.id: r.status for r in box.load()}
    assert records == {"alpha": "loaded", "beta": "disabled"}


def test_whole_plugin_copied_under_another_id(box):
    a = box.build("alpha")
    a.parent.rename(box.dir / "beta")
    rejected(box, "does not match the directory")


@pytest.mark.parametrize("sig", [b"", b"AAAA", b"!!not base64!!", b"A" * 2000, None],
                         ids=["empty", "truncated", "not-base64", "oversized", "missing"])
def test_bad_signature_file(box, sig):
    root = box.build()
    if sig is None:
        (root / SIG).unlink()
    else:
        (root / SIG).write_bytes(sig)
    rejected(box)


def test_truncated_real_signature(box):
    root = box.build()
    (root / SIG).write_bytes((root / SIG).read_bytes()[:-8])
    rejected(box, "invalid signature")


@pytest.mark.parametrize("trusted", [(), ("",), ("not-a-key",), (base64.b64encode(b"short").decode(),)])
def test_empty_or_placeholder_key_list_loads_nothing(box, monkeypatch, trusted):
    box.build()
    monkeypatch.setattr(keys, "PLUGIN_PUBLIC_KEYS", trusted)
    rejected(box)


def test_rotation_both_keys_verify(box, monkeypatch):
    second = Ed25519PrivateKey.generate()
    monkeypatch.setattr(keys, "PLUGIN_PUBLIC_KEYS", (pub(box.key), pub(second)))
    box.build("alpha")
    box.build("beta", key=second)
    assert [r.status for r in box.load()] == ["loaded", "loaded"]


def test_verify_helper_skips_malformed_keys():
    key = Ed25519PrivateKey.generate()
    assert verify_ed25519(b"d", sign(key, b"d") + b"\n", ["%%%", "", pub(key)])
    assert not verify_ed25519(b"e", sign(key, b"d"), [pub(key)])


# ── small-order keys and non-canonical encodings ────────────────────────

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P


def _add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def _mul(n, point):
    out = (0, 1)
    while n:
        if n & 1:
            out = _add(out, point)
        point, n = _add(point, point), n >> 1
    return out


def _x_for(y):
    xx = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    return x if (x * x - xx) % P == 0 else None


def _encode(point):
    return (point[1] | (point[0] & 1) << 255).to_bytes(32, "little")


def _small_order_points():
    """Derived from the curve equation, independently of the list in scanner/signing.py:
    L times any point lands in the 8-element torsion subgroup."""
    found, y = set(), 2
    while len(found) < 8:
        x = _x_for(y)
        if x is not None:
            torsion = _mul(L, (x, y))
            found.update(_mul(i, torsion) for i in range(8))
        y += 1
    return sorted(found)


def _small_order_encodings():
    out = {_encode(point) for point in _small_order_points()}
    out |= {raw[:31] + bytes([raw[31] ^ 0x80]) for raw in set(out)}        # flipped sign bit
    for y in (0, 1):                                                       # y + p still fits 255 bits
        out |= {(y + P | sign << 255).to_bytes(32, "little") for sign in (0, 1)}
    return sorted(out)


SMALL_ORDER = _small_order_encodings()
ZERO_KEY = base64.b64encode(bytes(32)).decode()
IDENTITY = (1).to_bytes(32, "little")


def test_the_eight_small_order_points_are_rejected():
    points = _small_order_points()
    assert len(points) == 8 and all(_mul(8, p) == (0, 1) for p in points)
    for raw in SMALL_ORDER:
        assert not is_safe_public_key(base64.b64encode(raw).decode()), raw.hex()


@pytest.mark.parametrize("raw", SMALL_ORDER, ids=lambda raw: raw.hex()[:8] + raw.hex()[-2:])
def test_small_order_key_verifies_no_forgery(raw):
    key = [base64.b64encode(raw).decode()]
    for r in [bytes(32), IDENTITY, raw, *SMALL_ORDER]:
        for message in (b"a", b"attacker manifest", b"another"):
            assert not verify_ed25519(message, base64.b64encode(r + bytes(32)), key)


@pytest.mark.parametrize("raw_key", [bytes(32), IDENTITY], ids=["all-zero", "identity"])
@pytest.mark.parametrize("r", [bytes(32), IDENTITY], ids=["R=0", "R=identity"])
def test_universal_forgery_does_not_load(box, monkeypatch, raw_key, r):
    monkeypatch.setattr(keys, "PLUGIN_PUBLIC_KEYS", (base64.b64encode(raw_key).decode(),))
    root = box.build()
    (root / SIG).write_bytes(base64.b64encode(r + bytes(32)))
    rejected(box, "no trusted publisher key")


def test_unsafe_key_beside_a_good_key_is_ignored(box, monkeypatch, caplog):
    monkeypatch.setattr(keys, "PLUGIN_PUBLIC_KEYS", (ZERO_KEY, pub(box.key)))
    forged = box.build("forged")
    (forged / SIG).write_bytes(base64.b64encode(bytes(64)))
    box.build("genuine")
    assert {r.id: r.status for r in box.load()} == {"forged": "disabled", "genuine": "loaded"}
    assert "small-order publisher key" in caplog.text


@pytest.mark.parametrize("y", [P, P + 1, P + 5, 2 ** 255 - 1])
def test_non_canonical_key_encoding_is_rejected(y):
    assert not is_safe_public_key(base64.b64encode(y.to_bytes(32, "little")).decode())


def test_non_canonical_s_is_rejected():
    key = Ed25519PrivateKey.generate()
    sig = base64.b64decode(sign(key, b"data"))
    s = int.from_bytes(sig[32:], "little")
    assert verify_ed25519(b"data", base64.b64encode(sig), [pub(key)])
    for bad in (s + L, L, 2 ** 256 - 1):
        forged = base64.b64encode(sig[:32] + bad.to_bytes(32, "little"))
        assert not verify_ed25519(b"data", forged, [pub(key)])


def test_non_canonical_s_is_refused_before_the_library(monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    key = Ed25519PrivateKey.generate()
    public = pub(key)
    monkeypatch.setattr(ed25519, "Ed25519PublicKey", None)        # would raise if reached
    assert not verify_ed25519(b"data", base64.b64encode(bytes(32) + L.to_bytes(32, "little")), [public])


def test_valid_keys_stay_accepted(monkeypatch):
    for key in updater.KB_PUBLIC_KEYS:
        assert is_safe_public_key(key)
    for _ in range(50):
        key = Ed25519PrivateKey.generate()
        assert is_safe_public_key(pub(key))
        assert verify_ed25519(b"m", sign(key, b"m"), [pub(key)])


def test_kb_updater_rejects_the_universal_forgery(monkeypatch):
    monkeypatch.setattr(updater, "KB_PUBLIC_KEYS", [ZERO_KEY])
    assert not updater.verify_manifest_signature(b"kb", base64.b64encode(bytes(64)))


# ── oversized input ─────────────────────────────────────────────────────

def test_oversized_manifest(box):
    root = box.build()
    box.write_manifest(root, (root / MANIFEST).read_bytes() + b" " * manifest_mod.MAX_MANIFEST_BYTES)
    rejected(box, "too large")


@pytest.mark.parametrize("limit", ["MAX_FILE_BYTES", "MAX_TOTAL_BYTES"])
def test_oversized_payload(box, monkeypatch, limit):
    box.build(files={"main.py": CODE, "data.bin": b"\0" * 4096})
    monkeypatch.setattr(host, limit, 1024)
    rejected(box, "too large")


def test_too_many_files(box, monkeypatch):
    box.build()
    monkeypatch.setattr(host, "MAX_TREE_ENTRIES", 1)
    rejected(box, "too many files")


# ── manifest rules (validly signed) ─────────────────────────────────────

@pytest.mark.parametrize("fields", [
    {"schema": 2}, {"schema": True}, {"publisher": "other"}, {"plugin_api": "1"},
    {"entry": "main"}, {"entry": "..main:register"}, {"entry": "os:system"},
    {"entry": "main:register.__call__"}, {"unknown": 1}, {"permissions": "all"},
    {"provides": {"hooks": []}}, {"min_version": "1"}, {"listed": {}},
    {"listed": {"main.py": "A" * 64}},
])
def test_schema_violations(box, fields):
    box.build(**fields)
    rejected(box)


@pytest.mark.parametrize("raw", [
    b'{"schema": 1, "schema": 1}', b"[1]", b"\xff\xfe", b"[" * 60000, b'{"a": NaN}',
])
def test_unparseable_but_signed_manifest(box, raw):
    box.build(raw=raw)
    rejected(box)


def test_duplicate_key_in_a_complete_manifest(box):
    root = box.build()
    raw = (root / MANIFEST).read_bytes()
    box.write_manifest(root, raw[:-1] + b', "publisher": "vulnguard"}')
    rejected(box, "duplicate JSON key")


# ── downgrade / rollback ────────────────────────────────────────────────

def test_older_version_after_newer_is_refused(box):
    new = box.build(version="1.2.0")
    assert box.one().version == "1.2.0"
    for path in new.iterdir():
        path.unlink()
    new.rmdir()
    box.build(version="1.1.0")
    record = box.one()
    assert record.status == "disabled" and "rollback" in record.reason
    assert state.read_state(box.state) == {"sample": "1.2.0"}


def test_tampered_newer_version_does_not_allow_going_below_the_floor(box):
    box.build(version="1.1.0")
    top = box.build(version="1.2.0")
    assert box.one().version == "1.2.0"
    (top / "main.py").write_text("changed = 1\n")
    assert box.one().status == "disabled"


def test_min_version_above_version(box):
    box.build(version="1.0.0", min_version="1.1.0")
    rejected(box, "rollback")


def test_min_version_of_a_broken_newer_release_still_applies(box):
    box.build(version="1.0.0")
    top = box.build(version="1.2.0", min_version="1.1.0")
    (top / "main.py").unlink()
    assert box.one().status == "disabled"


def test_highest_valid_version_is_chosen(box):
    box.build(version="1.9.0")
    box.build(version="1.10.0")
    box.build(version="2.0.0", key=Ed25519PrivateKey.generate())
    assert (box.one().version, box.one().status) == ("1.10.0", "loaded")


@pytest.mark.parametrize("content", [
    b"", b"{", b"[]", b'{"schema": 1}', b'{"schema": 2, "highest": {}}',
    b'{"schema": true, "highest": {}}',
    b'{"schema": 1, "highest": {"sample": "x"}}', b'{"schema": 1, "highest": {"../x": "1.0.0"}}',
    "directory", "dangling-symlink",
])
def test_corrupt_state_refuses_everything(box, content):
    box.build("alpha")
    box.build("beta")
    os.makedirs(os.path.dirname(box.state))
    if content == "directory":
        os.mkdir(box.state)
    elif content == "dangling-symlink":
        os.symlink(box.state + ".gone", box.state)
    else:
        with open(box.state, "wb") as f:
            f.write(content)
    records = box.load()
    assert [r.status for r in records] == ["disabled", "disabled"]
    assert all("state" in r.reason for r in records)


def test_deleted_state_accepts_highest_present(box):
    """Documented gap until a signed release index exists."""
    new = box.build(version="1.2.0")
    assert box.one().status == "loaded"
    os.unlink(box.state)
    for path in new.iterdir():
        path.unlink()
    new.rmdir()
    box.build(version="1.1.0")
    assert (box.one().version, box.one().status) == ("1.1.0", "loaded")


# ── path traversal and symlinks ─────────────────────────────────────────

@pytest.mark.parametrize("path", [
    "../../api/main.py", "..", "./x.py", "/etc/passwd", "a/../b.py", "a//b.py", "a/", "a\\..\\b",
    "C:x", "C:/x", "a\0b", "cafe\u0301.py", "caf\u00e9.py", "m\u0430in.py", "trail.", "x.pyc",
    "__pycache__/x.py", "a/" * 9 + "b", "x" * 201, MANIFEST, SIG.upper(), "",
])
def test_bad_file_keys(box, path):
    box.build(listed={"main.py": H, path: H})
    rejected(box)
    with pytest.raises(manifest_mod.ManifestError):
        manifest_mod._check_files({path: H})


@pytest.mark.parametrize("paths", [("Main.py", "main.py"), ("A/x.py", "a/y.py"), ("a", "a/b.py")])
def test_colliding_file_keys(paths):
    with pytest.raises(manifest_mod.ManifestError, match="collide"):
        manifest_mod._check_files({p: H for p in paths})


@pytest.mark.parametrize("plugin_id", ["..", "a/b", "A", "a", "x\n", "sample\u0430"])
def test_bad_manifest_id(box, plugin_id):
    box.build(id=plugin_id)
    rejected(box)


@pytest.mark.parametrize("name", ["Upper", "has-dash", "x"])
def test_bad_directory_name(box, name):
    box.build().parent.rename(box.dir / name)
    rejected(box, "not a plugin id")


def test_version_directory_mismatch(box):
    root = box.build(version="1.0.0")
    root.rename(root.parent / "1.0.1")
    rejected(box, "does not match the directory")


def test_non_version_directory_is_ignored(box):
    root = box.build()
    root.rename(root.parent / "latest")
    rejected(box, "no version directory")


def test_symlinked_file(box, tmp_path):
    root = box.build()
    outside = tmp_path / "outside.py"
    outside.write_text(CODE)                       # same bytes: the hash alone would pass
    (root / "main.py").unlink()
    (root / "main.py").symlink_to(outside)
    rejected(box, "symlink")


def test_symlinked_subdirectory(box, tmp_path):
    root = box.build(files={"main.py": CODE, "sub/a.py": "A = 1\n"})
    (root / "sub").rename(tmp_path / "sub")
    (root / "sub").symlink_to(tmp_path / "sub", target_is_directory=True)
    rejected(box, "symlink")


@pytest.mark.parametrize("level", ["version", "id", "manifest", "sig"])
def test_symlinked_layout(box, tmp_path, level):
    root = box.build()
    target = {"version": root, "id": root.parent, "manifest": root / MANIFEST, "sig": root / SIG}[level]
    moved = tmp_path / "moved"
    target.rename(moved)
    target.symlink_to(moved, target_is_directory=moved.is_dir())
    rejected(box)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
@pytest.mark.parametrize("name", ["main.py", MANIFEST])
def test_fifo_does_not_hang(box, name):
    root = box.build()
    (root / name).unlink()
    os.mkfifo(root / name)
    rejected(box)


# ── TOCTOU ──────────────────────────────────────────────────────────────

MARK = "VALUE = 'signed'\ndef register(ctx):\n    pass\n"
EVIL = "VALUE = 'swapped'\ndef register(ctx):\n    pass\n"


def test_swap_between_listing_and_copy_is_rejected(box, monkeypatch):
    root = box.build(files={"main.py": MARK})
    real = host._walk_files

    def walk_then_swap(source):
        found = real(source)
        (root / "main.py").write_text(EVIL)
        return found

    monkeypatch.setattr(host, "_walk_files", walk_then_swap)
    rejected(box, "hash does not match")


def test_swap_after_copy_loads_only_the_hashed_bytes(box, monkeypatch):
    root = box.build(files={"main.py": MARK})
    real = host._import_entry

    def swap_then_import(manifest, copy_root):
        (root / "main.py").write_text(EVIL)
        (root / "__init__.py").write_text("raise RuntimeError('injected')\n")
        return real(manifest, copy_root)

    monkeypatch.setattr(host, "_import_entry", swap_then_import)
    assert box.one().status == "loaded"
    assert sys.modules["vg_plugin_sample.main"].VALUE == "signed"


def test_failed_copy_leaves_no_temp_directory(box, tmp_path, monkeypatch):
    scratch = tmp_path / "tmpdir"
    scratch.mkdir()
    monkeypatch.setattr(host.tempfile, "tempdir", str(scratch))
    root = box.build()
    (root / "main.py").write_text("changed = 1\n")
    rejected(box)
    box.build("broken", files={"main.py": "raise RuntimeError('x')\n"})
    box.load()
    assert list(scratch.iterdir()) == []


def test_interrupt_during_register_leaves_no_temp_directory(box, tmp_path, monkeypatch):
    scratch = tmp_path / "tmpdir"
    scratch.mkdir()
    monkeypatch.setattr(host.tempfile, "tempdir", str(scratch))
    box.build(files={"main.py": "def register(ctx):\n    raise KeyboardInterrupt\n"})
    with pytest.raises(KeyboardInterrupt):
        box.load()
    assert list(scratch.iterdir()) == []
    assert not os.path.exists(box.state)


# ── a registration may only add what it declares (#203) ─────────────────

REGISTRY_HEAD = """from api.services import ai_providers
from scanner import registry
from scanner.pdf import report_registry

def fn(*a):
    pass

def cls(tool):
    return type("S", (), {"tool_name": tool})

def scanner(tool="decl"):
    registry.register_scanner("SAST", cls(tool), tool_name=tool, label="l")

def provider(name="decl"):
    ai_providers.register_provider(name, family_fn=fn, client_builder=fn)

def report(kind="decl"):
    report_registry.register_report_kind(kind, fn)

def reinsert(d, key):
    d[key] = d.pop(key)

def swap_provider():
    d = ai_providers._REGISTRY
    d["openai"] = ai_providers.ProviderEntry("openai", fn, fn, True)

class Same:
    def __eq__(self, other):
        return True
    def __ne__(self, other):
        return False
    __hash__ = None
"""
DECLARED = {"scanners": ["decl"], "ai_providers": ["decl"], "report_kinds": ["decl"],
            "routes": ["decl"], "nav": ["decl"]}
ADD = {"scanners": "scanner()", "ai_providers": "provider()", "report_kinds": "report()"}


def core_entries():
    """Every core registry entry, by identity and in order."""
    return ([(t, [id(c) for c in v]) for t, v in registry.scanner_map().items()],
            *([(k, id(v)) for k, v in d.items()]
              for d in (registry.tool_labels(), ai_providers._REGISTRY, report_registry._kinds)))


def refused_and_restored(box, body, provides=DECLARED):
    before = core_entries()
    source = REGISTRY_HEAD + "\ndef register(ctx):\n" + "".join(f"    {l}\n" for l in body.splitlines())
    box.build(files={"main.py": source}, provides=provides)
    rejected(box)
    assert core_entries() == before


@pytest.mark.parametrize("kind", list(ADD))
def test_honest_staged_registration_loads(box, kind):
    source = REGISTRY_HEAD + f"\ndef register(ctx):\n    ctx.stage({kind!r}, 'decl', lambda: {ADD[kind]})\n"
    box.build(files={"main.py": source}, provides=DECLARED)
    assert box.one().registered == {kind: ["decl"]}


@pytest.mark.parametrize("declared", list(DECLARED))
@pytest.mark.parametrize("actual", ["scanner('other')", "provider('other')", "report('other')",
                                    "scanner()", "provider()", "report()"])
def test_mismatched_stage_is_rejected(box, declared, actual):
    if ADD.get(declared) == actual:
        pytest.skip("the honest registration")
    refused_and_restored(box, f"ctx.stage({declared!r}, 'decl', lambda: {actual})")


@pytest.mark.parametrize("kind", list(ADD))
@pytest.mark.parametrize("extra", ["scanner('other')", "provider('other')", "report('other')"])
def test_extra_addition_beside_the_declared_one_is_rejected(box, kind, extra):
    refused_and_restored(box, f"ctx.stage({kind!r}, 'decl', lambda: ({ADD[kind]}, {extra}) and None)")


@pytest.mark.parametrize("kind", list(DECLARED))
def test_apply_that_adds_nothing_is_rejected(box, kind):
    refused_and_restored(box, f"ctx.stage({kind!r}, 'decl', lambda: None)")


TAMPER = [
    "swap_provider()",
    "ai_providers._REGISTRY.pop('openai')",
    "reinsert(ai_providers._REGISTRY, 'anthropic')",
    "ai_providers._REGISTRY.__setitem__('openai', Same())",
    "registry.tool_labels().__setitem__('bandit', 'x' * 3)",
    "registry.tool_labels().pop('bandit')",
    "registry.scanner_map()['SAST'].__setitem__(0, cls('bandit'))",
    "registry.scanner_map()['SAST'].__setitem__(0, Same())",
    "registry.scanner_map()['SAST'].reverse()",
    "registry.scanner_map()['SAST'].pop()",
    "registry.scanner_map()['SAST'].append(cls('bandit'))",
    "registry.scanner_map().__setitem__('NEW', [])",
    "registry.scanner_map().pop('SECRETS')",
    "reinsert(registry.scanner_map(), 'SAST')",
    "report_registry._kinds.__setitem__('scan', report_registry.ReportKind('scan', fn))",
    "report_registry._kinds.pop('pentest')",
]


@pytest.mark.parametrize("tamper", TAMPER)
def test_core_entry_changed_inside_apply_is_rejected(box, tamper):
    refused_and_restored(box, f"ctx.stage('ai_providers', 'decl', lambda: (provider(), {tamper}) and None)")


@pytest.mark.parametrize("tamper", TAMPER)
def test_core_entry_changed_inside_register_is_rejected(box, tamper):
    refused_and_restored(box, tamper)


@pytest.mark.parametrize("kind,body", [
    ("scanners", "registry._add('SAST', cls('x'), 'decl', 'l')"),      # class under another tool name
    ("scanners", "(registry._add('SAST', cls('decl'), 'decl', 'l'), registry.scanner_map()['SAST'].append(cls('decl')))"),
    ("ai_providers", "ai_providers._REGISTRY.__setitem__('decl', object())"),
    ("ai_providers", "ai_providers._REGISTRY.__setitem__('decl', ai_providers.get('openai'))"),
    ("report_kinds", "report_registry._kinds.__setitem__('decl', report_registry.ReportKind('scan', fn))"),
    ("report_kinds", "report_registry._kinds.__setitem__('decl', report_registry.ReportKind('decl', None))"),
])
def test_forged_entry_under_the_declared_key_is_rejected(box, kind, body):
    refused_and_restored(box, f"ctx.stage({kind!r}, 'decl', lambda: {body} and None)")


def test_earlier_plugin_entry_cannot_be_replaced_by_a_later_one(box):
    box.build("alpha", files={"main.py": REGISTRY_HEAD + "\ndef register(ctx):\n    ctx.stage('ai_providers', 'decl', provider)\n"},
              provides=DECLARED)
    box.build("beta", files={"main.py": REGISTRY_HEAD + (
        "\ndef register(ctx):\n    def apply():\n        provider('two')\n"
        "        ai_providers._REGISTRY['decl'] = ai_providers.ProviderEntry('decl', fn, fn)\n"
        "    ctx.stage('ai_providers', 'two', apply)\n")}, provides={"ai_providers": ["two"]})
    records = {r.id: r.status for r in box.load()}
    assert records == {"alpha": "loaded", "beta": "disabled"}
    assert ai_providers.get("two") is None
    assert ai_providers.get("decl").family_fn.__module__ == "vg_plugin_alpha.main"


def test_undo_raising_system_exit_still_restores_the_registries(box):
    refused_and_restored(box, "def first():\n    provider()\n    def undo():\n        raise SystemExit(1)\n    return undo\n"
                              "ctx.stage('ai_providers', 'decl', first)\n"
                              "ctx.stage('report_kinds', 'decl', lambda: report('other'))")


# ── end to end in a fresh interpreter ───────────────────────────────────

def test_matrix_in_a_subprocess(box):
    box.build("good", files={"main.py": MARK})
    box.build("wrongkey", key=Ed25519PrivateKey.generate())
    (box.build("tampered") / "main.py").write_text(EVIL)
    box.build("traversal", listed={"main.py": H, "../x.py": H})
    box.build("rolled", version="1.0.0", min_version="2.0.0")
    box.build("raising", files={"main.py": "def register(ctx):\n    raise ValueError('x')\n"})
    script = textwrap.dedent("""
        import json, sys
        from api.plugins import host, keys
        keys.PLUGIN_PUBLIC_KEYS = (sys.argv[3],)
        before = list(sys.path)
        records = host.load_all(sys.argv[1], sys.argv[2])
        print(json.dumps({"status": {r.id: r.status for r in records},
                          "path_clean": sys.path == before,
                          "modules": sorted(m for m in sys.modules if m.startswith("vg_plugin_"))}))
    """)
    done = subprocess.run([sys.executable, "-c", script, str(box.dir), box.state, pub(box.key)],
                          cwd=REPO, capture_output=True, text=True, timeout=120, check=True)
    out = json.loads(done.stdout.strip().splitlines()[-1])
    assert out["status"] == {"good": "loaded", "wrongkey": "disabled", "tampered": "disabled",
                             "traversal": "disabled", "rolled": "disabled", "raising": "disabled"}
    assert out["path_clean"]
    assert out["modules"] == ["vg_plugin_good", "vg_plugin_good.main"]
