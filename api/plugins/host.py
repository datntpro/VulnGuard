"""Discover, verify and load signed plugins from VG_PLUGINS_DIR.

Layout: <dir>/<id>/<version>/{vulnguard-plugin.json, vulnguard-plugin.json.sig, files...}

Order of checks: signature over the raw manifest bytes, then parsing, then an exact file-set
match, then a hash-while-copying into a private directory. Code is imported only from that copy,
so changing the source after it was checked has no effect.

load_all() never raises: a bad plugin is reported as disabled and the application starts.
"""
import atexit
import hashlib
import hmac
import importlib
import importlib.machinery
import importlib.util
import logging
import os
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Optional, Tuple

from api.plugins import keys, state
from api.plugins.manifest import (
    CORE_VERSION, ID_RE, MANIFEST_NAME, MAX_MANIFEST_BYTES, MAX_SIG_BYTES, PLUGIN_API, PROVIDES_KINDS,
    SIG_NAME, Manifest, ManifestError, core_satisfies, parse_manifest, parse_version,
)
from scanner.signing import is_safe_public_key, verify_ed25519

log = logging.getLogger(__name__)

ENV_PLUGINS_DIR = "VG_PLUGINS_DIR"
MODULE_PREFIX = "vg_plugin_"
MAX_PLUGINS = 64
MAX_VERSIONS = 16
MAX_FILE_BYTES = 16 << 20
MAX_TOTAL_BYTES = 64 << 20
MAX_TREE_ENTRIES = 4000
_CHUNK = 1 << 16
# O_NOFOLLOW: never open through a symlink. O_NONBLOCK: never hang on a FIFO. (0 where unsupported.)
_OPEN_FLAGS = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
               | getattr(os, "O_BINARY", 0))


class PluginRejected(Exception):
    """The plugin must not be loaded. The message is safe to show to an operator."""


@dataclass
class PluginRecord:
    id: str
    version: Optional[str]
    status: str                              # "loaded" | "disabled"
    reason: Optional[str] = None
    permissions: Tuple[str, ...] = ()
    root: Optional[str] = None               # verified private copy (loaded plugins only)
    registered: Dict[str, List[str]] = field(default_factory=dict)


# ── filesystem ──────────────────────────────────────────────────────────

def _open_regular(path: str) -> int:
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except OSError:
        raise PluginRejected("a file is missing, unreadable or a symlink") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise PluginRejected("not a regular file")
    return fd


def _read_bounded(path: str, limit: int) -> bytes:
    fd = _open_regular(path)
    with os.fdopen(fd, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise PluginRejected("manifest or signature is too large")
    return data


def _is_real_dir(path: str) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)     # lstat: a symlink to a dir is not a dir
    except OSError:
        return False


def _walk_files(root: str) -> List[str]:
    """Relative POSIX paths of all files under root. Symlinks and special files are rejected."""
    found: List[str] = []
    seen = 0
    pending = [""]
    while pending:
        prefix = pending.pop()
        with os.scandir(os.path.join(root, prefix) if prefix else root) as entries:
            for entry in entries:
                seen += 1
                if seen > MAX_TREE_ENTRIES:
                    raise PluginRejected("too many files")
                rel = f"{prefix}/{entry.name}" if prefix else entry.name
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    pending.append(rel)
                elif stat.S_ISREG(mode):
                    found.append(rel)
                else:
                    raise PluginRejected("symlinks and special files are not allowed")
    return found


def _copy_file(src: str, dst: str, expected_sha256: str, limit: int) -> int:
    """Copy src to the new file dst, hashing exactly the bytes written. Returns the size."""
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(_open_regular(src), "rb") as source:
        out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(out, "wb") as target:
            while True:
                chunk = source.read(_CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise PluginRejected("plugin payload is too large")
                digest.update(chunk)
                target.write(chunk)
    if not hmac.compare_digest(digest.hexdigest(), expected_sha256):
        raise PluginRejected("file hash does not match the manifest")
    return size


def _verified_copy(source: str, manifest: Manifest) -> str:
    """Copy exactly the signed file set into a fresh 0700 directory and return it."""
    on_disk = set(_walk_files(source)) - {MANIFEST_NAME, SIG_NAME}
    if on_disk != set(manifest.files):
        raise PluginRejected("files on disk do not match the manifest")
    target = tempfile.mkdtemp(prefix="vg-plugin-")      # mode 0700
    try:
        total = 0
        for rel, expected in manifest.files.items():
            parts = rel.split("/")
            os.makedirs(os.path.join(target, *parts[:-1]), mode=0o700, exist_ok=True)
            total += _copy_file(os.path.join(source, *parts), os.path.join(target, *parts),
                                expected, min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total))
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise
    return target


def _read_signed_manifest(source: str, plugin_id: str, version: str) -> Manifest:
    raw = _read_bounded(os.path.join(source, MANIFEST_NAME), MAX_MANIFEST_BYTES)
    sig = _read_bounded(os.path.join(source, SIG_NAME), MAX_SIG_BYTES)
    # Authenticate BEFORE parsing anything.
    if not verify_ed25519(raw, sig, _trusted_keys()):
        raise PluginRejected("invalid signature")
    manifest = parse_manifest(raw)
    if manifest.id != plugin_id or manifest.version != version:
        raise PluginRejected("id or version does not match the directory name")
    return manifest


def _trusted_keys() -> Tuple[str, ...]:
    """The configured publisher keys, without any that could not safely verify a signature."""
    usable = tuple(k for k in keys.PLUGIN_PUBLIC_KEYS if is_safe_public_key(k))
    if len(usable) != len(keys.PLUGIN_PUBLIC_KEYS):
        log.error("ignoring a malformed or small-order publisher key in api/plugins/keys.py")
    return usable


# ── registration ────────────────────────────────────────────────────────

def _ui_snapshot() -> Tuple[Dict[Any, Any], Dict[str, Any]]:
    """Plugin router mounts and nav entries (api/plugins/routes.py). Not imported from here: while
    it is not loaded nothing can be in it, and a plugin that loads it shows up as a change."""
    ui = sys.modules.get("api.plugins.routes")
    return (dict(ui._mounts), dict(ui._nav)) if ui else ({}, {})


def _core_snapshot() -> Tuple[Any, ...]:
    from api.services import ai_providers
    from scanner import registry
    from scanner.pdf import report_registry
    return ({k: tuple(v) for k, v in registry.scanner_map().items()},
            dict(registry.tool_labels()), dict(ai_providers._REGISTRY), dict(report_registry._kinds),
            *_ui_snapshot())


def _added_entries(before, after) -> Optional[Tuple[List[Any], ...]]:
    """What each registry of ``after`` holds beyond ``before`` (two ``_core_snapshot()`` results),
    or None when an existing entry was removed, replaced or moved. Entries are compared with
    ``is``: ``==`` would run code of the object being checked.

    Scanners give (scan type, class) pairs, every other registry its new keys."""
    def keeps_order(old, new) -> bool:
        return len(new) >= len(old) and all(a is b for a, b in zip(old, new))

    scanners, rest = (before[0], after[0]), zip(before[1:], after[1:])
    if not keeps_order(list(scanners[0]), list(scanners[1])):
        return None
    classes: List[Any] = []
    for scan_type, new in scanners[1].items():
        old = scanners[0].get(scan_type, ())
        if not keeps_order(old, new):
            return None
        classes += [(scan_type, cls) for cls in new[len(old):]]
        if not new and scan_type not in scanners[0]:
            classes.append((scan_type, None))
    added: List[List[Any]] = [classes]
    for old, new in rest:
        keys_after = list(new)
        if not keeps_order(list(old), keys_after) or any(new[k] is not v for k, v in old.items()):
            return None
        added.append(keys_after[len(old):])
    return tuple(added)


def _check_applied(manifest: Manifest, kind: str, ident: str, root: str, before) -> None:
    """Core-side check of what one staged registration actually did. `apply` may be any callable
    and the context's attributes are plugin-writable, so only `manifest` and `root` are trusted.

    Across all core registries, no existing entry may change and the only addition must be the
    one declared as ``(kind, ident)``. This is a consistency check, not a sandbox."""
    from api.services import ai_providers
    from scanner.pdf import report_registry
    refuse = PluginRejected("a registration does not match what was declared")
    if ident not in manifest.provides.get(kind, ()):
        raise refuse
    after = _core_snapshot()
    added = _added_entries(before, after)
    if added is None:
        raise refuse
    classes, labels, providers, report_kinds, mounts, nav = added

    def only(wanted_kind: str, key: Any) -> List[Any]:
        return [key] if kind == wanted_kind else []

    if (labels != only("scanners", ident) or providers != only("ai_providers", ident)
            or report_kinds != only("report_kinds", ident)
            or mounts != only("routes", (manifest.id, ident)) or nav != only("nav", ident)
            or len(classes) != len(only("scanners", ident))):
        raise refuse
    for _scan_type, cls in classes:
        if not isinstance(cls, type) or getattr(cls, "tool_name", None) != ident:
            raise refuse
    for name in providers:
        entry = after[2][name]
        if type(entry) is not ai_providers.ProviderEntry or entry.name != name:
            raise refuse
    for key in mounts:
        mount = after[4][key]
        base = f"/api/p/{manifest.id}"
        if mount.plugin_id != manifest.id or not (mount.prefix == base or mount.prefix.startswith(base + "/")):
            raise refuse
    for key in nav:
        owner, _entry = after[5][key]
        if owner != manifest.id:
            raise refuse
    # report templates: only from the verified copy
    verified = Path(root).resolve()
    for name in report_kinds:
        entry = after[3][name]
        if type(entry) is not report_registry.ReportKind or entry.kind != name or not callable(entry.prepare_fn):
            raise refuse
        if entry.template_dir is not None and (entry.plugin_root != verified
                                               or verified not in Path(entry.template_dir).resolve().parents):
            raise PluginRejected("report template is outside the verified copy")


def _core_restore(snapshot) -> None:
    """Put the core registries back, in place (other modules hold references to these dicts)."""
    from api.services import ai_providers
    from scanner import registry
    from scanner.pdf import report_registry
    scanners, labels, providers, report_kinds, mounts, nav = snapshot
    restore = [(registry.scanner_map(), {k: list(v) for k, v in scanners.items()}),
               (registry.tool_labels(), labels),
               (ai_providers._REGISTRY, providers),
               (report_registry._kinds, report_kinds)]
    ui = sys.modules.get("api.plugins.routes")
    if ui:
        restore += [(ui._mounts, mounts), (ui._nav, nav)]
    for target, saved in restore:
        target.clear()
        target.update(saved)


class PluginContext:
    """What register(ctx) receives.

    Registrations are staged and applied only after register() returns. Every id must be listed
    in the manifest's `provides`. Any refused call disables the whole plugin, even if the plugin
    catches the exception.
    """

    def __init__(self, manifest: Manifest, root: str):
        self.id = manifest.id
        self.version = manifest.version
        self.permissions = manifest.permissions
        self._root = root
        self._provides = MappingProxyType({k: tuple(v) for k, v in manifest.provides.items()})
        self._staged: List[Tuple[str, str, Callable[[], Optional[Callable[[], None]]]]] = []
        self._violation: Optional[str] = None
        self._closed = False

    @property
    def root(self) -> str:
        """The verified private copy of the plugin's files (read-only)."""
        return self._root

    def _refuse(self, reason: str):
        self._violation = self._violation or reason
        raise PluginRejected(reason)

    def stage(self, kind: str, ident: str,
              apply: Callable[[], Optional[Callable[[], None]]]) -> None:
        """Queue one registration. `apply` performs it (raising on a collision) and returns a
        function that undoes it, or None when it only touched the scanner / AI registries.
        It must add exactly the entry (kind, ident) to its core registry and change nothing else."""
        if self._closed:
            raise PluginRejected("registration is closed")
        if kind not in PROVIDES_KINDS or ident not in self._provides[kind]:
            self._refuse("registration is not declared in provides")
        if any(k == kind and i == ident for k, i, _ in self._staged):
            self._refuse("duplicate registration")
        self._staged.append((kind, ident, apply))

    def register_scanner(self, scan_type: str, cls: type, *, tool_name: str, label: str) -> None:
        def apply():
            from scanner import registry
            registry.register_scanner(scan_type, cls, tool_name=tool_name, label=label)
        self.stage("scanners", tool_name, apply)

    def register_ai_provider(self, name: str, *, family_fn, client_builder,
                             user_allowed: bool = False, secret_fields=()) -> None:
        def apply():
            from api.services import ai_providers
            ai_providers.register_provider(name, family_fn=family_fn, client_builder=client_builder,
                                           user_allowed=user_allowed, secret_fields=secret_fields)
        self.stage("ai_providers", name, apply)

    def register_report_kind(self, kind: str, prepare_fn, template_dir: Optional[str] = None) -> None:
        """template_dir must be inside the verified copy (relative paths are relative to root)."""
        def apply():
            from scanner.pdf import report_registry
            report_registry.register_report_kind(kind, prepare_fn, template_dir, plugin_root=self.root)
        self.stage("report_kinds", kind, apply)


def _import_entry(manifest: Manifest, root: str) -> Callable[[PluginContext], Any]:
    """Import the entry module from the verified copy as package vg_plugin_<id> (sys.path is
    not modified, so plugins use relative imports for their own modules)."""
    name = MODULE_PREFIX + manifest.id
    importlib.invalidate_caches()
    init = os.path.join(root, "__init__.py")
    if "__init__.py" in manifest.files:
        spec = importlib.util.spec_from_file_location(name, init, submodule_search_locations=[root])
    else:
        spec = importlib.machinery.ModuleSpec(name, None, is_package=True)
        spec.submodule_search_locations = [root]
    package = importlib.util.module_from_spec(spec)
    sys.modules[name] = package
    if "__init__.py" in manifest.files:
        spec.loader.exec_module(package)
    module = importlib.import_module(f"{name}.{manifest.entry_module}")
    return getattr(module, manifest.entry_function)


def _forget_modules(plugin_id: str) -> None:
    name = MODULE_PREFIX + plugin_id
    for module in [m for m in sys.modules if m == name or m.startswith(name + ".")]:
        del sys.modules[module]


def _safe_error(exc: BaseException) -> str:
    """Exception type and the redacted first line of its message only."""
    try:
        from api.services.log_safety import safe_exc
        return safe_exc(exc)
    except Exception:
        return type(exc).__name__


def _activate(manifest: Manifest, root: str, state_path: str) -> Dict[str, List[str]]:
    """Import, register and record the version. All-or-nothing: any failure is rolled back."""
    if MODULE_PREFIX + manifest.id in sys.modules:
        raise PluginRejected("already loaded in this process")
    snapshot = _core_snapshot()
    undo: List[Callable[[], None]] = []
    try:
        ctx = PluginContext(manifest, root)
        try:
            _import_entry(manifest, root)(ctx)
        finally:
            ctx._closed = True
        if ctx._violation:
            raise PluginRejected(ctx._violation)
        changed = _added_entries(snapshot, _core_snapshot())
        if changed is None or any(changed):
            raise PluginRejected("plugin changed a core registry outside its context")
        registered: Dict[str, List[str]] = {}
        for kind, ident, apply in ctx._staged:
            before = _core_snapshot()
            revert = apply()
            if revert is not None:
                undo.append(revert)
            _check_applied(manifest, kind, ident, root, before)
            registered.setdefault(kind, []).append(ident)
        # Only a fully successful load raises the anti-rollback floor. If the floor cannot be
        # stored, rollback protection would be silently off, so the plugin is not loaded.
        state.record_version(state_path, manifest.id, manifest.version)
        return registered
    except BaseException:
        try:
            for revert in reversed(undo):
                try:
                    revert()
                except Exception as exc:
                    log.error("plugin %s: undo failed: %s", manifest.id, _safe_error(exc))
        finally:        # even if an undo raises SystemExit or similar
            _core_restore(snapshot)
            _forget_modules(manifest.id)
        raise


# ── selection ───────────────────────────────────────────────────────────

def _disabled(plugin_id: str, version: Optional[str], reason: str) -> PluginRecord:
    log.warning("plugin %r %s disabled: %s", plugin_id, version or "-", reason)
    return PluginRecord(plugin_id, version, "disabled", reason)


def _load_plugin(plugin_dir: str, plugin_id: str, floor: Optional[str], state_path: str) -> PluginRecord:
    """Load the highest valid version of one plugin."""
    versions: List[str] = []
    for name in os.listdir(plugin_dir):
        if name.startswith("."):
            continue
        try:
            parse_version(name)
        except ManifestError:
            log.warning("plugin %r: ignoring entry %r (not a version)", plugin_id, name[:40])
            continue
        versions.append(name)
    if not versions:
        return _disabled(plugin_id, None, "no version directory")
    if len(versions) > MAX_VERSIONS:
        return _disabled(plugin_id, None, "too many version directories")
    versions.sort(key=parse_version, reverse=True)

    signed: Dict[str, Manifest] = {}
    problems: Dict[str, str] = {}
    for version in versions:
        source = os.path.join(plugin_dir, version)
        try:
            if not _is_real_dir(source):
                raise PluginRejected("version directory is not a real directory")
            signed[version] = _read_signed_manifest(source, plugin_id, version)
        except (PluginRejected, ManifestError) as exc:
            problems[version] = str(exc)
        except OSError:
            problems[version] = "cannot read the manifest or signature"

    # The floor: what was accepted before, and any min_version stated by a signed manifest.
    floors = [parse_version(m.min_version) for m in signed.values() if m.min_version]
    if floor:
        floors.append(parse_version(floor))
    minimum = max(floors, default=(0, 0, 0))

    for version in versions:                      # highest first
        manifest = signed.get(version)
        if manifest is None:
            continue
        if parse_version(version) < minimum:
            problems[version] = "refused: older than the minimum accepted version (rollback)"
            continue
        try:
            root = _verified_copy(os.path.join(plugin_dir, version), manifest)
        except (PluginRejected, OSError) as exc:
            problems[version] = str(exc) if isinstance(exc, PluginRejected) else "cannot copy files"
            continue
        # This is the highest valid version: from here there is no fallback to an older one.
        loaded = False
        try:
            if manifest.plugin_api != PLUGIN_API:
                raise PluginRejected(f"needs plugin_api {manifest.plugin_api}, core has {PLUGIN_API}")
            if not core_satisfies(manifest.requires_core):
                raise PluginRejected(f"requires_core does not match core {CORE_VERSION}")
            registered = _activate(manifest, root, state_path)
            loaded = True
        except (Exception, SystemExit) as exc:
            if isinstance(exc, (PluginRejected, ManifestError)):
                reason = str(exc)
            else:
                reason = f"load failed ({type(exc).__name__})"
                log.error("plugin %s %s failed to load: %s", plugin_id, version, _safe_error(exc))
            return _disabled(plugin_id, version, reason)
        finally:
            if not loaded:      # also on KeyboardInterrupt, which propagates
                shutil.rmtree(root, ignore_errors=True)
        atexit.register(shutil.rmtree, root, True)
        for other, why in problems.items():       # an operator should see skipped releases
            log.warning("plugin %s: version %s skipped: %s", plugin_id, other, why)
        log.info("plugin %s %s loaded", plugin_id, version)
        return PluginRecord(plugin_id, version, "loaded", permissions=manifest.permissions,
                            root=root, registered=registered)

    top = versions[0]
    return _disabled(plugin_id, top, problems.get(top, "no usable version"))


def _default_state_path() -> str:
    from api.config import settings
    return os.path.join(settings.storage_dir, state.STATE_FILENAME)


def load_all(plugins_dir: Optional[str] = None, state_path: Optional[str] = None) -> List[PluginRecord]:
    """Load every plugin under plugins_dir (default: $VG_PLUGINS_DIR). Unset or empty → []."""
    directory = (plugins_dir if plugins_dir is not None else os.environ.get(ENV_PLUGINS_DIR, "")).strip()
    if not directory:
        return []
    directory = os.path.abspath(directory)
    try:
        names = sorted(n for n in os.listdir(directory)
                       if not n.startswith(".") and (os.path.isdir(os.path.join(directory, n))
                                                     or os.path.islink(os.path.join(directory, n))))
    except OSError as exc:
        log.warning("plugin directory cannot be read: %s", type(exc).__name__)
        return []
    if not names:
        return []
    if len(names) > MAX_PLUGINS:
        log.error("more than %d plugin directories: loading none", MAX_PLUGINS)
        return []
    if not _trusted_keys():
        return [_disabled(n[:64], None, "no trusted publisher key is configured") for n in names]
    try:
        state_path = state_path or _default_state_path()
        floors = state.read_state(state_path)
    except Exception as exc:                     # fail closed: no floor, no plugins
        log.error("plugin anti-rollback state unusable: %s", _safe_error(exc))
        return [_disabled(n[:64], None, "anti-rollback state file is corrupt or unreadable")
                for n in names]

    records: List[PluginRecord] = []
    for name in names:
        plugin_dir = os.path.join(directory, name)
        try:
            if not ID_RE.fullmatch(name):
                records.append(_disabled(name[:64], None, "directory name is not a plugin id"))
            elif not _is_real_dir(plugin_dir):
                records.append(_disabled(name, None, "plugin directory is a symlink"))
            else:
                records.append(_load_plugin(plugin_dir, name, floors.get(name), state_path))
        except (Exception, SystemExit) as exc:
            log.error("plugin %r failed: %s", name[:64], _safe_error(exc))
            records.append(_disabled(name[:64], None, f"load failed ({type(exc).__name__})"))
    return records
