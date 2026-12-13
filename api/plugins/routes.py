"""Core router table, plugin router / navigation registries and startup wiring.

``api/main.py`` calls, once and at import time (before the first request):
``include_core(app)``, then ``start_plugins(app, plugins_dir)``, which loads the signed plugins,
mounts their routers under ``/api/p/<id>/`` and freezes the extension registries.
"""
import logging
import os
import re
import stat
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from fastapi.routing import APIRoute, iter_route_contexts

from api.auth_models import User, UserRole
# Importing the route modules also registers their DB models: keep this before create_all().
from api.routes import projects, scans, vulns, compare, ollama, settings, report, domains, coworker, coworker_agent, docreview, file_assistant
from api.routes import ai_credentials, ai_settings
from api.routes import auth, ai, webscans, pentest, asset_export, asset_import, assets, intel, asset_links, asset_vulns, connectors, dashboard, scm, knowledge
from api.plugins import host, keys

PLUGIN_PREFIX = "/api/p/"
_PREFIX_TAIL = re.compile(r"(/[a-z0-9_-]+)*")
_ROLE_RANK = {UserRole.VIEWER: 0, UserRole.ANALYST: 1, UserRole.ADMIN: 2}


# ── core ────────────────────────────────────────────────────────────────

def include_core(app: FastAPI) -> None:
    """Mount the built-in routers. The order is part of the public surface."""
    from api.routes import pentest_accounts, pdf_jobs     # imported late, as before
    for module in (auth, ai, ai_settings, ai_credentials, webscans, pentest, pentest_accounts, asset_export, asset_import,
                   assets, asset_links, asset_vulns, intel, connectors, dashboard, projects, scans, vulns, compare, ollama, settings,
                   report, pdf_jobs, domains, coworker, coworker_agent, docreview, file_assistant,
                   scm, knowledge):
        app.include_router(module.router)


# The sidebar entries of web/index.html, in order: (page, feature flag, admin only).
_CORE_NAV = (
    ("dashboard", None, False), ("projects", None, False), ("scans", None, False),
    ("domains", None, False), ("docreview", "docreview", False), ("coworker", "coworker", True),
    ("fileassistant", "file_assistant", True), ("pentest", None, False), ("assets", None, False),
    ("connectors", None, False), ("compliance", None, False), ("scm", None, False),
    ("settings", None, False),
)


def core_nav() -> List[Dict[str, Any]]:
    return [{"id": page, "page": page, "feature": feature, "admin_only": admin_only}
            for page, feature, admin_only in _CORE_NAV]


# ── plugin registries ───────────────────────────────────────────────────

@dataclass(frozen=True)
class PluginMount:
    plugin_id: str
    router: APIRouter
    prefix: str
    min_role: UserRole


_mounts: Dict[Tuple[str, str], PluginMount] = {}           # (plugin id, route name)
_nav: Dict[str, Tuple[str, Dict[str, Any]]] = {}           # nav id -> (plugin id, entry)
_frozen = False                                           # set once start-up is over


def require_role(min_role: UserRole) -> Callable[..., User]:
    """Dependency: a signed-in user whose role is at least ``min_role``."""
    needed = _ROLE_RANK[min_role]

    def dependency(user: User = Depends(auth.current_user)) -> User:
        if _ROLE_RANK.get(user.role, -1) < needed:
            raise HTTPException(status_code=403, detail="Không đủ quyền cho thao tác này")
        return user

    return dependency


def check_plugin_router(plugin_id: str, router: Any, prefix: Optional[str]) -> Tuple[APIRouter, str]:
    """Return a private copy of ``router`` and its mount prefix, or raise ValueError.

    Only plain HTTP path operations are accepted: websocket routes, mounts and nested routers
    would not get the role check, and startup hooks would run outside the plugin's error handling.
    """
    base = PLUGIN_PREFIX + plugin_id
    if not host.ID_RE.fullmatch(plugin_id):
        raise ValueError("bad plugin id")
    prefix = base if prefix is None else prefix
    if not (isinstance(prefix, str) and (prefix == base or prefix.startswith(base + "/"))
            and _PREFIX_TAIL.fullmatch(prefix[len(base):])):
        raise ValueError(f"router prefix must be under {base}/")
    if not isinstance(router, APIRouter) or not router.routes:
        raise ValueError("router must be an APIRouter with at least one route")
    if router.on_startup or router.on_shutdown:
        raise ValueError("router must not have startup or shutdown handlers")
    for route in router.routes:
        if type(route) is not APIRoute:
            raise ValueError("router may only hold plain HTTP routes")
        # paths are relative to the mount prefix; an absolute API path is a mistake
        if not route.path.startswith("/") or route.path == "/api" or route.path.startswith("/api/"):
            raise ValueError("router paths must be relative to the plugin prefix")
    copy = APIRouter()
    copy.routes.extend(router.routes)
    return copy, prefix


def _include(target: Any, mount: PluginMount) -> None:
    target.include_router(mount.router, prefix=mount.prefix,
                          dependencies=[Depends(require_role(mount.min_role))])


def add_mount(name: str, mount: PluginMount) -> Callable[[], None]:
    """Record a checked router; returns the undo function."""
    if _frozen:
        raise RuntimeError("plugin route registry is frozen")
    key = (mount.plugin_id, name)
    if key in _mounts:
        raise ValueError("route name already registered")
    copy, prefix = check_plugin_router(mount.plugin_id, mount.router, mount.prefix)
    mount = replace(mount, router=copy, prefix=prefix)
    trial = APIRouter()
    _include(trial, mount)
    list(iter_route_contexts(trial.routes))      # FastAPI builds lazily: fail while loading, not later
    _mounts[key] = mount
    return lambda: _mounts.pop(key, None)


def add_nav(plugin_id: str, entry: Dict[str, Any]) -> Callable[[], None]:
    """Record a navigation entry; returns the undo function."""
    if _frozen:
        raise RuntimeError("plugin nav registry is frozen")
    nav_id = entry["id"]
    if nav_id in _nav or any(nav_id == page for page, _, _ in _CORE_NAV):
        raise ValueError("nav id already registered")
    _nav[nav_id] = (plugin_id, entry)
    return lambda: _nav.pop(nav_id, None)


def mount_plugins(app: FastAPI, records: List[host.PluginRecord]) -> None:
    """Mount the routers of the plugins that loaded."""
    for record in records:
        if record.status != "loaded":
            continue
        before = len(app.router.routes)
        try:
            checked = []
            for (plugin_id, _), mount in _mounts.items():
                if plugin_id != record.id:
                    continue
                # the core mount point: whatever filled the registry, nothing leaves /api/p/<id>/
                if mount.plugin_id != record.id or mount.prefix is None:
                    raise ValueError("mount does not belong to this plugin")
                copy, prefix = check_plugin_router(record.id, mount.router, mount.prefix)
                checked.append(replace(mount, router=copy, prefix=prefix))
            for mount in checked:
                _include(app, mount)
        except Exception as exc:
            del app.router.routes[before:]
            record.status, record.reason = "disabled", f"route mount failed ({type(exc).__name__})"
            logging.getLogger(__name__).error("plugin %s: %s", record.id, record.reason)


def plugin_summaries(records: List[host.PluginRecord]) -> List[Dict[str, Any]]:
    """The ``plugins`` list of /api/features."""
    out = []
    for record in records:
        # a directory name that is not valid UTF-8 must not break the JSON response
        item: Dict[str, Any] = {"id": record.id.encode("utf-8", "replace").decode("utf-8"),
                                "version": record.version, "status": record.status}
        if record.reason:
            item["reason"] = record.reason
        item["nav"] = [dict(entry) for owner, entry in _nav.values()
                       if owner == record.id and record.status == "loaded"]
        out.append(item)
    return out


# ── startup ─────────────────────────────────────────────────────────────

def freeze_registries() -> None:
    """No scanner, AI provider, report kind, plugin route or nav entry can be added after startup."""
    global _frozen
    from api.services import ai_providers
    from scanner import registry
    from scanner.pdf import report_registry
    registry.freeze()
    ai_providers.freeze()
    report_registry.freeze()
    _frozen = True


def unsafe_plugin_paths(plugins_dir: str) -> List[str]:
    """The plugin directory and, below it, the plugin and version directories that are symlinks
    or world-writable. Signatures still protect the code; this is for the operator."""
    if os.name == "nt" or not plugins_dir.strip():      # Windows mode bits do not describe access
        return []
    found: List[str] = []

    def visit(path: str, depth: int) -> None:
        try:
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                found.append(f"{path} (symlink)")
                info = os.stat(path)
            if not stat.S_ISDIR(info.st_mode):
                return
            if info.st_mode & stat.S_IWOTH:
                found.append(f"{path} (world-writable)")
            if depth:
                for name in sorted(os.listdir(path))[:host.MAX_PLUGINS]:
                    visit(os.path.join(path, name), depth - 1)
        except OSError:
            pass        # the loader reports what it cannot read

    visit(os.path.abspath(plugins_dir.strip()), 2)
    return found


def start_plugins(app: FastAPI, plugins_dir: str) -> List[host.PluginRecord]:
    """Load, mount, then freeze the registries. Call once, after include_core()."""
    log = logging.getLogger("uvicorn.error")     # has an INFO handler under uvicorn
    for problem in unsafe_plugin_paths(plugins_dir)[:20]:
        log.warning("plugins: unsafe plugin path: %s", problem)
    records = host.load_all(plugins_dir)
    mount_plugins(app, records)
    freeze_registries()
    configured = bool(plugins_dir.strip())
    if not keys.PLUGIN_PUBLIC_KEYS:
        log.log(logging.WARNING if configured else logging.INFO,
                "plugins: no trusted publisher key is configured; no plugins loaded")
    elif not configured:
        log.info("plugins: VG_PLUGINS_DIR is not set; no plugins loaded")
    else:
        loaded = sum(r.status == "loaded" for r in records)
        log.info("plugins: %d loaded, %d disabled", loaded, len(records) - loaded)
    return records
