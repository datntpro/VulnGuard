"""The interface plugins import. See docs/PLUGINS.md.

    from api.plugins import plugin_api

    def register(ctx):
        plugin_api.register_router(ctx, router)

Every call takes the ``ctx`` given to the plugin's entry function. The id being registered must be
listed in the manifest's ``provides``; registrations are applied after the entry function returns.
"""
import re as _re
from typing import Any as _Any, Callable as _Callable, Optional as _Optional, Sequence as _Sequence

from api.auth_models import UserRole
from api.plugins import routes as _routes
from api.plugins.host import PluginContext, PluginRejected as _PluginRejected
from api.plugins.manifest import PLUGIN_API

__all__ = ["PLUGIN_API", "PluginContext", "UserRole", "register_ai_provider", "register_nav",
           "get_secret", "register_report_kind", "register_router", "register_scanner"]

_NAV_TOKEN = _re.compile(r"[a-z0-9_-]{1,64}")
_MAX_LABEL = 64


def _require_open(ctx: PluginContext) -> None:
    if ctx._closed:      # first, so a late call always gets the same error
        raise _PluginRejected("registration is closed")


def register_scanner(ctx: PluginContext, scan_type: str, cls: type, *, tool_name: str, label: str) -> None:
    """Declared in ``provides.scanners`` by tool_name."""
    ctx.register_scanner(scan_type, cls, tool_name=tool_name, label=label)


def register_ai_provider(ctx: PluginContext, name: str, *, family_fn: _Callable, client_builder: _Callable,
                         user_allowed: bool = False, secret_fields: _Sequence[str] = ()) -> None:
    """Declared in ``provides.ai_providers`` by name. ``secret_fields`` names the fields of the
    provider's config section, besides ``api_key``, that hold secrets."""
    ctx.register_ai_provider(name, family_fn=family_fn, client_builder=client_builder,
                             user_allowed=user_allowed, secret_fields=secret_fields)


def get_secret(section: dict, field: str) -> _Optional[str]:
    """The value of a secret field of the config section given to ``client_builder``."""
    from api.services import ai_config
    return ai_config.get_secret(section, field)


def register_report_kind(ctx: PluginContext, kind: str, prepare_fn: _Callable,
                         template_dir: _Optional[str] = None) -> None:
    """Declared in ``provides.report_kinds``. ``template_dir`` is confined to ``ctx.root``, the
    verified copy of the signed files; there is deliberately no way to pass another root."""
    ctx.register_report_kind(kind, prepare_fn, template_dir)


def register_router(ctx: PluginContext, router: _Any, *, name: _Optional[str] = None,
                    min_role: UserRole = UserRole.ANALYST, prefix: _Optional[str] = None) -> None:
    """Mount ``router`` under ``/api/p/<id>/`` for signed-in users of at least ``min_role``.

    ``name`` (default: the plugin id) is what ``provides.routes`` declares. ``prefix`` may only
    be ``/api/p/<id>`` (the default) or a path below it.
    """
    _require_open(ctx)
    try:
        role = UserRole(min_role)
    except ValueError:
        ctx._refuse("unknown min_role")
    try:
        copy, prefix = _routes.check_plugin_router(ctx.id, router, prefix)
    except ValueError as exc:
        ctx._refuse(str(exc))      # fixed messages; disables the plugin even if it catches this
    name = ctx.id if name is None else name
    mount = _routes.PluginMount(ctx.id, copy, prefix, role)
    ctx.stage("routes", name, lambda: _routes.add_mount(name, mount))


def register_nav(ctx: PluginContext, nav_id: str, *, page: str, label: str, admin_only: bool = False) -> None:
    """Add a navigation entry, reported by /api/features. Declared in ``provides.nav`` by id.

    ``admin_only`` only hides the entry; access control is the router's ``min_role``.
    """
    _require_open(ctx)
    if not all(isinstance(v, str) and _NAV_TOKEN.fullmatch(v) for v in (nav_id, page)):
        ctx._refuse("nav id and page must match [a-z0-9_-]+")
    if not (isinstance(label, str) and 0 < len(label) <= _MAX_LABEL and label.strip() and label.isprintable()):
        ctx._refuse("nav label must be 1-64 printable characters")
    entry = {"id": nav_id, "page": page, "label": label, "admin_only": bool(admin_only)}
    ctx.stage("nav", nav_id, lambda: _routes.add_nav(ctx.id, entry))
