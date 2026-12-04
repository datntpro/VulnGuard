"""Report kind registry — report kind → preparer and Typst template directory.

Builtin kinds register when this module is imported. Their preparers live in
``api.services.pdf_export`` (this package must not depend on the API), so their entries carry
no ``prepare_fn``. Additional kinds register through register_report_kind() until freeze().

A custom ``template_dir`` is only ever *copied* into the per-render workspace: it is never
handed to Typst as ``--root``.
"""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from .root import ALLOWED_SUFFIXES

ENTRY = "report.typ"
_KIND_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")


@dataclass(frozen=True)
class ReportKind:
    kind: str
    prepare_fn: Optional[Callable[..., Any]]   # (rid, db, user, options) -> Prepared; None = builtin
    template_dir: Optional[Path] = None        # None = scanner/pdf/templates
    plugin_root: Optional[Path] = None


_kinds: Dict[str, ReportKind] = {}   # insertion order is the public order
_frozen = False


def check_template_dir(template_dir: Any, plugin_root: Any) -> Path:
    """Return the real path of ``template_dir``; raise ValueError unless it is a directory strictly
    inside ``plugin_root``, free of symlinks and hardlinks, holding a regular ``report.typ`` and
    (outside ``fonts/``) only file types the renderer accepts."""
    given = Path(template_dir)
    if ".." in given.parts:
        raise ValueError("template_dir must not contain '..'")
    try:
        root = Path(plugin_root).resolve(strict=True)
        path = given if given.is_absolute() else root / given
        # lstat every component below the plugin root, so a link is refused even if it points inside
        # (or back to the root itself): stop on the root's own spelling, not on what a path resolves to
        roots = (root, Path(os.path.abspath(plugin_root)))
        cur = path
        while cur not in roots:
            if cur.is_symlink():
                raise ValueError("template_dir must not contain symlinks")
            if cur.parent == cur:
                raise ValueError("template_dir is outside the plugin root")
            cur = cur.parent
        real = path.resolve(strict=True)
        if real == root or root not in real.parents:
            raise ValueError("template_dir is outside the plugin root")

        def fail(err: OSError) -> None:
            raise err

        for dp, dns, fns in os.walk(real, onerror=fail, followlinks=False):
            top = Path(dp).relative_to(real).parts[:1]
            for name in dns + fns:
                info = os.lstat(os.path.join(dp, name))
                if stat.S_ISLNK(info.st_mode):
                    raise ValueError("template_dir must not contain symlinks")
                if stat.S_ISDIR(info.st_mode):
                    continue
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("template_dir must hold only files and directories")
                if info.st_nlink > 1:
                    raise ValueError("template_dir must not contain hardlinks")
                # fonts/ is copied separately: other files there (licence texts) are left behind
                if top != ("fonts",) and Path(name).suffix.lower() not in ALLOWED_SUFFIXES:
                    raise ValueError("template_dir holds a file type the renderer does not accept")
        if not (real / ENTRY).is_file():
            raise ValueError(f"template_dir has no {ENTRY}")
    except (OSError, RuntimeError) as e:   # RuntimeError: symlink loop
        raise ValueError("template_dir is not readable") from e
    return real


def _add(entry: ReportKind) -> None:
    if _frozen:
        raise RuntimeError("report kind registry is frozen")
    if entry.kind in _kinds:
        raise ValueError(f"report kind already registered: {entry.kind}")
    _kinds[entry.kind] = entry


def register_report_kind(kind: str, prepare_fn: Callable[..., Any], template_dir: Any = None,
                         *, plugin_root: Any = None) -> None:
    """Register an additional report kind.

    ``prepare_fn(rid, db, user, options)`` must do the existence/permission checks and return a
    ``Prepared``. Without ``template_dir`` the builtin template is used; with it, ``plugin_root``
    (the directory it must stay inside) is required.
    """
    if not isinstance(kind, str) or not _KIND_RE.fullmatch(kind):
        raise ValueError(f"invalid report kind: {kind!r}")
    if not callable(prepare_fn):
        raise ValueError("prepare_fn must be callable")
    root = None
    if template_dir is not None:
        if plugin_root is None:
            raise ValueError("template_dir requires plugin_root")
        template_dir = check_template_dir(template_dir, plugin_root)
        root = Path(plugin_root).resolve()
    _add(ReportKind(kind, prepare_fn, template_dir, root))


def get(kind: Any) -> Optional[ReportKind]:
    return _kinds.get(kind) if isinstance(kind, str) else None


def kinds() -> Tuple[str, ...]:
    return tuple(_kinds)


def freeze() -> None:
    """Reject any further registration."""
    global _frozen
    _frozen = True


# ── Builtins (order matters) ────────────────────────────────────────────
for _kind in ("scan", "pentest", "webscan", "docreview"):
    _add(ReportKind(_kind, None))
