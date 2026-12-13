"""Audit logging helpers shared by routes (lightweight: no PDF/pentest imports).

Lines go to stderr on child loggers of ``vulnguard.audit``. There is no in-app audit table.
"""
from __future__ import annotations

import logging
from typing import Any

_MAX_VALUE = 200


def configure_audit_logging() -> logging.Logger:
    """Make ``vulnguard.audit`` emit INFO regardless of root/uvicorn logging config (idempotent).

    Uvicorn only configures its own loggers, so without this the INFO lines are dropped by the
    root WARNING default. Lines go to stderr (same stream uvicorn/app logs use).
    """
    lg = logging.getLogger("vulnguard.audit")
    lg.setLevel(logging.INFO)
    if not any(getattr(h, "_vg_audit", False) for h in lg.handlers):
        h = logging.StreamHandler()
        h.setLevel(logging.INFO)
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        h._vg_audit = True  # type: ignore[attr-defined]
        lg.addHandler(h)
    return lg


class LongValue(str):
    """A string field that may be longer than the default cap (still bounded, still repr-quoted)."""
    audit_limit = 1500


def _quote(value: Any) -> str:
    """repr()-style quoting of a value truncated to 200 chars: control characters are escaped,
    so a value can never start a new log line or inject extra key=value pairs."""
    s = str(value)
    limit = getattr(value, "audit_limit", _MAX_VALUE)
    if len(s) > limit:
        s = s[:limit] + "..."
    return repr(s)


def audit_event(channel: str, action: str, actor: str, outcome: str, **fields: Any) -> None:
    """One structured line on ``vulnguard.audit.<channel>``: ``<action> actor=... outcome=... k=v``."""
    configure_audit_logging()
    parts = [action, f"actor={_quote(actor)}", f"outcome={_quote(outcome)}"]
    parts += [f"{k}={_quote(v)}" for k, v in fields.items()]
    logging.getLogger(f"vulnguard.audit.{channel}").info(" ".join(parts))
