"""Spreadsheet-safe CSV cells: a value that starts like a formula must never be executed by Excel / Sheets / Calc.

``cell(v)`` is for every value that ends up in an exported CSV and can come from outside (hostnames, owners, titles).
Strings lose NUL and the other C0/C1 control characters, but keep line breaks (CR, LF) and tabs: a quoted CSV cell holds
them safely and multi-line text (descriptions, fix suggestions) stays readable. A string gets a leading ``'`` when its
first visible character is one of ``= + - @`` (also the full-width forms); numbers are written as numbers. Values are
quoted by the writer (``QUOTE_ALL`` or minimal quoting, which quotes any cell with a line break), so the prefix is the
only protection a spreadsheet needs.
"""
import unicodedata
from datetime import date, datetime
from typing import Any

_FORMULA_START = set("=+-@\t\r＝＋－＠")


def _drop_controls(s: str) -> str:
    return "".join(ch for ch in s if ch in "\n\r\t" or unicodedata.category(ch) != "Cc")


def _first_visible(s: str) -> str:
    for ch in s:
        if ch.isspace() or unicodedata.category(ch) == "Cf":   # spaces, zero-width and bidi marks do not hide a formula
            continue
        return ch
    return ""


def cell(v: Any) -> Any:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    s = _drop_controls(str(v))
    if s and _first_visible(s) in _FORMULA_START:
        return "'" + s
    return s
