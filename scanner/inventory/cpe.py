"""CPE parsing and normalisation (stored for matching; the matcher itself lives elsewhere).

Accepts a CPE 2.3 formatted string (`cpe:2.3:a:vendor:product:version:...`) or a CPE 2.2 URI (`cpe:/a:vendor:...`)
and returns the 2.3 formatted string, lower-cased, at most 300 characters. A CPE whose vendor or product is a
wildcard (`*`, `-`, empty, or containing unescaped `*`/`?`) is rejected: it cannot identify a product.
"""
import re
from typing import List, Optional
from urllib.parse import unquote

MAX_CPE = 300
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_PARTS = {"a", "o", "h"}


def _split(s: str) -> List[str]:
    """Split on `:` that are not backslash-escaped."""
    out, cur, i = [], [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            cur.append(s[i:i + 2])
            i += 2
            continue
        if c == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return out


def _escape(v: str) -> str:
    return re.sub(r"([^A-Za-z0-9_.])", r"\\\1", v)


def _wild(v: str) -> bool:
    return v in ("", "*", "-") or bool(re.search(r"(?<!\\)[*?]", v))


def parse(cpe) -> Optional[str]:
    """Normalised CPE 2.3 formatted string, or None when invalid / wildcard vendor or product."""
    if not isinstance(cpe, str):
        return None
    s = cpe.strip()
    if not s or len(s) > MAX_CPE or _CTRL.search(s):
        return None
    low = s.lower()
    if low.startswith("cpe:2.3:"):
        comps = _split(low[len("cpe:2.3:"):])
        if len(comps) != 11:
            return None
    elif low.startswith("cpe:/"):
        comps = [unquote(c) for c in _split(low[len("cpe:/"):])]
        if not 3 <= len(comps) <= 7:
            return None
        comps = [_escape(c) if c not in ("", "-") else ("*" if c == "" else "-") for c in comps]
        comps += ["*"] * (11 - len(comps))
    else:
        return None
    if comps[0] not in _PARTS or _wild(comps[1]) or _wild(comps[2]):
        return None
    out = "cpe:2.3:" + ":".join(comps)
    return out if len(out) <= MAX_CPE else None


def vendor_product(cpe23: str):
    """(vendor, product, version) of a string returned by `parse`."""
    c = _split(cpe23[len("cpe:2.3:"):])
    return c[1], c[2], c[3]
