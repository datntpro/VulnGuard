"""Version comparison per ecosystem: dpkg, rpm, apk, PEP 440, semver, Maven, RubyGems, NuGet, Composer.

`compare(ecosystem, a, b)` returns -1 / 0 / 1, or None when either version cannot be parsed (never guessed).
Every comparator is a linear scan (no regular-expression backtracking); versions longer than MAX_VERSION are
rejected. `in_range` applies OSV semantics: introduced <= v and (v < fixed or v <= last_affected).
"""
import re
from typing import List, Optional, Tuple

MAX_VERSION = 200


def _cmp(a, b) -> int:
    return (a > b) - (a < b)


def _digit(c: str) -> bool:
    return "0" <= c <= "9"


def _alpha(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z")


# ── dpkg (Debian policy 5.6.12) ──────────────────────────────────────────────────────────────────────
_DEB_OK = re.compile(r"[A-Za-z0-9.+~:\-]+", re.ASCII)


def _deb_order(c: str) -> int:
    if c == "~":
        return -1
    if _alpha(c):
        return ord(c)
    return ord(c) + 256


def _deb_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not _digit(a[i])) or (j < len(b) and not _digit(b[j])):
            ac = _deb_order(a[i]) if i < len(a) and not _digit(a[i]) else 0
            bc = _deb_order(b[j]) if j < len(b) and not _digit(b[j]) else 0
            if ac != bc:
                return _cmp(ac, bc)
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first = 0
        while i < len(a) and _digit(a[i]) and j < len(b) and _digit(b[j]):
            if not first:
                first = _cmp(a[i], b[j])
            i += 1
            j += 1
        if i < len(a) and _digit(a[i]):
            return 1
        if j < len(b) and _digit(b[j]):
            return -1
        if first:
            return first
    return 0


def _deb_split(v: str) -> Optional[Tuple[int, str, str]]:
    if not v or len(v) > MAX_VERSION or not _DEB_OK.fullmatch(v):
        return None
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        if not e.isascii() or not e.isdigit():
            return None
        epoch = int(e)
    if not v or ":" in v:
        return None
    up, _, rev = v.rpartition("-") if "-" in v else (v, "", "")
    return epoch, up, rev


def cmp_dpkg(a: str, b: str) -> Optional[int]:
    x, y = _deb_split(a), _deb_split(b)
    if x is None or y is None:
        return None
    return _cmp(x[0], y[0]) or _deb_part(x[1], y[1]) or _deb_part(x[2], y[2])


# ── rpm (rpmvercmp, epoch:version-release) ───────────────────────────────────────────────────────────
_RPM_OK = re.compile(r"[A-Za-z0-9.+~^_:\-]+", re.ASCII)


def _rpm_alnum(c: str) -> bool:
    return _digit(c) or _alpha(c)


def rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and not _rpm_alnum(a[i]) and a[i] not in "~^":
            i += 1
        while j < lb and not _rpm_alnum(b[j]) and b[j] not in "~^":
            j += 1
        ta, tb = i < la and a[i] == "~", j < lb and b[j] == "~"
        if ta or tb:
            if not ta:
                return 1
            if not tb:
                return -1
            i += 1
            j += 1
            continue
        ca, cb = i < la and a[i] == "^", j < lb and b[j] == "^"
        if ca or cb:
            if i >= la:
                return -1
            if j >= lb:
                return 1
            if not ca:
                return 1
            if not cb:
                return -1
            i += 1
            j += 1
            continue
        if not (i < la and j < lb):
            break
        si, sj = i, j
        if _digit(a[i]):
            while i < la and _digit(a[i]):
                i += 1
            while j < lb and _digit(b[j]):
                j += 1
            isnum = True
        else:
            while i < la and _alpha(a[i]):
                i += 1
            while j < lb and _alpha(b[j]):
                j += 1
            isnum = False
        sa, sb = a[si:i], b[sj:j]
        if not sa:
            return -1
        if not sb:
            return 1 if isnum else -1
        if isnum:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return _cmp(sa, sb)
    if i >= la and j >= lb:
        return 0
    return -1 if i >= la else 1


def _rpm_split(v: str) -> Optional[Tuple[int, str, Optional[str]]]:
    if not v or len(v) > MAX_VERSION or not _RPM_OK.fullmatch(v):
        return None
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        if not e.isascii() or not e.isdigit():
            return None
        epoch = int(e)
    if not v or ":" in v:
        return None
    if "-" in v:
        ver, _, rel = v.rpartition("-")
        return epoch, ver, rel
    return epoch, v, None


def cmp_rpm(a: str, b: str) -> Optional[int]:
    x, y = _rpm_split(a), _rpm_split(b)
    if x is None or y is None:
        return None
    r = _cmp(x[0], y[0]) or rpmvercmp(x[1], y[1])
    if r or x[2] is None or y[2] is None:           # a missing release matches any release
        return r
    return rpmvercmp(x[2], y[2])


# ── apk (Alpine) ─────────────────────────────────────────────────────────────────────────────────────
_APK = re.compile(r"(\d+(?:\.\d+)*)([a-z])?((?:_(?:alpha|beta|pre|rc|cm|svn|git|hg|p)\d*)*)(?:~[0-9a-f]+)?(?:-r(\d+))?",
                  re.ASCII)
_APK_SUF = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cm": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}


def _apk_parse(v: str):
    if not v or len(v) > MAX_VERSION:
        return None
    m = _APK.fullmatch(v)
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    sufs = [(_APK_SUF[s.rstrip("0123456789")], int(s[len(s.rstrip("0123456789")):] or 0))
            for s in m.group(3).split("_")[1:]] if m.group(3) else []
    return nums, m.group(2) or "", sufs, int(m.group(4) or 0)


def cmp_apk(a: str, b: str) -> Optional[int]:
    x, y = _apk_parse(a), _apk_parse(b)
    if x is None or y is None:
        return None
    n = max(len(x[0]), len(y[0]))
    r = _cmp(x[0] + [0] * (n - len(x[0])), y[0] + [0] * (n - len(y[0]))) or _cmp(x[1], y[1])
    if r:
        return r
    for k in range(max(len(x[2]), len(y[2]))):
        sx = x[2][k] if k < len(x[2]) else (0, 0)
        sy = y[2][k] if k < len(y[2]) else (0, 0)
        if sx != sy:
            return _cmp(sx, sy)
    return _cmp(x[3], y[3])


# ── PEP 440 ──────────────────────────────────────────────────────────────────────────────────────────
def cmp_pep440(a: str, b: str) -> Optional[int]:
    from packaging.version import InvalidVersion, Version
    if not a or not b or len(a) > MAX_VERSION or len(b) > MAX_VERSION:
        return None
    try:
        return _cmp(Version(a), Version(b))
    except InvalidVersion:
        return None


# ── semver (npm, cargo, Go) and its relatives (NuGet 4-part, Composer) ───────────────────────────────
_SEMVER = re.compile(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.\-]+))?(?:\+[0-9A-Za-z.\-]+)?",
                     re.ASCII)


def _sem_parse(v: str, parts: int):
    if not v or len(v) > MAX_VERSION:
        return None
    m = _SEMVER.fullmatch(v.strip())
    if not m:
        return None
    nums = [int(x) if x is not None else 0 for x in m.groups()[:4]]
    if parts == 3 and m.group(4) is not None:
        return None
    pre = m.group(5)
    ids = pre.split(".") if pre is not None else None
    if ids is not None and any(i == "" for i in ids):
        return None
    return nums, ids


def _pre_cmp(x: Optional[List[str]], y: Optional[List[str]]) -> int:
    if x is None and y is None:
        return 0
    if x is None:
        return 1                                    # a release is greater than its pre-release
    if y is None:
        return -1
    for p, q in zip(x, y):
        pn, qn = p.isdigit(), q.isdigit()
        if pn and qn:
            r = _cmp(int(p), int(q))
        elif pn != qn:
            r = -1 if pn else 1                     # numeric identifiers sort before alphanumeric ones
        else:
            r = _cmp(p.lower(), q.lower())
        if r:
            return r
    return _cmp(len(x), len(y))


def _cmp_semver_like(a: str, b: str, parts: int) -> Optional[int]:
    x, y = _sem_parse(a, parts), _sem_parse(b, parts)
    if x is None or y is None:
        return None
    return _cmp(x[0], y[0]) or _pre_cmp(x[1], y[1])


def cmp_semver(a: str, b: str) -> Optional[int]:
    return _cmp_semver_like(a, b, 3)


def cmp_nuget(a: str, b: str) -> Optional[int]:
    return _cmp_semver_like(a, b, 4)


# ── Maven ComparableVersion ──────────────────────────────────────────────────────────────────────────
_QUAL = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
_ALIAS = {"ga": "", "final": "", "release": "", "cr": "rc"}


class _Int:
    def __init__(self, v):
        self.v = v

    def is_null(self):
        return self.v == 0


class _Str:
    def __init__(self, s, followed_by_digit):
        if followed_by_digit and len(s) == 1:
            s = {"a": "alpha", "b": "beta", "m": "milestone"}.get(s, s)
        self.s = _ALIAS.get(s, s)

    def is_null(self):
        return self.s == ""

    def key(self):
        return (_QUAL.index(self.s), "") if self.s in _QUAL else (len(_QUAL), self.s)


class _List(list):
    def is_null(self):
        return len(self) == 0


def _item_cmp(x, y) -> int:
    """Port of ComparableVersion item ordering (None = missing)."""
    if x is None and y is None:
        return 0
    if x is None:
        return -_item_cmp(y, None)
    if isinstance(x, _Int):
        if y is None:
            return 0 if x.v == 0 else 1
        if isinstance(y, _Int):
            return _cmp(x.v, y.v)
        return 1
    if isinstance(x, _Str):
        if y is None:
            return _cmp(x.key(), (_QUAL.index(""), ""))
        if isinstance(y, _Int):
            return -1
        if isinstance(y, _Str):
            return _cmp(x.key(), y.key())
        return -1
    if y is None:
        return 0 if len(x) == 0 else _item_cmp(x[0], None)
    if isinstance(y, _Int):
        return -1
    if isinstance(y, _Str):
        return 1
    for k in range(max(len(x), len(y))):
        l = x[k] if k < len(x) else None
        r = y[k] if k < len(y) else None
        res = _item_cmp(l, r)
        if res:
            return res
    return 0


def _maven_parse(version: str):
    v = version.lower()
    root = _List()
    cur = root
    stack = [cur]
    is_digit = False
    start = 0

    def item(digit, s):
        if digit:
            return _Int(int(s.lstrip("0") or "0"))
        return _Str(s, False)

    for i, c in enumerate(v):
        if c == ".":
            cur.append(_Int(0) if i == start else item(is_digit, v[start:i]))
            start = i + 1
        elif c == "-":
            cur.append(_Int(0) if i == start else item(is_digit, v[start:i]))
            start = i + 1
            nl = _List()
            cur.append(nl)
            cur = nl
            stack.append(cur)
        elif _digit(c):
            if not is_digit and i > start:
                cur.append(_Str(v[start:i], True))
                start = i
                nl = _List()
                cur.append(nl)
                cur = nl
                stack.append(cur)
            is_digit = True
        else:
            if is_digit and i > start:
                cur.append(item(True, v[start:i]))
                start = i
                nl = _List()
                cur.append(nl)
                cur = nl
                stack.append(cur)
            is_digit = False
    if len(v) > start:
        cur.append(item(is_digit, v[start:]))
    while stack:
        lst = stack.pop()
        for k in range(len(lst) - 1, -1, -1):
            last = lst[k]
            if last.is_null():
                del lst[k]
            elif not isinstance(last, _List):
                break
    return root


_MAVEN_OK = re.compile(r"[A-Za-z0-9._+\-]+", re.ASCII)


def cmp_maven(a: str, b: str) -> Optional[int]:
    for v in (a, b):
        if not v or len(v) > MAX_VERSION or not _MAVEN_OK.fullmatch(v):
            return None
    return _item_cmp(_maven_parse(a), _maven_parse(b))


# ── RubyGems ─────────────────────────────────────────────────────────────────────────────────────────
_GEM_OK = re.compile(r"[0-9A-Za-z.\-]+", re.ASCII)


def _gem_segments(v: str):
    v = v.replace("-", ".pre.")
    segs = []
    for tok in v.split("."):
        for m in re.finditer(r"[0-9]+|[A-Za-z]+", tok):
            t = m.group()
            segs.append(int(t) if t.isdigit() else t.lower())
    return segs


def cmp_rubygems(a: str, b: str) -> Optional[int]:
    for v in (a, b):
        if not v or len(v) > MAX_VERSION or not _GEM_OK.fullmatch(v):
            return None
    x, y = _gem_segments(a), _gem_segments(b)
    for k in range(max(len(x), len(y))):
        p = x[k] if k < len(x) else 0
        q = y[k] if k < len(y) else 0
        if p == q:
            continue
        ps, qs = isinstance(p, str), isinstance(q, str)
        if ps and not qs:
            return -1
        if qs and not ps:
            return 1
        return _cmp(p, q)
    return 0


# ── dispatch ─────────────────────────────────────────────────────────────────────────────────────────
_BY_BASE = {
    "Debian": cmp_dpkg, "Ubuntu": cmp_dpkg, "Alpine": cmp_apk, "Rocky Linux": cmp_rpm, "AlmaLinux": cmp_rpm,
    "Red Hat": cmp_rpm, "PyPI": cmp_pep440, "npm": cmp_semver, "Go": cmp_semver, "crates.io": cmp_semver,
    "Maven": cmp_maven, "RubyGems": cmp_rubygems, "NuGet": cmp_nuget, "Packagist": cmp_semver,
}


def comparator(ecosystem: str):
    return _BY_BASE.get((ecosystem or "").split(":")[0])


def compare(ecosystem: str, a: str, b: str) -> Optional[int]:
    """-1/0/1, or None when the ecosystem is unknown or a version is unparseable."""
    fn = comparator(ecosystem)
    if fn is None or not isinstance(a, str) or not isinstance(b, str):
        return None
    try:
        return fn(a.strip(), b.strip())
    except (ValueError, RecursionError, OverflowError):
        return None


def in_range(ecosystem: str, version: str, introduced: Optional[str], fixed: Optional[str],
             last_affected: Optional[str]) -> Optional[bool]:
    """OSV interval test. None when a needed comparison is impossible (version or bound unparseable)."""
    if introduced not in (None, "", "0"):
        c = compare(ecosystem, version, introduced)
        if c is None:
            return None
        if c < 0:
            return False
    if fixed:
        c = compare(ecosystem, version, fixed)
        return None if c is None else c < 0
    if last_affected:
        c = compare(ecosystem, version, last_affected)
        return None if c is None else c <= 0
    return True if compare(ecosystem, version, version) is not None else None
