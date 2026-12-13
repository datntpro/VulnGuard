"""CycloneDX JSON SBOM import: bounded, no network, no evaluation. JSON only (XML/SPDX are follow-ups).

Defences, in order: size (caller), UTF-8 only (no NUL, so UTF-16 is refused), a single-pass bracket-depth pre-scan
(depth > MAX_DEPTH is rejected before ``json.loads`` ever recurses), ``json.loads`` with hooks that refuse
``NaN``/``Infinity``, huge integers and non-finite floats, then an iterative walk of ``components`` with bounded
depth and count. Duplicate JSON keys: the last one wins (documented). Every string is length-capped.
"""
import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from packageurl import PackageURL

from scanner.inventory import cpe as cpe_mod, purl as purl_mod

MAX_DEPTH = 64                 # JSON nesting
MAX_COMPONENT_DEPTH = 16       # components[].components[]...
MAX_COMPONENTS = 50_000
MAX_NAME, MAX_VERSION, MAX_VENDOR = 300, 100, 200
MAX_REJECTED_LISTED = 100
SPEC_VERSIONS = {"1.4", "1.5", "1.6"}
COMPONENT_TYPES = {"library", "framework", "application", "operating-system", "container", "firmware"}
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_TOKEN = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|[\[\]{}]|"')       # string | bracket | lone quote (= unterminated)
_SERIAL_OK = re.compile(r"[^A-Za-z0-9\-]")


class SbomError(ValueError):
    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.status = status


@dataclass
class Sbom:
    source: str                                   # software.source value: "sbom:<serial or sha256 prefix>"
    components: List[Dict] = field(default_factory=list)
    rejected: List[Dict] = field(default_factory=list)        # {"index", "name", "reason"} (first 100)
    rejected_total: int = 0
    skipped_types: Dict[str, int] = field(default_factory=dict)
    by_type: Dict[str, int] = field(default_factory=dict)
    by_ecosystem: Dict[str, int] = field(default_factory=dict)
    without_purl: int = 0
    purl_invalid: int = 0
    distro: Optional[str] = None
    spec_version: str = ""
    total_seen: int = 0


def _check_depth(text: str) -> None:
    depth = 0
    for m in _TOKEN.finditer(text):
        t = m.group()
        if t == '"':
            raise SbomError("JSON không hợp lệ (chuỗi không đóng)")
        if t == "[" or t == "{":
            depth += 1
            if depth > MAX_DEPTH:
                raise SbomError(f"JSON lồng quá {MAX_DEPTH} cấp")
        elif t == "]" or t == "}":
            depth -= 1


def _no_constant(name):
    raise ValueError("non-finite number")


def _parse_int(s: str):
    if len(s) > 30:
        raise ValueError("integer too long")
    return int(s)


def _parse_float(s: str):
    if len(s) > 40:
        raise ValueError("number too long")
    v = float(s)
    if not math.isfinite(v):
        raise ValueError("non-finite number")
    return v


def _clean(v: Any, limit: int) -> Optional[str]:
    if not isinstance(v, str):
        return None
    s = _CTRL.sub("", v).strip()
    return s[:limit] or None


def _distro_from_os(md_component: Any) -> Optional[str]:
    if not isinstance(md_component, dict) or md_component.get("type") != "operating-system":
        return None
    name, ver = _clean(md_component.get("name"), 60), _clean(md_component.get("version"), 40)
    if not name or not ver:
        return None
    cand = f"{name.lower().replace(' ', '')}-{ver}"
    return cand if purl_mod._distro_ecosystem(cand) else None


def _with_distro(p: PackageURL, distro: Optional[str]) -> PackageURL:
    if not distro or p.type not in ("deb", "rpm", "apk"):
        return p
    q = dict(p.qualifiers) if isinstance(p.qualifiers, dict) else {}
    if q.get("distro"):
        return p
    q["distro"] = distro
    return PackageURL(type=p.type, namespace=p.namespace, name=p.name, version=p.version, qualifiers=q,
                      subpath=p.subpath)


def _reject(res: Sbom, index: int, name: Any, reason: str) -> None:
    res.rejected_total += 1
    if len(res.rejected) < MAX_REJECTED_LISTED:
        res.rejected.append({"index": index, "name": (_clean(name, 80) or "-"), "reason": reason})


def parse_cyclonedx(raw: bytes, max_bytes: int) -> Sbom:
    """Validate and normalise a CycloneDX JSON document. File-level problems raise ``SbomError``."""
    if len(raw) > max_bytes:
        raise SbomError("File quá lớn", 413)
    if b"\x00" in raw:
        raise SbomError("File chứa byte NUL (không phải UTF-8 JSON)")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise SbomError("File phải là UTF-8")
    _check_depth(text)
    try:
        doc = json.loads(text, parse_constant=_no_constant, parse_int=_parse_int, parse_float=_parse_float)
    except RecursionError:
        raise SbomError("JSON lồng quá sâu")
    except (ValueError, TypeError) as e:
        raise SbomError(f"JSON không hợp lệ: {str(e)[:80]}")
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise SbomError("Không phải CycloneDX (bomFormat)")
    spec = doc.get("specVersion")
    if not isinstance(spec, str) or spec not in SPEC_VERSIONS:
        raise SbomError(f"specVersion không được hỗ trợ (cần {', '.join(sorted(SPEC_VERSIONS))})")
    comps = doc.get("components", [])
    if not isinstance(comps, list):
        raise SbomError("components phải là danh sách")

    serial = doc.get("serialNumber")
    ident = None
    if isinstance(serial, str):
        ident = _SERIAL_OK.sub("", serial.replace("urn:uuid:", ""))[:16] or None
    ident = ident or hashlib.sha256(raw).hexdigest()[:12]
    res = Sbom(source=f"sbom:{ident}", spec_version=spec)
    md = doc.get("metadata")
    res.distro = _distro_from_os(md.get("component") if isinstance(md, dict) else None)

    seen_keys = set()
    stack: List[Tuple[list, int]] = [(comps, 1)]
    index = 0
    while stack:
        items, depth = stack.pop()
        for c in items:
            index += 1
            res.total_seen += 1
            if res.total_seen > MAX_COMPONENTS:
                raise SbomError(f"Tối đa {MAX_COMPONENTS} component")
            if not isinstance(c, dict):
                _reject(res, index, None, "component không phải object")
                continue
            sub = c.get("components")
            if isinstance(sub, list) and sub:
                if depth + 1 > MAX_COMPONENT_DEPTH:
                    raise SbomError(f"components lồng quá {MAX_COMPONENT_DEPTH} cấp")
                stack.append((sub, depth + 1))
            ctype = c.get("type")
            if ctype not in COMPONENT_TYPES:
                key = str(ctype)[:30] if isinstance(ctype, str) else "-"
                res.skipped_types[key] = res.skipped_types.get(key, 0) + 1
                continue
            raw_name = c.get("name")
            name = _clean(raw_name, MAX_NAME + 1)
            if not name or len(name) > MAX_NAME:
                _reject(res, index, raw_name, "name thiếu hoặc dài quá %d" % MAX_NAME)
                continue
            ver_raw = c.get("version")
            version = _clean(ver_raw, MAX_VERSION + 1) if ver_raw is not None else None
            if version is not None and len(version) > MAX_VERSION:
                _reject(res, index, name, "version dài quá %d" % MAX_VERSION)
                continue
            vendor = None
            sup = c.get("supplier")
            if isinstance(sup, dict):
                vendor = _clean(sup.get("name"), MAX_VENDOR)
            vendor = vendor or _clean(c.get("publisher"), MAX_VENDOR) or _clean(c.get("group"), MAX_VENDOR)
            purl_s = None
            eco = None
            p = purl_mod.parse(c.get("purl"))
            if p is not None:
                p = _with_distro(p, res.distro)
                purl_s = p.to_string()
                eco, _pkg = purl_mod.to_osv(p)
            elif c.get("purl"):
                res.purl_invalid += 1                          # the component is still stored, without purl
            cpe = cpe_mod.parse(c.get("cpe"))
            dkey = (name.lower(), version, purl_s)
            if dkey in seen_keys:
                continue                                     # the same component listed twice
            seen_keys.add(dkey)
            item = {"name": name, "version": version, "vendor": vendor, "purl": purl_s, "cpe": cpe}
            res.components.append(item)
            res.by_type[ctype] = res.by_type.get(ctype, 0) + 1
            if purl_s is None:
                res.without_purl += 1
            else:
                k = eco or "(unmapped)"
                res.by_ecosystem[k] = res.by_ecosystem.get(k, 0) + 1
    return res
