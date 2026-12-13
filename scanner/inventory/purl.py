"""Package URL (PURL) parsing and mapping to OSV ecosystems.

`parse` accepts only a syntactically valid PURL of bounded size. `to_osv` maps it to the (ecosystem, package name)
pair the OSV-based knowledge base is keyed by; ecosystems of distributions carry the release ("Debian:12"), because
the same package name has different fixed versions per release. Unknown types give ecosystem None: no exact
match is possible for them.
"""
import re
from typing import Optional, Tuple

from packageurl import PackageURL

from scanner.inventory.names import normalize_name  # noqa: F401  (re-exported)

MAX_PURL = 500
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")

# purl distro qualifier ("debian-12", "ubuntu-22.04", "alpine-3.19") -> OSV ecosystem
_PEP503 = re.compile(r"[-_.]+")
_REL = re.compile(r"[0-9]{1,4}", re.ASCII)               # distro major release: 1-4 ASCII digits
_UBU = re.compile(r"[0-9]{2}\.[0-9]{2}", re.ASCII)
_ALP = re.compile(r"v?[0-9]{1,3}\.[0-9]{1,3}(\.[0-9]{1,3})?", re.ASCII)


def _major(v: str) -> Optional[str]:
    m = v.split(".")[0]
    return m if _REL.fullmatch(m) else None


_DISTRO = {
    "debian": lambda v: f"Debian:{_major(v)}" if _major(v) else None,
    "ubuntu": lambda v: f"Ubuntu:{v[:5]}" if _UBU.fullmatch(v[:5]) and (len(v) == 5 or v[5] == ".") else None,
    "alpine": lambda v: "Alpine:v" + ".".join(v.lstrip("v").split(".")[:2]) if _ALP.fullmatch(v) else None,
    "rocky": lambda v: f"Rocky Linux:{_major(v)}" if _major(v) else None,
    "almalinux": lambda v: f"AlmaLinux:{_major(v)}" if _major(v) else None,
}
_ALIASES = {"rockylinux": "rocky", "rocky-linux": "rocky", "alma": "almalinux", "almalinux-os": "almalinux"}


def parse(purl) -> Optional[PackageURL]:
    """Parsed PURL, or None for anything that is not a valid, reasonably sized, control-character-free PURL."""
    if not isinstance(purl, str):
        return None
    s = purl.strip()
    if not s.startswith("pkg:") or len(s) > MAX_PURL or _CTRL.search(s):
        return None
    try:
        p = PackageURL.from_string(s)
    except (ValueError, TypeError):
        return None
    if not p.name or any(_CTRL.search(str(x or "")) for x in (p.name, p.namespace, p.version, p.subpath)):
        return None             # percent-encoded control characters (%00) decode into the parts
    return p


def _distro_ecosystem(distro: str) -> Optional[str]:
    d = (distro or "").strip().lower()
    for i in range(len(d)):
        if d[i] == "-":
            name, ver = d[:i], d[i + 1:]
            name = _ALIASES.get(name, name)
            if name in _DISTRO and ver:
                eco = _DISTRO[name](ver)
                if eco:
                    return eco                  # else keep looking: "rocky-linux-9" splits again at the 2nd "-"
    return None


def to_osv(p: PackageURL, default_distro: Optional[str] = None) -> Tuple[Optional[str], Optional[str]]:
    """(OSV ecosystem, normalised package name) for a parsed PURL; (None, normalised name) when unmapped."""
    t, ns, name = p.type, p.namespace, p.name
    if t == "pypi":
        return "PyPI", normalize_name("PyPI", name)
    if t == "npm":
        return "npm", f"{ns}/{name}" if ns else name
    if t == "maven":
        return "Maven", f"{ns}:{name}" if ns else name
    if t == "golang":
        return "Go", f"{ns}/{name}" if ns else name
    if t == "cargo":
        return "crates.io", name
    if t == "gem":
        return "RubyGems", name
    if t == "composer":
        return "Packagist", f"{ns}/{name}".lower() if ns else name.lower()
    if t == "nuget":
        return "NuGet", name.lower()
    if t in ("deb", "rpm", "apk"):
        q = p.qualifiers if isinstance(p.qualifiers, dict) else {}
        eco = _distro_ecosystem(q.get("distro") or default_distro or "")
        return eco, name
    return None, name


def source_package(p: PackageURL) -> Optional[str]:
    """Source package name of a deb/rpm PURL (qualifier `upstream`), when different from the binary name."""
    q = p.qualifiers if isinstance(p.qualifiers, dict) else {}
    up = str(q.get("upstream") or "").split("@")[0].strip()
    return up[:300] if up and up != p.name else None


_OS_PLATFORM = {
    "debian": ("deb", "debian"), "ubuntu": ("deb", "ubuntu"), "alpine": ("apk", "alpine"),
    "rocky": ("rpm", "rocky"), "almalinux": ("rpm", "almalinux"), "alma": ("rpm", "almalinux"),
    "rhel": ("rpm", "rhel"), "centos": ("rpm", "centos"), "fedora": ("rpm", "fedora"),
}
_FMT_TYPE = {"deb": "deb", "rpm": "rpm", "apk": "apk"}
_EPOCH = re.compile(r"^(\d{1,9}):(.+)$")


def from_os_package(os_platform, os_version, fmt, name, version, arch=None, source=None) -> Optional[str]:
    """Build a PURL for an OS package reported without one (Wazuh syscollector, CSV rows). None when the format is
    not deb/rpm/apk or the name is unusable. The distro qualifier is only set when platform and version are known."""
    f = _FMT_TYPE.get(str(fmt or "").strip().lower())
    nm = str(name or "").strip()
    if not f or not nm or _CTRL.search(nm):
        return None
    plat = str(os_platform or "").strip().lower()
    ptype, ns = _OS_PLATFORM.get(plat, (f, plat if re.fullmatch(r"[a-z0-9._-]{1,40}", plat) else ""))
    ver = str(version or "").strip() or None
    qual = {}
    if f == "rpm" and ver:
        m = _EPOCH.match(ver)
        if m:
            qual["epoch"], ver = m.group(1), m.group(2)
    if arch and re.fullmatch(r"[A-Za-z0-9_.+-]{1,20}", str(arch)):
        qual["arch"] = str(arch)
    v = str(os_version or "").strip()
    if plat == "debian":
        v = v.split(".")[0]                   # Debian releases are identified by the major number
    if plat and v and re.fullmatch(r"[A-Za-z0-9._-]{1,20}", v):
        qual["distro"] = f"{ns or plat}-{v}"
    if source and str(source).strip() and str(source).strip() != nm and re.fullmatch(r"[A-Za-z0-9._+-]{1,200}", str(source).strip()):
        qual["upstream"] = str(source).strip()
    try:
        s = PackageURL(type=f, namespace=ns or None, name=nm, version=ver, qualifiers=qual or None).to_string()
    except (ValueError, TypeError):
        return None
    return s if len(s) <= MAX_PURL else None
