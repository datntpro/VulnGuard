"""
Asset service — upsert/dedup/merge tài sản + tính lại risk score.

dedup_key: ưu tiên mac → hostname(lower) → ip. Nhờ vậy cùng 1 máy đổi IP vẫn gộp
đúng (nếu có mac/hostname). Observation thô từ connector được normalize rồi upsert.
"""
import ipaddress
import logging
import math
import re
import threading
import unicodedata
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from sqlalchemy import func, inspect as sa_inspect, update as sa_update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from api.asset_models import (
    Asset, AssetAlert, AssetSoftware, AssetVuln, AssetType, Criticality, Exposure,
    VULN_CLOSED, VULN_OPEN,
)
from scanner.connectors.base import CVE_RE, norm_status
from scanner.assets.scoring import asset_risk, band, score_vuln_row
from scanner.intel.feeds import epss_for, is_kev, kev_known

logger = logging.getLogger(__name__)

OWNER_MAX = 200   # khớp Asset.owner String(200)
TAG_MAX = 64
TAGS_MAX = 50
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


MAX_HOSTNAME_LEN = 253
# Placeholder identities every machine can report: treated as missing, never as a merge key
_PLACEHOLDER_HOSTS = {"localhost", "localhost.localdomain", "localhost.local"}
_PLACEHOLDER_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
_HEX12 = re.compile(r"[0-9a-f]{12}")


def norm_mac(v) -> Optional[str]:
    """aa:bb:cc:dd:ee:ff from AA-BB-.., aabb.ccdd.eeff, aabbccddeeff; None when not 12 hex digits."""
    if not isinstance(v, str):
        return None
    h = re.sub(r"[\s:.\-]", "", v).lower()
    if not _HEX12.fullmatch(h):
        return None
    mac = ":".join(h[i:i + 2] for i in range(0, 12, 2))
    return None if mac in _PLACEHOLDER_MACS else mac


def norm_ip(v) -> Optional[str]:
    if not isinstance(v, str) or not v.strip() or len(v) > 64:
        return None
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        return None


def norm_host(v) -> Optional[str]:
    """Hostname for display/compare: stripped, trailing dot removed, lowercase. None when empty, too long or
    when the value is really an IP address (the caller then treats it as the IP)."""
    if not isinstance(v, str):
        return None
    h = v.strip().rstrip(".").strip()
    if not h or len(h) > MAX_HOSTNAME_LEN or norm_ip(h):
        return None
    try:
        out = h.encode("idna").decode("ascii").lower()
    except UnicodeError:
        out = h.lower()
    return None if out in _PLACEHOLDER_HOSTS else out


def invalid_hostname(v) -> bool:
    """A hostname was given but is unusable (too long, ...): it must still block an IP-only merge into a named
    host. Blank values, IP-looking values and placeholders such as `localhost` are plain "missing"."""
    if not isinstance(v, str):
        return False
    h = v.strip().rstrip(".").strip()
    return bool(h) and norm_host(v) is None and not norm_ip(h) and h.lower() not in _PLACEHOLDER_HOSTS


def short_name(h: Optional[str]) -> Optional[str]:
    return h.split(".", 1)[0] if h else None


def _keys(norm: Dict):
    """Normalised identity (mac, hostname, ip). A hostname that is an IP address counts as the IP."""
    raw_host = norm.get("hostname")
    host = norm_host(raw_host)
    ip = norm_ip(norm.get("ip")) or (norm_ip(raw_host.strip().rstrip(".")) if isinstance(raw_host, str) else None)
    display = None
    if host:
        display = raw_host.strip().rstrip(".").strip()
        if not display.isascii():                 # IDN: store the ASCII (punycode) form so compares stay exact
            display = host
    return norm_mac(norm.get("mac")), host, ip, display


def has_identity(norm: Dict) -> bool:
    """True when the observation carries at least one usable key (hostname, ip or mac)."""
    mac, host, ip, _ = _keys(norm)
    return bool(mac or host or ip)


def _bad_char(ch: str) -> bool:
    """C0/C1 controls plus Unicode format/line/paragraph separators (bidi overrides, U+2028/2029...)."""
    return bool(_CONTROL_RE.match(ch)) or unicodedata.category(ch) in ("Cf", "Zl", "Zp")


def has_bad_chars(v: str) -> bool:
    return any(_bad_char(c) for c in v)


def _clean(v) -> str:
    return "".join(" " if _bad_char(c) else c for c in str(v)).strip()


def cap_owner(v) -> Optional[str]:
    """Connector-supplied owner: replace control chars, trim, truncate (never reject — a sync must not fail)."""
    s = _clean(v)[:OWNER_MAX].strip()
    return s or None


def cap_tags(existing, incoming=()) -> List[str]:
    """Clean tags: replace bad chars, truncate each to 64, drop empties, dedupe case-insensitively,
    at most 50. ``existing`` (user/earlier) tags are kept first, so the cap drops incoming tags, not user tags."""
    seen, out = set(), []
    for t in list(existing or []) + list(incoming or []):
        t = _clean(t)[:TAG_MAX].strip()
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return sorted(out[:TAGS_MAX])


def compute_dedup_key(mac: Optional[str], hostname: Optional[str], ip: Optional[str]) -> str:
    mac, host, ip, _ = _keys({"mac": mac, "hostname": hostname, "ip": ip})
    if mac:
        return "mac:" + mac
    if host:
        return "host:" + host
    if ip:
        return "ip:" + ip
    raise ValueError("no identity key")


def _enum_val(enum_cls, v, default):
    if v is None:
        return default
    try:
        return enum_cls(str(v).upper())
    except ValueError:
        return default


def _lc(a: Asset) -> str:
    return norm_host(a.hostname) or (a.hostname or "").strip().rstrip(".").lower()


def _find_existing(db: Session, mac, hostname, ip, named: bool = False) -> Optional[Asset]:
    """Match an observation to an asset. Arguments are already normalised (see _keys).

    1. MAC: strongest, a hostname change on a known MAC is a rename.
    2. Hostname: exact; a short name matches the single FQDN with that first label (and the reverse);
       different FQDNs never match each other; several candidates are broken by IP, else no match.
    3. IP: only when the observation has no hostname, or the candidate has none. An IP never merges two
       assets with different hostnames, and never an asset with a different MAC.
    """
    if mac:
        a = db.query(Asset).filter(
            (Asset.dedup_key == "mac:" + mac) |
            (Asset.mac.isnot(None) & (func.replace(func.lower(Asset.mac), "-", ":") == mac))).first()
        if a:
            return a
    if hostname:
        short = short_name(hostname)
        cands = db.query(Asset).filter((Asset.hostname_short == short) |
                                       (Asset.dedup_key == "host:" + hostname)).all()
        exact = [a for a in cands if _lc(a) == hostname or a.dedup_key == "host:" + hostname]
        if "." in hostname:
            loose = [a for a in cands if _lc(a) == short]          # short-only assets
            if loose and any("." in _lc(a) and _lc(a) != hostname and short_name(_lc(a)) == short for a in cands):
                # another domain already holds this label: a short-only asset is ambiguous, never adopt it
                loose = []
        else:
            loose = [a for a in cands if "." in _lc(a) and short_name(_lc(a)) == hostname]
        for group in (exact, loose):
            if len(group) == 1:
                return group[0]
            if len(group) > 1:
                by_ip = [a for a in group if ip and a.ip == ip]
                if len(by_ip) == 1:
                    return by_ip[0]
                logger.info("ambiguous hostname match for %s (%d candidates): treated as a new asset",
                            hostname, len(group))
                return None
    if ip:
        cands = db.query(Asset).filter((Asset.ip == ip) | (Asset.dedup_key == "ip:" + ip)).all()
        if mac:
            cands = [a for a in cands if not (a.mac and norm_mac(a.mac) not in (None, mac))]
        if hostname or named:
            cands = [a for a in cands if not _lc(a)]
            return cands[0] if len(cands) == 1 else None
        if len(cands) == 1:
            return cands[0]
        keyed = [a for a in cands if a.dedup_key == "ip:" + ip]
        return keyed[0] if len(keyed) == 1 else None
    return None


# sources written by people (not connectors); their criticality/exposure/owner/tags count as user-set
SOURCE_MANUAL = "manual"
SOURCE_CSV = "csv_import"
USER_SOURCES = (SOURCE_MANUAL, SOURCE_CSV)
USER_FIELDS = ("criticality", "exposure", "owner", "tags")


def find_asset(db: Session, norm: Dict) -> Optional[Asset]:
    """The existing asset an observation would be merged into by ``upsert_asset``, without writing anything."""
    mac, host, ip, _ = _keys(norm)
    if not (mac or host or ip):
        return None
    return _find_existing(db, mac, host, ip, named=invalid_hostname(norm.get("hostname")))


def classify_user_fields(existing: Optional[Asset], norm: Dict, override_locks: bool = False) -> Dict:
    """What a human-sourced observation may do to the criticality/exposure/owner/tags of ``existing``.

    Returns ``{"apply": {field: value}, "conflicts": [field], "ip_only": bool}``. A field the user already set by
    hand (``user_set_fields``) with a *different* value is a conflict and is skipped unless ``override_locks``.
    An IP-only row that matches a named asset (shared/DHCP address) never changes these fields at all.
    """
    given = {f: norm[f] for f in USER_FIELDS if norm.get(f) not in (None, "", [])}
    out = {"apply": {}, "conflicts": [], "ip_only": False}
    if not given:
        return out
    if existing is not None and existing.hostname and not norm.get("hostname") and not norm.get("mac"):
        out["ip_only"] = True
        return out
    locked = set((existing.user_set_fields or []) if existing is not None else [])
    for f, v in given.items():
        if existing is not None:
            cur = getattr(existing, f)
            cur = cur.value if hasattr(cur, "value") else cur
            if f == "tags":
                same = set(cap_tags(cur or [], v)) == set(cur or [])
            elif f == "owner":
                same = (cap_owner(v) or cur) == cur
            else:
                same = str(v).upper() == str(cur or "").upper()
            if same:
                continue
            if f in locked and not override_locks:
                out["conflicts"].append(f)
                continue
        out["apply"][f] = v
    return out


def upsert_user_asset(db: Session, norm: Dict, source: str, override_locks: bool = False) -> Dict:
    """``upsert_asset`` for a human decision (manual create, CSV import). The given criticality, exposure, owner and
    tags become user-set (connectors then leave them alone), tags are added to the existing ones, but a field the
    user already set to another value is kept unless ``override_locks`` (see ``classify_user_fields``).

    Returns ``{"asset", "existed", "changes": {field: (old, new)}, "conflicts": [...], "ip_only": bool}``."""
    existing = find_asset(db, norm)
    verdict = classify_user_fields(existing, norm, override_locks)
    asset = upsert_asset(db, {k: v for k, v in norm.items() if k not in USER_FIELDS}, source)
    changes = {}
    for f, v in verdict["apply"].items():
        old = getattr(asset, f)
        old = old.value if hasattr(old, "value") else old
        if f == "criticality":
            asset.criticality = _enum_val(Criticality, v, asset.criticality or Criticality.MEDIUM)
        elif f == "exposure":
            asset.exposure = _enum_val(Exposure, v, asset.exposure or Exposure.UNKNOWN)
        elif f == "owner":
            asset.owner = cap_owner(v) or asset.owner
        else:
            asset.tags = cap_tags(asset.tags or [], v)
        new = getattr(asset, f)
        new = new.value if hasattr(new, "value") else new
        if new != old:
            changes[f] = (old, new)
    asset.user_set_fields = sorted(set(asset.user_set_fields or []) | set(verdict["apply"]))
    db.flush()
    return {"asset": asset, "existed": existing is not None, "changes": changes,
            "conflicts": verdict["conflicts"], "ip_only": verdict["ip_only"]}


def upsert_asset(db: Session, norm: Dict, source: str) -> Asset:
    """norm: dict chuẩn hoá {hostname, ip, mac, asset_type, os, os_version, criticality,
    exposure, vlan, switch_port, nac_status, edr_agent_present, edr_health, owner, tags}."""
    mac, host, ip, display = _keys(norm)
    if not (mac or host or ip):
        raise ValueError("no identity key")
    asset = _find_existing(db, mac, host, ip, named=invalid_hostname(norm.get("hostname")))
    if not asset:
        key = compute_dedup_key(mac, host, ip)
        asset = db.query(Asset).filter(Asset.dedup_key == key).first()     # key already taken: reuse, never duplicate
        if not asset:
            asset = Asset(dedup_key=key)
            db.add(asset)
    else:
        # Nâng cấp dedup_key nếu nguồn mới cho định danh ổn định hơn (mac > hostname > ip)
        best = compute_dedup_key(mac or asset.mac, host or asset.hostname, ip or asset.ip)
        if best.startswith("mac:") or (best.startswith("host:") and (asset.dedup_key or "").startswith("ip:")):
            # tránh đụng unique nếu đã có asset khác giữ key này
            if not db.query(Asset).filter(Asset.dedup_key == best, Asset.id != asset.id).first():
                asset.dedup_key = best
    norm = {**norm, "mac": mac, "ip": ip, "hostname": display}
    # never replace a qualified name by its short form
    if asset.hostname and display and "." in asset.hostname and "." not in display \
            and short_name(_lc(asset)) == display.lower():
        norm["hostname"] = None
    # Fields a user set by hand (PATCH) are never overwritten by a connector. Re-read the flag so a PATCH
    # committed after this asset was loaded is still honoured.
    if sa_inspect(asset).persistent:
        db.refresh(asset, ["user_set_fields"])
    locked = set(asset.user_set_fields or [])
    # Merge — chỉ ghi đè khi có giá trị mới (không xoá dữ liệu cũ bằng None)
    for f in ("hostname", "ip", "mac", "os", "os_version", "vlan", "switch_port", "nac_status",
              "edr_health"):
        if norm.get(f) and f not in locked:
            setattr(asset, f, norm[f])
    if norm.get("owner") and "owner" not in locked:
        owner = cap_owner(norm["owner"])
        if owner:
            asset.owner = owner
    if norm.get("asset_type"):
        asset.asset_type = _enum_val(AssetType, norm["asset_type"], AssetType.UNKNOWN)
    if norm.get("criticality") and "criticality" not in locked:
        asset.criticality = _enum_val(Criticality, norm["criticality"], asset.criticality or Criticality.MEDIUM)
    if norm.get("exposure") and "exposure" not in locked:
        asset.exposure = _enum_val(Exposure, norm["exposure"], asset.exposure or Exposure.UNKNOWN)
    if "edr_agent_present" in norm and norm["edr_agent_present"] is not None:
        asset.edr_agent_present = bool(norm["edr_agent_present"])
    if norm.get("tags") and "tags" not in locked:
        asset.tags = cap_tags(asset.tags or [], norm["tags"])
    asset.hostname_short = short_name(norm_host(asset.hostname)) if asset.hostname else None
    asset.sources = sorted(set((asset.sources or []) + [source]))
    now = datetime.utcnow()
    asset.last_seen = now
    asset.source_last_seen = {**(asset.source_last_seen if isinstance(asset.source_last_seen, dict) else {}),
                              source: now.isoformat()}
    db.flush()
    return asset


def find_asset(db: Session, keys: Dict) -> Optional[Asset]:
    """The existing asset these host keys identify (same rules as upsert_asset), or None. Never creates."""
    mac, host, ip, _ = _keys(keys)
    if not (mac or host or ip):
        return None
    return _find_existing(db, mac, host, ip, named=invalid_hostname(keys.get("hostname")))


def connector_sources() -> set:
    from api.connector_models import ConnectorKind
    return {k.value.lower() for k in ConnectorKind}


def is_stale(asset: Asset, now: Optional[datetime] = None, stale_days: Optional[int] = None) -> bool:
    """True when the asset has at least one connector source and none of them reported it within stale_days.
    Manual / import-only assets are never stale. Assets without per-source history (rows from before m0023) fall
    back to ``last_seen``."""
    from api.config import settings
    now = now or datetime.utcnow()
    days = settings.stale_days if stale_days is None else stale_days
    conn = connector_sources() & set(asset.sources or [])
    if not conn or days <= 0:
        return False
    seen = asset.source_last_seen if isinstance(asset.source_last_seen, dict) else {}
    stamps = [str(seen[s]) for s in conn if seen.get(s)]
    if stamps:
        try:
            latest = max(datetime.fromisoformat(t) for t in stamps)
        except ValueError:
            latest = asset.last_seen
    else:
        latest = asset.last_seen
    return latest is not None and latest < now - timedelta(days=days)


# One bulk risk/match pass at a time: manual /recompute, /rematch and the post-KB-update job wait for each other.
BULK_LOCK = threading.Lock()
MAX_SOFTWARE_PER_ASSET = 20000
_SW_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _clean_sw(v, n: int) -> Optional[str]:
    if v is None:
        return None
    t = _SW_CTRL.sub("", str(v)).strip()
    return t[:n] or None


def replace_software(db: Session, asset: Asset, items: List[Dict], source: str) -> bool:
    """Replace the software rows of `asset` that came from `source`. Names/versions are cleaned of control and
    bidi characters and capped; the list is capped at MAX_SOFTWARE_PER_ASSET (extra rows are dropped, logged).
    Each row gets a canonical PURL, OSV ecosystem and normalised package name when derivable; a CPE is stored
    only when it parses (wildcard vendor/product rejected)."""
    from scanner.inventory import cpe as cpe_mod, purl as purl_mod
    q = db.query(AssetSoftware).filter(AssetSoftware.asset_id == asset.id, AssetSoftware.source == source)
    before = sorted((r.name, r.version or "", r.purl or "", r.cpe or "") for r in q.all())
    q.delete()
    if len(items) > MAX_SOFTWARE_PER_ASSET:
        logger.warning("software list of %s capped at %s of %s rows", asset.id, MAX_SOFTWARE_PER_ASSET, len(items))
    for it in items[:MAX_SOFTWARE_PER_ASSET]:
        name = _clean_sw(it.get("name"), 300)
        if not name:
            continue
        purl_s = eco = pkg = src_name = None
        p = purl_mod.parse(it.get("purl"))
        if p is not None:
            purl_s = p.to_string()
            eco, pkg = purl_mod.to_osv(p)
            src_name = purl_mod.source_package(p)
            # Postgres rejects values longer than the column (SQLite does not): drop the identity of such a row
            if len(purl_s) > 500 or len(pkg or "") > 300 or len(eco or "") > 40:
                purl_s = eco = pkg = src_name = None
        src_name = _clean_sw(it.get("source_name"), 300) or src_name
        db.add(AssetSoftware(asset_id=asset.id, name=name, version=_clean_sw(it.get("version"), 100),
                             vendor=_clean_sw(it.get("vendor"), 200), cpe=cpe_mod.parse(it.get("cpe")),
                             purl=purl_s, ecosystem=eco, pkg_name=pkg, source_name=src_name, source=source))
    db.flush()
    after = sorted((r.name, r.version or "", r.purl or "", r.cpe or "")
                   for r in db.query(AssetSoftware).filter(AssetSoftware.asset_id == asset.id,
                                                           AssetSoftware.source == source).all())
    return before != after                              # True when the package list actually changed


def upsert_alert(db: Session, asset: Asset, norm: Dict, source: str):
    existing = None
    if norm.get("external_id"):
        existing = db.query(AssetAlert).filter(AssetAlert.asset_id == asset.id,
                                               AssetAlert.external_id == norm["external_id"]).first()
    a = existing or AssetAlert(asset_id=asset.id)
    a.source = source
    a.external_id = norm.get("external_id")
    a.title = (norm.get("title") or "")[:500]
    a.severity = norm.get("severity")
    a.status = norm.get("status")
    a.technique = norm.get("technique")
    a.detected_at = norm.get("detected_at")
    a.raw = norm.get("raw")
    if not existing:
        db.add(a)
    db.flush()


_VENDOR_ID_RE = re.compile(r"(QID|TENABLE|OPENVAS)-[A-Za-z0-9.\-]{1,40}", re.ASCII)
_GHSA_RE = re.compile(r"ghsa(-[2-9cfghjmpqrvwx]{4}){3}", re.ASCII)
_SEVERITIES = {"critical": "critical", "high": "high", "medium": "medium", "moderate": "medium",
               "low": "low", "info": "info", "informational": "info", "untriaged": "info"}
NOT_REPORTED = "closed:not_reported"       # alert the vendor stopped reporting (reconcile)
_CLOSED_ALERT = ("closed", "resolved", "fixed", "dismissed", "false_positive", NOT_REPORTED)


def valid_vuln_id(vuln_id) -> Optional[str]:
    """Canonical id: an uppercase CVE, a GHSA id, or a vendor id (QID-/TENABLE-/OPENVAS-). None when invalid."""
    v = str(vuln_id or "").strip()
    if not v or len(v) > 50:
        return None
    if CVE_RE.fullmatch(v.upper()):
        return v.upper()
    if _GHSA_RE.fullmatch(v.lower()):
        return "GHSA" + v[4:].lower()                      # advisory ids without a CVE (matcher findings)
    return v if _VENDOR_ID_RE.fullmatch(v) else None


def _clean_cvss(cvss) -> Optional[float]:
    if isinstance(cvss, bool):
        return None
    try:
        f = float(cvss)
    except (TypeError, ValueError):
        return None
    return None if not math.isfinite(f) else max(0.0, min(10.0, f))


MAX_REPORTERS = 20
MATCHER_SOURCE = "vg_match"


def _iso(d: Optional[datetime]) -> Optional[str]:
    return d.isoformat() if d else None


def _reporters(v: AssetVuln) -> Dict[str, dict]:
    """Reporter map of a row; anything that is not a dict of dicts (NULL, "[]", garbage) counts as empty.
    Statuses are normalised: anything but "open" (any case) is CLOSED."""
    r = v.reporters
    if not isinstance(r, dict):
        return {}
    out = {}
    for k, x in r.items():
        if isinstance(x, dict):
            d = dict(x)
            d["status"] = VULN_OPEN if str(d.get("status") or "").strip().upper() == VULN_OPEN else VULN_CLOSED
            out[str(k)] = d
    return out


def _effective_reporters(v: AssetVuln) -> Dict[str, dict]:
    """Reporter map, rebuilt from the row's own `source` when the row is OPEN but the map names no OPEN reporter
    (not yet backfilled, or damaged): the owner of an OPEN row is its one reporter. An OPEN row with no source
    gets the placeholder reporter "unknown" (no real source can close it; P0 always set `source`)."""
    rep = _reporters(v)
    if v.status == VULN_OPEN and not any(x.get("status") == VULN_OPEN for x in rep.values()):
        rep[v.source or "unknown"] = {"status": VULN_OPEN, "last_seen": _iso(v.last_seen),
                                      "external_id": v.external_id}
    return rep


def _cap_reporters(rep: Dict[str, dict]) -> Dict[str, dict]:
    """Keep at most MAX_REPORTERS entries: drop the oldest CLOSED ones first, then the oldest OPEN ones, never
    the most recent OPEN reporter."""
    if len(rep) <= MAX_REPORTERS:
        return rep
    order = sorted(rep, key=lambda k: (rep[k].get("status") == VULN_OPEN, str(rep[k].get("last_seen") or "")))
    for k in order[: len(rep) - MAX_REPORTERS]:
        del rep[k]
    return rep


def _apply_reporters(v: AssetVuln, rep: Dict[str, dict], now: datetime) -> None:
    """Store the reporter map and derive status / closed_at / source from it."""
    v.reporters = _cap_reporters(rep)
    open_src = [k for k, x in v.reporters.items() if x.get("status") == VULN_OPEN]
    if open_src:
        v.status = VULN_OPEN
        v.closed_at = None
        if v.source not in open_src:
            v.source = max(open_src, key=lambda k: str(v.reporters[k].get("last_seen") or ""))
    else:
        if v.status != VULN_CLOSED:
            v.closed_at = now
        v.status = VULN_CLOSED


_RETRY = object()
_CAS_ATTEMPTS = 8


def _claim_version(db: Session, v: AssetVuln) -> bool:
    """Optimistic compare-and-set on `rep_version` (works on SQLite and Postgres, unlike SELECT ... FOR UPDATE which
    SQLite ignores): bump the version only if nobody committed a change to this row since we read it. On success the
    row is write-locked until our commit, so the status we derive from the map we read cannot be overwritten."""
    ver = v.rep_version or 0
    r = db.execute(sa_update(AssetVuln.__table__)
                   .where(AssetVuln.__table__.c.id == v.id, func.coalesce(AssetVuln.__table__.c.rep_version, 0) == ver)
                   .values(rep_version=ver + 1))
    if r.rowcount != 1:
        return False
    v.rep_version = ver + 1
    return True


def upsert_vuln(db: Session, asset: Asset, cve: str, cvss: Optional[float], title: str,
                source: str, severity: Optional[str] = None, status: str = VULN_OPEN,
                external_id: Optional[str] = None, seen_at: Optional[datetime] = None) -> Optional[AssetVuln]:
    """Create/update one vulnerability row (unique per asset + id) and record `source` as one of its reporters.
    The read-modify-write of the reporter map is guarded by a compare-and-set on `rep_version` and retried when
    another session committed in between.

    The row is OPEN while any reporter says OPEN; a source can only close its own report (a CLOSED update from a
    source that never reported the row is ignored and returns None). The last OPEN reporter closing closes the
    row; any OPEN report reopens it. Raises ValueError for an invalid id. CVSS: a scanner value is never lowered
    by a matcher estimate (sources starting with ``vg_match``).
    """
    for _ in range(_CAS_ATTEMPTS):
        r = _upsert_vuln_once(db, asset, cve, cvss, title, source, severity, status, external_id, seen_at)
        if r is not _RETRY:
            return r
    raise RuntimeError("asset vulnerability row is being changed concurrently; retry the sync")


def _upsert_vuln_once(db, asset, cve, cvss, title, source, severity, status, external_id, seen_at):
    vid = valid_vuln_id(cve)
    if vid is None:
        raise ValueError("invalid vulnerability id")
    status = norm_status(status)
    now = datetime.utcnow()
    if seen_at is not None and seen_at <= now:       # a vendor timestamp in the future is not trusted
        now = seen_at
    # populate_existing + compare-and-set (_claim_version): status is derived from the reporter map, so the map must be the committed one
    # (a stale session must not write a status computed from an outdated map)
    v = (db.query(AssetVuln).filter(AssetVuln.asset_id == asset.id, AssetVuln.cve == vid)
         .populate_existing().first())
    is_new = v is None
    prev_status, prev_closed = (None, None) if v is None else (v.status, v.closed_at)
    if v is None:
        v = AssetVuln(asset_id=asset.id, cve=vid, status=VULN_OPEN, first_seen=now, rep_version=0)
        try:
            with db.begin_nested():          # another session may insert the same (asset, id) first
                db.add(v)
                db.flush()
        except IntegrityError:
            return _RETRY
        rep: Dict[str, dict] = {}
    else:
        rep = _effective_reporters(v)
        if status == VULN_CLOSED and v.status != VULN_CLOSED and \
                (rep.get(source) or {}).get("status") != VULN_OPEN:
            return None
        if not _claim_version(db, v):
            return _RETRY
    sev = _SEVERITIES.get(str(severity or "").strip().lower())
    clean = _clean_cvss(cvss)
    # a matcher estimate only fills a gap: it never replaces (or lowers) a value any scanner reporter has given
    if clean is not None and (v.cvss_score is None or not source.startswith(MATCHER_SOURCE)
                              or all(k.startswith(MATCHER_SOURCE) for k in rep)):
        v.cvss_score = clean
    # a matcher report on a row a scanner also reports must not rewrite what the scanner wrote (title, severity,
    # external id, display source): its own external id lives in its reporter entry
    shared = source.startswith(MATCHER_SOURCE) and any(not k.startswith(MATCHER_SOURCE) for k in rep)
    if not shared:
        v.title = (str(title) if title else (v.title or vid))[:500]
        v.severity = sev or v.severity
    ext = str(external_id)[:200] if external_id else (rep.get(source) or {}).get("external_id")
    if external_id and not shared:
        v.external_id = ext
    rep[source] = {"status": status, "last_seen": _iso(now), "external_id": ext}
    if status == VULN_OPEN and not shared:
        v.source = source
    v.last_seen = now
    _apply_reporters(v, rep, now)
    if CVE_RE.fullmatch(vid):
        v.epss = epss_for(vid)
        v.kev = is_kev(vid)
    from scanner.assets import remediation
    remediation.on_report(v, asset, is_new, prev_status, prev_closed, now)
    db.flush()
    return v


def close_report(db: Session, vuln: AssetVuln, source: str, reason: str = "") -> bool:
    """Close `source`'s report on `vuln` (no-op when it has none or it is already closed). The row closes only
    when no other reporter is still OPEN. Returns True when the report changed. Same compare-and-set as upsert_vuln."""
    for _ in range(_CAS_ATTEMPTS):
        db.refresh(vuln)                             # committed state
        rep = _effective_reporters(vuln)
        cur = rep.get(source)
        if not cur or cur.get("status") != VULN_OPEN:
            return False
        if not _claim_version(db, vuln):
            continue
        logger.info("asset vuln %s on %s: %s report closed (%s)", vuln.cve, vuln.asset_id, source, reason or "-")
        now = datetime.utcnow()
        rep[source] = {**cur, "status": VULN_CLOSED, "last_seen": _iso(now)}
        _apply_reporters(vuln, rep, now)
        db.flush()
        return True
    raise RuntimeError("asset vulnerability row is being changed concurrently; retry the sync")


def backfill_vuln_reporters(engine) -> int:
    """One-time (ledger mark `inventory_vuln_reporters_pending`): rows without `reporters` get
    {source or "unknown": {status, last_seen}}. Only rows with reporters IS NULL are touched, so a retry is safe."""
    from sqlalchemy import text
    with engine.connect() as conn:
        if not conn.execute(text("SELECT 1 FROM pentest_schema_migrations "
                                 "WHERE name = 'inventory_vuln_reporters_pending'")).first():
            return 0
    n = 0
    with Session(bind=engine) as db:
        for v in db.query(AssetVuln).filter(AssetVuln.reporters.is_(None)).all():
            v.reporters = {v.source or "unknown": {"status": v.status or VULN_OPEN,
                                                   "last_seen": _iso(v.last_seen), "external_id": v.external_id}}
            n += 1
        db.commit()
    with engine.connect() as conn:
        conn.execute(text("DELETE FROM pentest_schema_migrations WHERE name = 'inventory_vuln_reporters_pending'"))
        conn.commit()
    logger.warning("[Startup] inventory: reporters filled for %s asset vuln row(s)", n)
    return n


def _unconfirmed_binary_match(v) -> bool:
    """A finding only the matcher's binary-name fallback reports (no scanner confirms it): too weak to raise risk."""
    if getattr(v, "match_method", None) != "binary_name":
        return False
    return not any(not k.startswith(MATCHER_SOURCE) and (x or {}).get("status") == VULN_OPEN for k, x in (v.reporters or {}).items())


def recompute_asset_risk(db: Session, asset: Asset, refresh_intel: bool = False,
                         active_alerts: Optional[int] = None) -> float:
    """Enrich + chấm điểm từng vuln MỞ, rồi tổng hợp điểm asset. Vuln đã đóng không tính. Trả risk_score.

    `refresh_intel=True` overwrites each row's EPSS/KEV with the current intel (used after a knowledge-base update:
    without it only empty values are filled and old EPSS stays). `active_alerts` lets a batch caller pass a count it
    already computed with one grouped query."""
    if active_alerts is None:
        active_alerts = db.query(AssetAlert).filter(
            AssetAlert.asset_id == asset.id,
            func.lower(AssetAlert.status).notin_(_CLOSED_ALERT),
        ).count()
    asset.active_alert_count = active_alerts
    scores = []
    closed = 0
    excluded = []                                         # set aside by a person (false positive / accepted risk)
    now = datetime.utcnow()
    top = None   # factors của vuln rủi ro cao nhất — để giải thích threat/context trên asset
    for v in asset.vulns:
        if v.status != VULN_OPEN:
            v.risk_score = 0.0
            closed += 1
            continue
        from scanner.assets.remediation import is_excluded
        if is_excluded(v, now):                           # D13: scored 0 until the acceptance expires
            v.risk_score = 0.0
            excluded.append({"cve": v.cve, "reason": v.workflow_status,
                             "until": v.accepted_until.isoformat() if v.accepted_until else None})
            continue
        if _unconfirmed_binary_match(v):                  # shown as probable, never scored: v.risk_score stays 0
            v.risk_score = 0.0
            continue
        if CVE_RE.fullmatch(v.cve or ""):
            if refresh_intel:
                e = epss_for(v.cve)
                if e is not None:                          # the KB knows this CVE: its values are authoritative
                    v.epss = e
                    if is_kev(v.cve):
                        v.kev = True
                    elif kev_known():                      # lower the flag only when the KB really carries KEV rows
                        v.kev = False
                elif is_kev(v.cve):                        # not in the KB's EPSS table: never wipe what another
                    v.kev = True                           # reporter set; only add what the KB can confirm
            else:
                if v.epss is None:
                    v.epss = epss_for(v.cve)
                if not v.kev:
                    v.kev = is_kev(v.cve)
        r = score_vuln_row(v, asset)
        v.risk_score = r["score"]
        scores.append(r["score"])
        if top is None or r["score"] > top[0]:
            top = (r["score"], v.cve, r["factors"])
    agg = asset_risk(scores, active_alerts)
    asset.risk_score = agg["score"]
    factors = {**agg["factors"], "band": band(agg["score"]), "vuln_count": len(scores),
               "open_vuln_count": len(scores), "closed_vuln_count": closed, "excluded": excluded}
    if top:
        factors["top_cve"] = top[1]
        factors["threat_mult"] = top[2].get("threat_mult")
        factors["context_mult"] = top[2].get("context_mult")
        factors["top_cvss"] = top[2].get("cvss")
        factors["top_epss"] = top[2].get("epss")
        factors["top_kev"] = top[2].get("kev")
    asset.risk_factors = factors
    db.flush()
    return asset.risk_score


RECOMPUTE_BATCH = 500


def recompute_all(db: Session, batch: int = RECOMPUTE_BATCH) -> int:
    """Recompute every asset's risk, committing every `batch` assets (a long run no longer holds one huge write
    transaction). Takes BULK_LOCK, so it queues behind the post-KB-update rescoring instead of racing it."""
    with BULK_LOCK:
        ids = [r[0] for r in db.query(Asset.id).order_by(Asset.id).all()]
        for i in range(0, len(ids), batch):
            for a in db.query(Asset).filter(Asset.id.in_(ids[i:i + batch])).all():
                recompute_asset_risk(db, a)
            db.commit()
        return len(ids)


def backfill_hostname_short(engine) -> int:
    """One-time normalisation of existing rows (ledger mark `inventory_hostname_backfill_pending`): fill
    `hostname_short`, store MACs in the canonical form and move a hostname that is really an IP address into `ip`.
    Existing damage from the old merge rules is only COUNTED and logged, never repaired automatically:
    (a) FQDN + short-only rows sharing a first label, (b) rows renamed by the old IP merge (the dedup key
    names another host than the stored hostname)."""
    from sqlalchemy import text
    with engine.connect() as conn:
        if not conn.execute(text("SELECT 1 FROM pentest_schema_migrations "
                                 "WHERE name = 'inventory_hostname_backfill_pending'")).first():
            return 0
    n = split = renamed = ip_conflicts = 0
    groups: Dict[str, List[Asset]] = {}
    with Session(bind=engine) as db:
        for a in db.query(Asset).filter((Asset.hostname.isnot(None)) | (Asset.mac.isnot(None))).all():
            if a.mac and norm_mac(a.mac) and norm_mac(a.mac) != a.mac:
                a.mac = norm_mac(a.mac)
            if a.hostname and norm_ip(a.hostname.strip().rstrip(".")):
                hip = norm_ip(a.hostname.strip().rstrip("."))
                if not a.ip:
                    a.ip = hip
                elif a.ip != hip:
                    # the asset already has its own IP: keep it, the IP-valued hostname is dropped (logged)
                    ip_conflicts += 1
                    logger.info("[Startup] inventory: asset %s keeps ip %s; IP-valued hostname %s dropped",
                                a.id, a.ip, hip)
                if (a.dedup_key or "").startswith("host:") and norm_ip(a.dedup_key[5:]) == hip:
                    free = "ip:" + hip
                    if not db.query(Asset).filter(Asset.dedup_key == free, Asset.id != a.id).first():
                        a.dedup_key = free
                a.hostname = None
            if a.hostname:
                h = norm_host(a.hostname)
                if a.hostname_short is None:
                    a.hostname_short = short_name(h)
                    n += 1
                if h:
                    groups.setdefault(short_name(h), []).append(a)
                    key = (a.dedup_key or "")
                    if key.startswith("host:") and norm_host(key[5:]) not in (h, short_name(h)):
                        renamed += 1
        for members in groups.values():
            if any("." not in norm_host(m.hostname) for m in members) and \
                    any("." in norm_host(m.hostname) for m in members):
                split += 1
        db.commit()
    with engine.connect() as conn:
        conn.execute(text("DELETE FROM pentest_schema_migrations "
                          "WHERE name = 'inventory_hostname_backfill_pending'"))
        conn.commit()
    logger.warning("[Startup] inventory: hostname_short filled for %s asset(s); to review manually (not merged "
                   "automatically): %s hostname group(s) with a short-name asset next to a qualified one, "
                   "%s asset(s) whose hostname differs from the host they were created for; %s IP-valued hostname(s) "
                   "dropped because the asset keeps another IP", n, split, renamed, ip_conflicts)
    return n


def recompute_if_pending(engine) -> int:
    """Run the one-time m0016 normalisation, then (after the m0015 cleanup) recompute every asset risk once. The
    ledger marks are removed afterwards. Never raises (must not block boot)."""
    from sqlalchemy import text
    try:
        backfill_hostname_short(engine)
    except Exception:
        logger.exception("hostname_short backfill failed (will retry next boot)")
    try:
        backfill_vuln_reporters(engine)
    except Exception:
        logger.exception("vuln reporters backfill failed (will retry next boot)")
    try:
        from scanner.assets.remediation import backfill_due_dates
        backfill_due_dates(engine)
    except Exception:
        logger.exception("remediation due date backfill failed (will retry next boot)")
    try:
        with engine.connect() as conn:
            pending = conn.execute(text("SELECT 1 FROM pentest_schema_migrations "
                                        "WHERE name = 'inventory_recompute_pending'")).first()
        if not pending:
            return 0
        with Session(bind=engine) as db:
            n = recompute_all(db)
        with engine.connect() as conn:
            moved = conn.execute(text("SELECT COUNT(*) FROM asset_alerts_vm_backup")).scalar()
            conn.execute(text("DELETE FROM pentest_schema_migrations WHERE name = 'inventory_recompute_pending'"))
            conn.commit()
        logger.warning("[Startup] inventory cleanup: %s asset(s) recomputed, %s alert row(s) in asset_alerts_vm_backup",
                       n, moved)
        return n
    except Exception:
        logger.exception("inventory recompute after migration failed (will retry next boot)")
        return 0
