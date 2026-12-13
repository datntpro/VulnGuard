"""Software -> vulnerability matching, offline, against the signed knowledge base.

For every software row of an asset that has an OSV ecosystem (with the distro release), a normalised package name
and a version, the KB's affected ranges are tested with the ecosystem's own version comparator:

* KB v2 (``affected_range``): exact match -> ``confidence=exact``, ``match_method=purl_range``.
* KB v1 (``advisory`` introduced/fixed only; ecosystems without a release): ``confidence=probable``,
  ``match_method=advisory_fixed``.
* CPE (only when an NVD API key is configured in Settings): a software row whose CPE names a version is looked up in the
  NVD answer cache (`nvd_cpe_cache`, filled by `scanner.inventory.nvd.refresh_cache`); hits are ``probable`` with
  ``match_method=cpe_range``. Without a key, or without a cached answer, the CPE is stored but never matched. A CPE
  finding is closed when the package is gone, when the key was removed, or when a valid NVD answer no longer lists it
  - never because NVD was unreachable or answered 404 (no valid answer).
* Rows without version/ecosystem are only counted as ``possible`` (never written).

A finding is an asset vulnerability reported by the source ``vg_match`` (P1-4 multi-reporter rows): it stays OPEN
while the matcher still sees the package affected, and the matcher closes only its own report when the package is
upgraded/removed or the advisory disappears - and only after a complete evaluation (no cap, no truncated KB query, no
unparseable range) and, for installed packages, only if the KB covers the ecosystem. Debian/Ubuntu/Alpine advisories are keyed by source package, so the
row's ``source_name`` is used instead of its own name; only when the KB has no row at all under the source name is the
binary name tried, as a ``probable`` hit with ``match_method=binary_name`` (see `_binary_fallback`).
"""
import json
import logging
import time
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session, sessionmaker

from api.asset_models import Asset, AssetSoftware, AssetVuln
from scanner.assets.service import (
    VULN_OPEN, close_report, recompute_asset_risk, upsert_vuln, valid_vuln_id,
)
from scanner.inventory import versions as V
from scanner.inventory.names import normalize_name

logger = logging.getLogger(__name__)

SOURCE = "vg_match"
MAX_MATCHES_PER_ASSET = 2000
SLOW_ASSET_SECONDS = 0.2
BATCH_ASSETS = 50
_SEV_CVSS = {"CRITICAL": 9.0, "HIGH": 7.5, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}
_SEV_NAME = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


class MatchCache:
    """Per-run memo: many hosts share (ecosystem, package, version)."""

    def __init__(self, kb, nvd: Optional[bool] = None):
        self.kb = kb
        if nvd is None:
            from api.services import runtime_settings as rt
            nvd = rt.nvd_configured()
        self.nvd = bool(nvd)
        self.cpe: Dict[str, Optional[Tuple[List[Dict], bool]]] = {}
        self.ranges: Dict[Tuple[str, str], Tuple[List[Dict], bool]] = {}
        self.result: Dict[Tuple[str, str, str, str], Tuple[List[Dict], int, bool, int]] = {}
        self.info: Dict[str, Dict] = {}
        self.epochs: Dict[str, str] = {}

    def rows(self, eco: str, name: str) -> Tuple[List[Dict], str, str, bool]:
        """(rows, confidence, method, truncated) of one package; `truncated` = the row cap was hit."""
        key = (eco, name)
        if key not in self.ranges:
            if self.kb.has_ranges:
                rows = self.kb.ranges(eco, name)
            elif ":" not in eco:                       # v1 KB: advisories carry no distro release
                rows = self.kb.advisories(eco, name)
            else:
                rows = []
            self.ranges[key] = (rows, len(rows) >= self.kb.MAX_ROWS)
        rows, trunc = self.ranges[key]
        return rows, ("exact" if self.kb.has_ranges else "probable"), \
            ("purl_range" if self.kb.has_ranges else "advisory_fixed"), trunc

    def cpe_answer(self, db: Session, cpe: str) -> Optional[Tuple[List[Dict], bool]]:
        """(cves, truncated) of a valid cached NVD answer, or None (never fetched, or NVD did not know the CPE)."""
        if cpe not in self.cpe:
            from api.asset_models import NvdCpeCache
            row = db.get(NvdCpeCache, cpe)
            self.cpe[cpe] = (list(row.cves), bool(row.truncated)) if row is not None and row.cves is not None else None
        return self.cpe[cpe]

    def cve(self, vid: str) -> Dict:
        if vid not in self.info:
            self.info[vid] = self.kb.cve_info(vid)
        return self.info[vid]

    def epoch(self, purl: Optional[str]) -> Optional[str]:
        """Epoch qualifier of a PURL (`?epoch=1`), if any: OSV fixed versions of rpm/deb carry it in the version."""
        if not purl:
            return None
        if purl not in self.epochs:
            from scanner.inventory import purl as purl_mod
            p = purl_mod.parse(purl)
            q = p.qualifiers if p is not None and isinstance(p.qualifiers, dict) else {}
            e = str(q.get("epoch") or "")
            self.epochs[purl] = e if e.isascii() and e.isdigit() and e != "0" else ""
        return self.epochs[purl] or None


def _affected(eco: str, version: str, r: Dict) -> Optional[bool]:
    if r.get("range_type") == "VERSIONS":
        try:
            vs = json.loads(r.get("versions_json") or "[]")
        except ValueError:
            return None
        return any(version == x or V.compare(eco, version, x) == 0 for x in vs)
    return V.in_range(eco, version, r.get("introduced"), r.get("fixed"), r.get("last_affected"))


_SOURCE_KEYED = ("Debian", "Ubuntu", "Alpine")        # advisories are keyed by source package, not binary name


from scanner.inventory.nvd import specific_cpe  # noqa: E402


def _lookup_names(sw) -> List[str]:
    base = (sw.ecosystem or "").split(":")[0]
    if sw.source_name and base in _SOURCE_KEYED:
        return [normalize_name(sw.ecosystem, sw.source_name)]       # the binary name is a fallback: _binary_fallback
    names: List[str] = []
    for n in (sw.source_name, sw.pkg_name):
        if n:
            n = normalize_name(sw.ecosystem, n)
            if n not in names:
                names.append(n)
    return names


def _source_version(sw) -> Optional[str]:
    """Version of the source package when the PURL says it (`upstream=name@version`), else None."""
    if not sw.purl:
        return None
    from scanner.inventory import purl as purl_mod
    p = purl_mod.parse(sw.purl)
    q = p.qualifiers if p is not None and isinstance(p.qualifiers, dict) else {}
    up = str(q.get("upstream") or "")
    return up.split("@", 1)[1].strip() or None if "@" in up else None


def _binary_fallback(sw) -> Optional[str]:
    """Binary package name to try when a source-keyed distro package (Debian/Ubuntu/Alpine) has NO KB row under its
    source name. Rule (kept narrow on purpose): only then, only when it differs from the source name, only when the
    PURL names the source version and it equals the binary's version (so "-defaults"/meta binaries, which carry their
    own version, never qualify), and every hit is `probable` with match_method `binary_name`. Such hits are shown but
    never scored (see `recompute_asset_risk`). A source name the KB knows is never widened with the binary name."""
    base = (sw.ecosystem or "").split(":")[0]
    if sw.source_name and base in _SOURCE_KEYED and sw.pkg_name:
        b = normalize_name(sw.ecosystem, sw.pkg_name)
        sv = _source_version(sw)
        if b != normalize_name(sw.ecosystem, sw.source_name) and sv and sv == sw.version:
            return b
    return None


def _match_software(cache: MatchCache, sw) -> Tuple[List[Dict], int, bool, int]:
    """Matches of one software row: (hits, unparseable ranges, truncated, advisories without a usable id).
    A hit is {vid, adv, fixed, last_affected, name, confidence, method}."""
    version = sw.version
    epoch = cache.epoch(sw.purl)
    if epoch and ":" not in version:
        version = f"{epoch}:{version}"                  # the PURL epoch qualifier is part of the rpm/deb version
    key = (sw.ecosystem, sw.pkg_name, version, sw.source_name or "")
    if key in cache.result:
        return cache.result[key]
    out: List[Dict] = []
    unparse = no_id = 0
    truncated = False
    names = [(n, False) for n in _lookup_names(sw)]
    fb = _binary_fallback(sw)
    if fb is not None and not cache.rows(sw.ecosystem, names[0][0])[0]:
        names.append((fb, True))
    for n, fallback in names:
        rows, conf, method, trunc = cache.rows(sw.ecosystem, n)
        if fallback:
            conf, method = "probable", "binary_name"
        truncated = truncated or trunc
        for r in rows:
            hit = _affected(sw.ecosystem, version, r)
            if hit is None:
                unparse += 1
            elif hit:
                vid = valid_vuln_id(r.get("cve") or "") or valid_vuln_id(r.get("ghsa") or "") or \
                    valid_vuln_id(r.get("adv_id") or r.get("id") or "")
                if vid is None:
                    no_id += 1
                    continue
                out.append({"vid": vid, "adv": (r.get("adv_id") or r.get("id") or "")[:200], "fixed": r.get("fixed"),
                            "last_affected": r.get("last_affected"), "name": n, "confidence": conf, "method": method})
    cache.result[key] = (out, unparse, truncated, no_id)
    return out, unparse, truncated, no_id


def plan_asset(db: Session, asset: Asset, cache: MatchCache) -> Dict[str, Any]:
    """Read-only evaluation of one asset: what the KB says about its software. No write happens here, so all KB
    reads of a batch finish before the first row is written (the SQLite write lock is held only while applying)."""
    st = {"matched": 0, "closed": 0, "possible": 0, "unparseable": 0, "capped": 0, "truncated": 0, "no_id": 0,
          "kept": 0}
    found: Dict[str, Dict] = {}
    bases: set = set()
    incomplete = False
    sws = db.query(AssetSoftware).filter(AssetSoftware.asset_id == asset.id).all()
    for sw in sws:
        if sw.ecosystem:
            bases.add(sw.ecosystem.split(":")[0])
        if not (sw.version and sw.ecosystem and sw.pkg_name):
            st["possible"] += 1
            continue
        hits, bad, trunc, no_id = _match_software(cache, sw)
        st["unparseable"] += bad
        st["no_id"] += no_id
        if trunc:
            st["truncated"] += 1
        incomplete = incomplete or bool(bad) or trunc
        for h in hits:
            cur = found.get(h["vid"])
            if cur is None or (cur["confidence"] != "exact" and h["confidence"] == "exact"):
                found[h["vid"]] = {**h, "sw": sw}
    cpes = {sw.cpe for sw in sws if sw.cpe and specific_cpe(sw.cpe)}
    if cache.nvd:
        for c in sorted(cpes):
            ans = cache.cpe_answer(db, c)
            if ans is None:
                continue
            cves, trunc = ans
            incomplete = incomplete or trunc
            sw = next(x for x in sws if x.cpe == c)
            for item in cves:
                vid = valid_vuln_id(item.get("id") or "")
                if vid is not None and vid not in found:     # a PURL range match for the same id is exact: keep it
                    found[vid] = {"vid": vid, "adv": vid, "fixed": None, "last_affected": None, "name": sw.name,
                                  "confidence": "probable", "method": "cpe_range", "sw": sw, "cpe": c, "nvd": item}
    if len(found) > MAX_MATCHES_PER_ASSET:
        st["capped"] = len(found) - MAX_MATCHES_PER_ASSET
        found = dict(sorted(found.items())[:MAX_MATCHES_PER_ASSET])
        incomplete = True
    for vid, h in found.items():                         # KB reads for the write phase, before any write
        if h["method"] != "cpe_range":
            cache.cve(vid)
    return {"found": found, "incomplete": incomplete, "bases": bases, "cpes": cpes, "stats": st}


def _matcher_report_open(v: AssetVuln) -> bool:
    rep = v.reporters if isinstance(v.reporters, dict) else {}
    cur = rep.get(SOURCE)
    return isinstance(cur, dict) and str(cur.get("status", "")).upper() == VULN_OPEN


def apply_plan(db: Session, asset: Asset, plan: Dict[str, Any], cache: MatchCache) -> Dict[str, int]:
    """Write the findings of a plan and close the matcher's own reports that no longer hold.

    A report is closed only when the evaluation was complete (no cap, no truncated KB query, no unparseable range)
    and, for an installed package, only when the KB covers its ecosystem (a KB built without Debian must not close
    every Debian finding)."""
    st, found, kb = plan["stats"], plan["found"], cache.kb
    for vid, h in found.items():
        sw = h["sw"]
        if h["method"] == "cpe_range":
            n = h["nvd"]
            info = {"cvss": n.get("cvss"), "severity": str(n.get("severity") or "").upper() or None}
        else:
            info = cache.cve(vid)
        label = str(info.get("severity") or "").upper()
        cvss = info.get("cvss") if info.get("cvss") is not None else _SEV_CVSS.get(label)
        fixed = h["fixed"]
        title = f"{vid}: {sw.name} {sw.version}" + (f" (fixed in {fixed})" if fixed else "")
        v = upsert_vuln(db, asset, vid, cvss, title, SOURCE, _SEV_NAME.get(label), VULN_OPEN, external_id=h["adv"])
        if v is not None:
            v.match_method, v.confidence = h["method"], h["confidence"]
            v.evidence = {"purl": sw.purl, "package": h["name"], "installed": sw.version, "fixed": fixed,
                          "last_affected": h["last_affected"], "ecosystem": sw.ecosystem, "advisory": h["adv"]}
            if h["method"] == "cpe_range":
                v.evidence = {"cpe": h["cpe"], "installed": sw.version, "package": sw.name, "source": "nvd"}
            st["matched"] += 1
    for v in db.query(AssetVuln).filter(AssetVuln.asset_id == asset.id, AssetVuln.status == VULN_OPEN).all():
        if v.cve in found or not _matcher_report_open(v):
            continue
        base = str((v.evidence or {}).get("ecosystem") or "").split(":")[0]
        cpe = (v.evidence or {}).get("cpe") if v.match_method == "cpe_range" else None
        no_answer = bool(cpe and cache.nvd and cpe in plan["cpes"] and cache.cpe_answer(db, cpe) is None)
        if plan["incomplete"] or no_answer or (base and base in plan["bases"] and not kb.ecosystem_loaded(base)):
            st["kept"] += 1                              # cannot tell "fixed" from "not evaluated": leave it open
            continue
        if close_report(db, v, SOURCE, "no longer matched"):
            st["closed"] += 1
    return st


def match_asset(db: Session, asset: Asset, cache: MatchCache) -> Dict[str, int]:
    """Evaluate one asset and write/close its `vg_match` reports. Returns counters."""
    t0 = time.monotonic()
    st = apply_plan(db, asset, plan_asset(db, asset, cache), cache)
    dt = time.monotonic() - t0
    if dt > SLOW_ASSET_SECONDS:
        logger.info("matcher: asset %s took %.0f ms", asset.id, dt * 1000)
    return st


_KEYS = ("matched", "closed", "possible", "unparseable", "capped", "truncated", "no_id", "kept")


def _blank(kb_state) -> Dict[str, Any]:
    return {"assets": 0, **{k: 0 for k in _KEYS}, "failed_batches": 0, "kb": kb_state}


def match_assets(db: Session, asset_ids, kb=None, nvd: Optional[bool] = None) -> Dict[str, Any]:
    """Match the given assets on `db` (caller owns the transaction/thread). All KB reads of the batch happen first,
    then the writes. No KB -> nothing is evaluated and nothing is closed (an unavailable KB never reads as 'fixed')."""
    from scanner.knowledge.reader import get_reader
    kb = kb or get_reader()
    if kb is None:
        return _blank("unavailable")
    total = _blank(kb.version or "unknown")
    cache = MatchCache(kb, nvd)
    plans = []
    for aid in asset_ids:
        a = db.get(Asset, aid)
        if a is not None:
            plans.append((a, plan_asset(db, a, cache)))
    for a, plan in plans:
        st = apply_plan(db, a, plan, cache)
        total["assets"] += 1
        for k in _KEYS:
            total[k] += st[k]
        if st["matched"] or st["closed"]:
            recompute_asset_risk(db, a)
    return total


def candidate_asset_ids(db: Session) -> List[str]:
    """Assets that have software or an existing matcher finding."""
    ids = {r[0] for r in db.query(AssetSoftware.asset_id).distinct().all()}
    ids |= {r[0] for r in db.query(AssetVuln.asset_id).filter(AssetVuln.match_method.isnot(None)).distinct().all()}
    return sorted(ids)


def run_matcher(bind, asset_ids: Optional[List[str]] = None, kb=None) -> Dict[str, Any]:
    """Blocking entry point for worker threads: own session, batches of BATCH_ASSETS assets per commit.
    `asset_ids=None` evaluates every asset that has software or a matcher finding."""
    from scanner.knowledge.reader import get_reader
    kb = kb or get_reader()
    if kb is None:
        return _blank("unavailable")
    total = _blank(kb.version or "unknown")
    maker = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    with maker() as db:
        ids = list(asset_ids) if asset_ids is not None else candidate_asset_ids(db)
    for i in range(0, len(ids), BATCH_ASSETS):
        with maker() as db:
            try:
                st = match_assets(db, ids[i:i + BATCH_ASSETS], kb)
                db.commit()
            except Exception:
                db.rollback()
                logger.exception("matcher batch failed")
                total["failed_batches"] += 1
                continue
        for k in ("assets",) + _KEYS:
            total[k] += st[k]
    return total
