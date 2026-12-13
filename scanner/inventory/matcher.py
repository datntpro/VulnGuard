"""Software -> vulnerability matching, offline, against the signed knowledge base.

For every software row of an asset that has an OSV ecosystem (with the distro release), a normalised package name
and a version, the KB's affected ranges are tested with the ecosystem's own version comparator:

* KB v2 (``affected_range``): exact match -> ``confidence=exact``, ``match_method=purl_range``.
* KB v1 (``advisory`` introduced/fixed only; ecosystems without a release): ``confidence=probable``,
  ``match_method=advisory_fixed``.
* Rows without version/ecosystem are only counted as ``possible`` (never written).

A finding is an asset vulnerability reported by the source ``vg_match`` (P1-4 multi-reporter rows): it stays OPEN
while the matcher still sees the package affected, and the matcher closes only its own report when the package is
upgraded/removed or the advisory disappears. Debian/Ubuntu/Alpine advisories are keyed by source package, so the
row's ``source_name`` is tried before its own name.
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

    def __init__(self, kb):
        self.kb = kb
        self.ranges: Dict[Tuple[str, str], List[Dict]] = {}
        self.result: Dict[Tuple[str, str, str], Tuple[List[Dict], int]] = {}
        self.info: Dict[str, Dict] = {}

    def rows(self, eco: str, name: str) -> Tuple[List[Dict], str, str]:
        key = (eco, name)
        if key not in self.ranges:
            if self.kb.has_ranges:
                self.ranges[key] = self.kb.ranges(eco, name)
            elif ":" not in eco:                       # v1 KB: advisories carry no distro release
                self.ranges[key] = self.kb.advisories(eco, name)
            else:
                self.ranges[key] = []
        return self.ranges[key], ("exact" if self.kb.has_ranges else "probable"), \
            ("purl_range" if self.kb.has_ranges else "advisory_fixed")

    def cve(self, vid: str) -> Dict:
        if vid not in self.info:
            self.info[vid] = self.kb.cve_info(vid)
        return self.info[vid]


def _affected(eco: str, version: str, r: Dict) -> Optional[bool]:
    if r.get("range_type") == "VERSIONS":
        try:
            vs = json.loads(r.get("versions_json") or "[]")
        except ValueError:
            return None
        return any(version == x or V.compare(eco, version, x) == 0 for x in vs)
    return V.in_range(eco, version, r.get("introduced"), r.get("fixed"), r.get("last_affected"))


def _match_software(cache: MatchCache, sw) -> Tuple[List[Dict], int]:
    """Matches of one software row: ([{vid, adv, fixed, last_affected, name, confidence, method}], unparseable)."""
    key = (sw.ecosystem, sw.pkg_name, sw.version, sw.source_name or "")
    if key in cache.result:
        return cache.result[key]
    out: List[Dict] = []
    unparse = 0
    names = []
    for n in (sw.source_name, sw.pkg_name):
        if n:
            n = normalize_name(sw.ecosystem, n)
            if n not in names:
                names.append(n)
    for n in names:
        rows, conf, method = cache.rows(sw.ecosystem, n)
        for r in rows:
            hit = _affected(sw.ecosystem, sw.version, r)
            if hit is None:
                unparse += 1
            elif hit:
                vid = valid_vuln_id(r.get("cve") or "") or valid_vuln_id(r.get("ghsa") or "") or \
                    valid_vuln_id(r.get("adv_id") or r.get("id") or "")
                if vid is None:
                    continue
                out.append({"vid": vid, "adv": (r.get("adv_id") or r.get("id") or "")[:200], "fixed": r.get("fixed"),
                            "last_affected": r.get("last_affected"), "name": n, "confidence": conf, "method": method})
    cache.result[key] = (out, unparse)
    return out, unparse


def match_asset(db: Session, asset: Asset, cache: MatchCache) -> Dict[str, int]:
    """Evaluate one asset against the KB and write/close its `vg_match` reports. Returns counters."""
    t0 = time.monotonic()
    st = {"matched": 0, "closed": 0, "possible": 0, "unparseable": 0, "capped": 0}
    found: Dict[str, Dict] = {}
    for sw in db.query(AssetSoftware).filter(AssetSoftware.asset_id == asset.id).all():
        if not (sw.version and sw.ecosystem and sw.pkg_name):
            st["possible"] += 1
            continue
        hits, bad = _match_software(cache, sw)
        st["unparseable"] += bad
        for h in hits:
            cur = found.get(h["vid"])
            if cur is None or (cur["confidence"] != "exact" and h["confidence"] == "exact"):
                found[h["vid"]] = {**h, "sw": sw}
    if len(found) > MAX_MATCHES_PER_ASSET:
        st["capped"] = len(found) - MAX_MATCHES_PER_ASSET
        found = dict(sorted(found.items())[:MAX_MATCHES_PER_ASSET])
    for vid, h in found.items():
        sw = h["sw"]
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
            st["matched"] += 1
    for v in db.query(AssetVuln).filter(AssetVuln.asset_id == asset.id, AssetVuln.status == VULN_OPEN).all():
        if v.cve not in found and close_report(db, v, SOURCE, "no longer matched"):
            st["closed"] += 1
    dt = time.monotonic() - t0
    if dt > SLOW_ASSET_SECONDS:
        logger.info("matcher: asset %s took %.0f ms (%s packages)", asset.id, dt * 1000, len(found))
    return st


def match_assets(db: Session, asset_ids, kb=None) -> Dict[str, Any]:
    """Match the given assets on `db` (caller owns the transaction/thread). No KB -> nothing is evaluated and nothing
    is closed (an unavailable KB must never read as 'all fixed')."""
    from scanner.knowledge.reader import get_reader
    kb = kb or get_reader()
    total = {"assets": 0, "matched": 0, "closed": 0, "possible": 0, "unparseable": 0, "capped": 0, "kb": None}
    if kb is None:
        total["kb"] = "unavailable"
        return total
    total["kb"] = kb.version or "unknown"
    cache = MatchCache(kb)
    for aid in asset_ids:
        a = db.get(Asset, aid)
        if a is None:
            continue
        st = match_asset(db, a, cache)
        total["assets"] += 1
        for k in ("matched", "closed", "possible", "unparseable", "capped"):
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
    total = {"assets": 0, "matched": 0, "closed": 0, "possible": 0, "unparseable": 0, "capped": 0,
             "kb": "unavailable" if kb is None else (kb.version or "unknown")}
    if kb is None:
        return total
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
                continue
        for k in ("assets", "matched", "closed", "possible", "unparseable", "capped"):
            total[k] += st[k]
    return total
