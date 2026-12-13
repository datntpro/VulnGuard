"""
Build Knowledge Base từ nguồn mở — CHẠY Ở CI/VENDOR (daily), không chạy trên máy khách.

Nguồn: OSV.dev (osv-vulnerabilities bulk zip theo ecosystem — public, không auth).
Mỗi record OSV → nhiều dòng advisory (1 dòng / affected package + fixed version).
Kết quả: 1 file sqlite được publish cho các máy đã cài tải về (xem updater.py).

Có thể thêm nguồn khác (NVD/GHSA/CWE) sau theo cùng pattern parse → bulk_insert.
"""
import datetime
import io
import json
import os
import re
import zipfile
from typing import Any, Dict, List
from urllib.parse import quote

OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
DEFAULT_ECOSYSTEMS = ["PyPI", "npm", "Go", "Maven", "RubyGems", "crates.io", "Packagist", "NuGet"]
# Distribution ecosystems (D3). Not part of the scheduled build until the owner's dry run has recorded their size,
# build time and row counts: enable them with KB_ECOSYSTEMS / the workflow_dispatch input.
DISTRO_ECOSYSTEMS = ["Debian", "Ubuntu", "Alpine", "Rocky Linux", "AlmaLinux"]
KB_SCHEMA_VERSION = 2
MAX_ENTRY_BYTES = 20 << 20          # one OSV record larger than this is skipped (zip bomb / junk)
MAX_RANGES_PER_AFFECTED = 500
MAX_EVENTS_PER_RANGE = 2000
MAX_VERSIONS_PER_AFFECTED = 2000


def failed_ecosystems(per: Dict[str, Any]) -> List[str]:
    """Ecosystems of a build result that failed to download/parse or came back empty. Keys starting with `_` are
    side sources (epss/kev) and are not ecosystems."""
    return [k for k, v in per.items() if not k.startswith("_") and (not isinstance(v, int) or v <= 0)]


def selected_ecosystems() -> List[str]:
    """Ecosystems to build: env KB_ECOSYSTEMS (comma separated) or the defaults."""
    raw = os.environ.get("KB_ECOSYSTEMS", "").strip()
    return [e.strip() for e in raw.split(",") if e.strip()] if raw else list(DEFAULT_ECOSYSTEMS)

# EPSS (FIRST) — file bulk hằng ngày, host mới empiricalsecurity.com. CSV gzip:
#   dòng #model_version,score_date → header cve,epss,percentile → dữ liệu.
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def parse_epss_csv(text: str) -> List[Dict[str, Any]]:
    """Pure: nội dung CSV EPSS (đã gunzip) → [{cve, epss, percentile, score_date}]."""
    score_date = None
    rows: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):                       # vd #model_version:...,score_date:2025-..
            for part in line.lstrip("#").split(","):
                if part.strip().startswith("score_date"):
                    score_date = part.split(":", 1)[1].strip() if ":" in part else None
            continue
        if line.lower().startswith("cve,"):            # header
            continue
        cols = line.split(",")
        if len(cols) < 3:
            continue
        try:
            rows.append({"cve": cols[0].strip().upper(), "epss": float(cols[1]),
                         "percentile": float(cols[2]), "score_date": score_date})
        except ValueError:
            continue
    return rows


def ingest_epss(dest_path: str, _fetch=None) -> int:
    """Tải EPSS gz → parse → set_epss. Trả số CVE nạp."""
    import gzip
    import httpx
    from scanner.knowledge.store import set_epss
    data = _fetch(EPSS_URL) if _fetch else httpx.get(EPSS_URL, timeout=120, follow_redirects=True).content
    text = gzip.decompress(data).decode("utf-8", "replace")
    rows = parse_epss_csv(text)
    set_epss(dest_path, rows)
    return len(rows)


# CISA KEV — catalog lỗ hổng đang bị khai thác thực tế (JSON công khai, không auth).
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse_kev_json(data: Any) -> List[Dict[str, Any]]:
    """Pure: nội dung KEV JSON (dict hoặc chuỗi) → list row. Bỏ mục thiếu cveID."""
    if isinstance(data, (bytes, bytearray)):
        data = data.decode("utf-8", "replace")
    if isinstance(data, str):
        data = json.loads(data)
    out: List[Dict[str, Any]] = []
    for v in (data or {}).get("vulnerabilities", []) or []:
        cve = (v.get("cveID") or "").strip().upper()
        if not cve:
            continue
        out.append({
            "cve": cve,
            "date_added": v.get("dateAdded"),
            "vendor_project": v.get("vendorProject"),
            "product": v.get("product"),
            "vuln_name": v.get("vulnerabilityName"),
            "ransomware": str(v.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
            "due_date": v.get("dueDate"),
        })
    return out


def ingest_kev(dest_path: str, _fetch=None) -> int:
    """Tải CISA KEV JSON → parse → set_kev. Trả số CVE nạp."""
    import httpx
    from scanner.knowledge.store import set_kev
    data = _fetch(KEV_URL) if _fetch else httpx.get(KEV_URL, timeout=120, follow_redirects=True).content
    rows = parse_kev_json(data)
    set_kev(dest_path, rows)
    return len(rows)


_CVE = re.compile(r"CVE-\d{4}-\d{4,10}", re.ASCII)
MAX_CVES_PER_RECORD = 20


def _all_cves(rec: Dict[str, Any]) -> List[str]:
    """CVE ids of an OSV record: `aliases` (language ecosystems) plus `upstream` (distro records: Debian, Ubuntu,
    Alpine, Alma, Rocky carry their CVEs there and have no aliases). Order kept, duplicates and non-CVE ids dropped."""
    out: List[str] = []
    for k in ("aliases", "upstream"):
        for v in rec.get(k) or []:
            if not isinstance(v, str):
                continue
            u = v.strip().upper()
            # aliases keep the historical lenient check (CVE- prefix); upstream carries other ids, so it is strict
            ok = u.startswith("CVE-") if k == "aliases" else bool(_CVE.fullmatch(u))
            if ok and u not in out:
                out.append(u)
    return out


def record_cves(rec: Dict[str, Any]) -> List[str]:
    """The CVE ids of a record kept in the KB: the first MAX_CVES_PER_RECORD of `_all_cves` (the rest are counted by
    `ingest_osv_zip` in stats["cves_dropped"], not silently lost)."""
    return _all_cves(rec)[:MAX_CVES_PER_RECORD]


def parse_osv(rec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Pure: 1 OSV record → list advisory rows."""
    aliases = rec.get("aliases") or []
    cve = next(iter(record_cves(rec)), None)
    ghsa = next((a for a in aliases if a.upper().startswith("GHSA-")), None)
    dbs = rec.get("database_specific") or {}
    severity_label = (dbs.get("severity") or "").upper() or None
    cwe = ",".join(dbs.get("cwe_ids") or []) or None
    refs = [r.get("url") for r in (rec.get("references") or []) if r.get("url")][:10]
    # CVSS vector (nếu có) — lưu text; điểm số numeric để None (tính sau nếu cần)
    rows: List[Dict[str, Any]] = []
    for aff in rec.get("affected") or []:
        if not isinstance(aff, dict):                      # hostile/garbled record: skip the entry, never crash
            continue
        pkg = aff.get("package") or {}
        if not isinstance(pkg, dict):
            continue
        eco = (pkg.get("ecosystem") or "").split(":")[0].lower()
        full_eco = (pkg.get("ecosystem") or "").lower()          # keeps the release: debian:12 and debian:11 differ
        name = (pkg.get("name") or "").lower()
        introduced = fixed = None
        for rng in aff.get("ranges") or []:
            for ev in (rng.get("events") or [])[:MAX_EVENTS_PER_RANGE]:
                if not isinstance(ev, dict):
                    continue
                introduced = ev.get("introduced", introduced)
                if ev.get("fixed"):
                    fixed = ev["fixed"]
        rows.append({
            "id": f"{rec.get('id')}::{full_eco}/{name}",
            "source": "osv", "cve": (cve or "").upper() or None, "ghsa": ghsa,
            "summary": (rec.get("summary") or rec.get("details") or "")[:500] or None,
            "severity": severity_label, "cvss": None, "cwe": cwe,
            "ecosystem": eco or None, "package": name or None,
            "introduced": introduced, "fixed": fixed,
            "refs": json.dumps(refs, ensure_ascii=False),
            "published": rec.get("published"), "modified": rec.get("modified"),
        })
    if not rows:   # advisory không gắn package (vd kernel CVE) — vẫn lưu để tra theo CVE
        rows.append({
            "id": rec.get("id"), "source": "osv", "cve": (cve or "").upper() or None, "ghsa": ghsa,
            "summary": (rec.get("summary") or "")[:500] or None, "severity": severity_label,
            "cvss": None, "cwe": cwe, "ecosystem": None, "package": None,
            "introduced": None, "fixed": None, "refs": json.dumps(refs, ensure_ascii=False),
            "published": rec.get("published"), "modified": rec.get("modified"),
        })
    return rows


def _s(v, n=200):
    return str(v)[:n] if v is not None else None


def _ordered_events(eco: str, events: List[Any]) -> List[Dict[str, Any]]:
    """Events as dicts in version order. OSV promises sorted events but files in the wild are not always; sort with
    the ecosystem's comparator (stable: `introduced` before `fixed`/`last_affected` of the same version) and keep
    the file order when any version cannot be compared."""
    evs = [e for e in events if isinstance(e, dict)]
    try:
        from functools import cmp_to_key
        from scanner.inventory import versions as V

        def ver(e):
            for k in ("introduced", "fixed", "last_affected", "limit"):
                if k in e:
                    return str(e[k]), 0 if k == "introduced" else 1
            return None, 1

        def cmp(a, b):
            (va, ka), (vb, kb) = ver(a), ver(b)
            if va is None or vb is None:
                raise ValueError
            if va == vb:
                return ka - kb
            if va == "0" or vb == "0":
                return -1 if va == "0" else 1
            c = V.compare(eco, va, vb)
            if c is None:
                raise ValueError
            return c
        return sorted(evs, key=cmp_to_key(cmp))
    except Exception:                               # unknown ecosystem / unparseable / packaging not installed (CI)
        return evs


def parse_osv_ranges(rec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Pure: 1 OSV record → affected_range rows (KB v2). One row per interval of an ECOSYSTEM/SEMVER range
    (events read in order: `introduced` opens, `fixed` / `last_affected` closes; a trailing open interval has no
    upper bound), one VERSIONS row per `versions` list. GIT ranges are skipped. Ecosystem keeps the release."""
    cves = record_cves(rec)
    adv = _s(rec.get("id"), 200)
    rows: List[Dict[str, Any]] = []
    for aff in rec.get("affected") or []:
        if not isinstance(aff, dict):                      # hostile/garbled record: skip the entry, never crash
            continue
        pkg = aff.get("package") or {}
        if not isinstance(pkg, dict):
            continue
        eco, name = _s(pkg.get("ecosystem"), 80), _s(pkg.get("name"), 300)
        if not eco or not name:
            continue
        from scanner.inventory.names import canonical_ecosystem, normalize_name
        eco = canonical_ecosystem(eco)
        name = normalize_name(eco, name)
        base = {"adv_id": adv, "cve": None, "ecosystem": eco, "package": name, "source_package": None}
        n = 0
        first = len(rows)
        for rng in aff.get("ranges") or []:
            rtype = str(rng.get("type") or "").upper()
            if rtype not in ("ECOSYSTEM", "SEMVER"):
                continue
            cur = None
            for ev in _ordered_events(eco, (rng.get("events") or [])[:MAX_EVENTS_PER_RANGE]):
                if "introduced" in ev:
                    if cur is None:                 # a second `introduced` while one is open is a no-op (OSV)
                        cur = _s(ev["introduced"]) or "0"
                elif ("fixed" in ev or "last_affected" in ev) and n < MAX_RANGES_PER_AFFECTED:
                    rows.append({**base, "range_type": rtype, "introduced": cur or "0",
                                 "fixed": _s(ev.get("fixed")), "last_affected": _s(ev.get("last_affected")),
                                 "versions_json": None}); n += 1
                    cur = None
            if cur is not None and n < MAX_RANGES_PER_AFFECTED:
                rows.append({**base, "range_type": rtype, "introduced": cur, "fixed": None,
                             "last_affected": None, "versions_json": None}); n += 1
        vers = [_s(v, 100) for v in (aff.get("versions") or []) if isinstance(v, (str, int, float))]
        if vers:
            rows.append({**base, "range_type": "VERSIONS", "introduced": None, "fixed": None, "last_affected": None,
                         "versions_json": json.dumps(vers[:MAX_VERSIONS_PER_AFFECTED], ensure_ascii=False)})
        if cves:                                             # one row per CVE of the record (a DSA names several)
            mine = rows[first:]
            rows[first:] = [{**r, "cve": c} for r in mine for c in cves]
    return rows


def _safe_member(info) -> bool:
    n = info.filename
    return (n.endswith(".json") and not n.startswith(("/", "\\")) and ".." not in n.replace("\\", "/").split("/")
            and info.file_size <= MAX_ENTRY_BYTES)


def ingest_osv_zip(zip_bytes: bytes, ranges: List[Dict[str, Any]] = None,
                   stats: Dict[str, int] = None) -> List[Dict[str, Any]]:
    """Giải nén 1 all.zip của OSV → list advisory rows. When `ranges` is a list, affected_range rows (v2) are
    appended to it. Members with unsafe names or larger than MAX_ENTRY_BYTES are skipped. When `stats` is a dict,
    `cves_dropped` counts the CVE ids beyond MAX_CVES_PER_RECORD of a record and `records_capped` those records."""
    out: List[Dict[str, Any]] = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for info in zf.infolist():
            if not _safe_member(info):
                continue
            try:
                rec = json.loads(zf.read(info))
                if stats is not None:
                    extra = len(_all_cves(rec)) - MAX_CVES_PER_RECORD
                    if extra > 0:
                        stats["cves_dropped"] = stats.get("cves_dropped", 0) + extra
                        stats["records_capped"] = stats.get("records_capped", 0) + 1
                out += parse_osv(rec)
                if ranges is not None:
                    ranges += parse_osv_ranges(rec)
            except Exception:
                continue
    return out


def build(dest_path: str, ecosystems: List[str] = None, _fetch=None) -> Dict[str, Any]:
    """Tải OSV theo ecosystem → dựng sqlite tại dest_path. Trả meta."""
    import httpx
    from scanner.knowledge.store import init_db, bulk_insert, bulk_insert_ranges, set_meta
    ecosystems = ecosystems or selected_ecosystems()
    init_db(dest_path)
    total, per, range_total = 0, {}, 0
    cap_stats: Dict[str, int] = {}
    for eco in ecosystems:
        url = f"{OSV_BASE}/{quote(eco)}/all.zip"
        try:
            data = _fetch(url) if _fetch else httpx.get(url, timeout=120).content
            ranges: List[Dict[str, Any]] = []
            rows = ingest_osv_zip(data, ranges, cap_stats)
            bulk_insert(dest_path, rows)
            bulk_insert_ranges(dest_path, ranges)
            per[eco] = len(rows); total += len(rows); range_total += len(ranges)
        except Exception as e:
            per[eco] = f"ERR: {str(e)[:80]}"
    # EPSS (xác suất bị khai thác) — không chặn build nếu lỗi tải
    sources = ["osv"]
    epss_count = kev_count = 0
    try:
        epss_count = ingest_epss(dest_path, _fetch=_fetch)
        sources.append("epss")
    except Exception as e:
        per["_epss_error"] = str(e)[:80]
    # CISA KEV (đang bị khai thác thực tế) — không chặn build nếu lỗi tải
    try:
        kev_count = ingest_kev(dest_path, _fetch=_fetch)
        sources.append("kev")
    except Exception as e:
        per["_kev_error"] = str(e)[:80]
    version = datetime.datetime.utcnow().strftime("%Y.%m.%d")
    set_meta(dest_path, version=version, built_at=datetime.datetime.utcnow().isoformat() + "Z",
             sources=sources, ecosystems=per, total=total,
             epss_count=epss_count, kev_count=kev_count, schema_version=KB_SCHEMA_VERSION, range_total=range_total,
             cves_dropped=cap_stats.get("cves_dropped", 0), records_capped=cap_stats.get("records_capped", 0))
    return {"version": version, "total": total, "ecosystems": per, "range_total": range_total,
            "epss_count": epss_count, "kev_count": kev_count,
            "cves_dropped": cap_stats.get("cves_dropped", 0), "records_capped": cap_stats.get("records_capped", 0)}


if __name__ == "__main__":
    import sys
    dest = sys.argv[1] if len(sys.argv) > 1 else "kb.sqlite"
    result = build(dest)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    bad = failed_ecosystems(result["ecosystems"])
    if bad:                      # never publish a KB that silently lacks an ecosystem
        print(f"ERROR: ecosystem(s) failed or empty: {', '.join(bad)}", file=sys.stderr)
        sys.exit(2)
