"""NVD API 2.0 client for CPE matching (runtime, with the API key an ADMIN stored in Settings).

Design constraints:
* the key goes only into the `apiKey` request header; it never appears in a URL, a log line, an exception text or an
  API response (errors are reduced to a class name and an HTTP status);
* bounded: one CPE = at most MAX_PAGES pages of 200 results, MAX_CVES per CPE, REQUEST_BUDGET requests per run;
* rate limited below NVD's limit for keyed clients (50 requests per rolling 30 seconds);
* offline-safe: failures never raise into the matcher; cached answers (even stale) keep serving, nothing is closed
  because NVD was unreachable.
"""
import logging
import re
import threading
import time
from collections import deque
from datetime import datetime, timedelta
from typing import Any, Deque, Dict, List, Optional

import httpx

from scanner.inventory import cpe as cpe_mod

logger = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 200
MAX_PAGES = 5
MAX_CVES = 1000
REQUEST_BUDGET = 100             # requests per refresh run
WINDOW_SECONDS = 30.0
WINDOW_MAX = 40                  # below the 50 / 30 s allowed for keyed clients
CACHE_TTL = timedelta(hours=24)
KEY_RE = re.compile(r"[A-Za-z0-9\-]{20,64}", re.ASCII)
_CVE = re.compile(r"CVE-\d{4}-\d{4,10}", re.ASCII)


class NvdError(Exception):
    """Message is safe to show/log: never contains the key, URL or response body."""


class RateLimiter:
    def __init__(self, max_calls: int = WINDOW_MAX, window: float = WINDOW_SECONDS):
        self.max, self.window = max_calls, window
        self._t: Deque[float] = deque()
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            while self._t and now - self._t[0] > self.window:
                self._t.popleft()
            if len(self._t) >= self.max:
                time.sleep(max(0.0, self.window - (now - self._t[0])))
                self._t.popleft()
            self._t.append(time.monotonic())


_limiter = RateLimiter()


def valid_key(key: str) -> bool:
    return isinstance(key, str) and bool(KEY_RE.fullmatch(key.strip()))


def _cvss(metrics: Dict[str, Any]):
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(k) or []:
            d = m.get("cvssData") or {}
            score = d.get("baseScore")
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                sev = d.get("baseSeverity") or m.get("baseSeverity")
                return float(score), str(sev).lower() if sev else None
    return None, None


def parse_cves(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for item in (payload.get("vulnerabilities") or []) if isinstance(payload, dict) else []:
        cve = (item or {}).get("cve") or {}
        cid = str(cve.get("id") or "")
        if not _CVE.fullmatch(cid) or str(cve.get("vulnStatus") or "").lower() == "rejected":
            continue
        score, sev = _cvss(cve.get("metrics") or {})
        desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "") or ""
        out.append({"id": cid, "cvss": score, "severity": sev, "summary": str(desc)[:300]})
    return out


def query_cpe(key: str, cpe23: str, client: Optional[httpx.Client] = None, budget: Optional[List[int]] = None):
    """CVEs NVD lists for one CPE name (vulnerable configurations only). Returns (cves, truncated).
    Raises NvdError with a safe message. `budget` is a one-element list of remaining requests (decremented)."""
    own = client is None
    c = client or httpx.Client(timeout=20, trust_env=False, follow_redirects=False)
    cves: List[Dict[str, Any]] = []
    truncated = False
    try:
        for page in range(MAX_PAGES):
            if budget is not None:
                if budget[0] <= 0:
                    raise NvdError("request budget of this run is used up")
                budget[0] -= 1
            _limiter.wait()
            try:
                r = c.get(NVD_URL, headers={"apiKey": key},
                          params={"cpeName": cpe23, "isVulnerable": "", "resultsPerPage": PAGE_SIZE,
                                  "startIndex": page * PAGE_SIZE})
            except httpx.HTTPError as e:
                raise NvdError(f"network error ({type(e).__name__})") from None
            if r.status_code in (401, 403):
                raise NvdError(f"NVD rejected the API key or the request (HTTP {r.status_code})")
            if r.status_code == 429:
                raise NvdError("NVD rate limit reached (HTTP 429)")
            if r.status_code == 404:
                return cves, False                       # NVD answers 404 for a CPE it does not know
            if r.status_code != 200:
                raise NvdError(f"NVD answered HTTP {r.status_code}")
            try:
                data = r.json()
            except ValueError:
                raise NvdError("NVD answer is not JSON") from None
            cves += parse_cves(data)
            total = data.get("totalResults") if isinstance(data, dict) else 0
            if not isinstance(total, int) or (page + 1) * PAGE_SIZE >= total:
                break
        else:
            truncated = True
        if len(cves) > MAX_CVES:
            cves, truncated = cves[:MAX_CVES], True
        return cves, truncated
    finally:
        if own:
            c.close()


def specific_cpe(cpe23: Optional[str]) -> bool:
    """A CPE that names a version (matching a wildcard version would return every CVE of the product)."""
    if not cpe23:
        return False
    try:
        version = cpe_mod.vendor_product(cpe23)[2]
    except Exception:
        return False
    return version not in ("*", "-", "")


def refresh_cache(bind, key: str, budget: int = REQUEST_BUDGET, now: Optional[datetime] = None,
                  client: Optional[httpx.Client] = None) -> Dict[str, Any]:
    """Fetch the CPEs of installed software that have no fresh cache entry (most used first), within `budget`
    requests. Never raises; returns counters and an error summary (no key material)."""
    from sqlalchemy import func
    from sqlalchemy.orm import sessionmaker
    from api.asset_models import AssetSoftware, NvdCpeCache
    now = now or datetime.utcnow()
    st = {"fetched": 0, "pending": 0, "errors": 0, "error": None}
    maker = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    with maker() as db:
        rows = (db.query(AssetSoftware.cpe, func.count(AssetSoftware.id))
                .filter(AssetSoftware.cpe.isnot(None)).group_by(AssetSoftware.cpe).all())
        cached = {c.cpe: c.fetched_at for c in db.query(NvdCpeCache).all()}
    todo = [c for c, n in sorted(rows, key=lambda x: -x[1])
            if specific_cpe(c) and (c not in cached or now - cached[c] > CACHE_TTL)]
    st["pending"] = len(todo)
    left = [max(0, int(budget))]
    own = client is None
    http = client or httpx.Client(timeout=20, trust_env=False, follow_redirects=False)
    try:
        for c in todo:
            try:
                cves, trunc = query_cpe(key, c, http, left)
            except NvdError as e:
                st["errors"] += 1
                st["error"] = str(e)
                break                                   # rate limit / key / network: stop, retry next run
            with maker() as db:
                row = db.get(NvdCpeCache, c) or NvdCpeCache(cpe=c)
                row.fetched_at, row.cves, row.truncated = now, cves, trunc
                db.merge(row)
                db.commit()
            st["fetched"] += 1
    finally:
        if own:
            http.close()
    st["pending"] -= st["fetched"]
    if st["error"]:
        logger.warning("[nvd] refresh stopped: %s", st["error"])
    return st
