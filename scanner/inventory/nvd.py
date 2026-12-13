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


class NvdNotFound(NvdError):
    """NVD answered 404: it does not know this CPE name. NOT the same as 'no CVEs'."""


class NvdBudget(NvdError):
    """The request budget of this run is used up (not a failure: the rest stays pending)."""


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
        # NVD's own score ("Primary") before a CNA's ("Secondary")
        for m in sorted(metrics.get(k) or [], key=lambda x: 0 if str((x or {}).get("type")) == "Primary" else 1):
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


RETRIES = 2                      # extra attempts on 429 / 503 / 403-with-Retry-After, with backoff
BACKOFF = 2.0
MAX_WAIT = 30.0


def _retry_after(r: "httpx.Response", attempt: int) -> float:
    try:
        v = float(r.headers.get("Retry-After", ""))
    except ValueError:
        v = BACKOFF * (2 ** attempt)
    return max(0.0, min(v, MAX_WAIT))


def _get(c: httpx.Client, key: str, params: Dict[str, Any], wait_cap: Optional[float] = None) -> "httpx.Response":
    """One NVD request with the rate limiter and a bounded retry (429/503, honouring Retry-After). The key is only
    ever put in the header; network errors are reduced to the exception class. `wait_cap` bounds the TOTAL time
    slept between retries (an interactive caller): when the next wait would exceed it, the last answer is returned
    as is instead of sleeping."""
    waited = 0.0
    for attempt in range(RETRIES + 1):
        _limiter.wait()
        try:
            r = c.get(NVD_URL, headers={"apiKey": key}, params=params)
        except httpx.HTTPError as e:
            raise NvdError(f"network error ({type(e).__name__})") from None
        if r.status_code in (429, 503) or (r.status_code == 403 and r.headers.get("Retry-After")):
            if attempt < RETRIES:
                delay = _retry_after(r, attempt)
                if wait_cap is not None and waited + delay > wait_cap:
                    return r
                waited += delay
                time.sleep(delay)
                continue
        return r
    return r


def query_cpe(key: str, cpe23: str, client: Optional[httpx.Client] = None, budget: Optional[List[int]] = None,
              wait_cap: Optional[float] = None):
    """CVEs NVD lists for one CPE name (vulnerable configurations only). Returns (cves, truncated).
    Raises NvdError with a safe message. `budget` is a one-element list of remaining requests (decremented).
    `wait_cap` limits the total retry wait in seconds (None: the default backoff)."""
    own = client is None
    c = client or httpx.Client(timeout=20, trust_env=False, follow_redirects=False)
    cves: List[Dict[str, Any]] = []
    truncated = False
    try:
        for page in range(MAX_PAGES):
            if budget is not None:
                if budget[0] <= 0:
                    raise NvdBudget("request budget of this run is used up")
                budget[0] -= 1
            r = _get(c, key, {"cpeName": cpe23, "isVulnerable": "", "resultsPerPage": PAGE_SIZE,
                                  "startIndex": page * PAGE_SIZE}, wait_cap)
            if r.status_code in (401, 403):
                raise NvdError(f"NVD refused the request (HTTP {r.status_code}): wrong API key or rate limit exceeded")
            if r.status_code == 429:
                raise NvdError("NVD rate limit reached (HTTP 429)")
            if r.status_code == 404:
                raise NvdNotFound("NVD does not know this CPE name (HTTP 404)")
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


_refresh_lock = threading.Lock()


def refresh_cache(bind, key: str, budget: int = REQUEST_BUDGET, now: Optional[datetime] = None,
                  client: Optional[httpx.Client] = None, key_provider=None) -> Dict[str, Any]:
    """Fetch the CPEs of installed software that have no fresh cache entry (most used first), within `budget`
    requests. Never raises; returns counters and an error summary (no key material). One run at a time: a second
    call returns {"busy": True} immediately. A 404 (CPE unknown to NVD) is recorded as "no valid answer" and never
    overwrites an older valid answer; network/rate-limit/key errors stop the run and keep everything as it was."""
    if not _refresh_lock.acquire(blocking=False):
        return {"busy": True, "fetched": 0, "pending": 0, "errors": 0, "error": None, "not_found": 0}
    try:
        return _refresh(bind, key, budget, now, client, key_provider)
    finally:
        _refresh_lock.release()


def _refresh(bind, key, budget, now, client, key_provider=None) -> Dict[str, Any]:
    from sqlalchemy import func
    from sqlalchemy.orm import sessionmaker
    from api.asset_models import AssetSoftware, NvdCpeCache
    now = now or datetime.utcnow()
    st = {"fetched": 0, "pending": 0, "errors": 0, "error": None, "not_found": 0, "busy": False}
    maker = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    with maker() as db:
        rows = (db.query(AssetSoftware.cpe, func.count(AssetSoftware.id))
                .filter(AssetSoftware.cpe.isnot(None)).group_by(AssetSoftware.cpe).all())
        cached = {c: (t, v is not None) for c, t, v in
                  db.query(NvdCpeCache.cpe, NvdCpeCache.fetched_at, NvdCpeCache.cves).all()}
        installed = {c for c, _n in rows}
        orphans = [c for c in cached if c not in installed]
        for i in range(0, len(orphans), 500):                       # answers for CPEs nobody has installed any more
            db.query(NvdCpeCache).filter(NvdCpeCache.cpe.in_(orphans[i:i + 500])).delete(synchronize_session=False)
        db.commit()
    todo = [c for c, n in sorted(rows, key=lambda x: -x[1])
            if specific_cpe(c) and (c not in cached or now - cached[c][0] > CACHE_TTL)]
    st["pending"] = len(todo)
    left = [max(0, int(budget))]
    own = client is None
    http = client or httpx.Client(timeout=20, trust_env=False, follow_redirects=False)
    try:
        for c in todo:
            if key_provider is not None:
                key = key_provider() or ""
                if not key:
                    st["error"] = "API key cleared: refresh stopped"
                    break
            try:
                cves, trunc = query_cpe(key, c, http, left)
            except NvdBudget:
                break                                               # the rest stays pending for the next run
            except NvdNotFound:
                st["not_found"] += 1
                with maker() as db:
                    if c not in cached or not cached[c][1]:         # no valid answer yet: mark "unknown"
                        db.merge(NvdCpeCache(cpe=c, fetched_at=now, cves=None, truncated=False))
                    else:                                           # keep the older valid answer, renew its age
                        db.query(NvdCpeCache).filter(NvdCpeCache.cpe == c).update({"fetched_at": now})
                    db.commit()
                continue
            except NvdError as e:
                st["errors"] += 1
                st["error"] = str(e)
                break                                               # rate limit / key / network: retry next run
            with maker() as db:
                db.merge(NvdCpeCache(cpe=c, fetched_at=now, cves=cves, truncated=trunc))
                db.commit()
            st["fetched"] += 1
    finally:
        if own:
            http.close()
    st["pending"] = max(0, st["pending"] - st["fetched"] - st["not_found"])
    if st["error"]:
        logger.warning("[nvd] refresh stopped: %s", st["error"])
    return st


def run_refresh(bind) -> Dict[str, Any]:
    """The background job: refresh the cache with the stored key, then re-run the matcher if anything was fetched
    (under the shared bulk lock). Blocking: start it with `scanner.assets.jobs.start("nvd_refresh", run_refresh, bind)`."""
    from api.services import runtime_settings as rt
    from scanner.assets.service import BULK_LOCK
    from scanner.inventory import matcher
    key = rt.nvd_api_key()
    if not key:
        return {"skipped": "no key"}
    st = refresh_cache(bind, key, key_provider=rt.nvd_api_key)
    if st.get("fetched") or st.get("not_found"):
        with BULK_LOCK:
            st["matcher"] = matcher.run_matcher(bind, None)
    return st
