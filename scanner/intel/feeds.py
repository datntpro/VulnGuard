"""
Threat intel — EPSS (xác suất bị khai thác) + CISA KEV (đang bị khai thác thật).

Nguồn chính là Knowledge Base đã ký (bảng `epss`/`kev`, cập nhật bằng updater theo chu kỳ): `epss_for` / `is_kev` tra
KB trước (tra theo khoá chính, có cache LRU nhỏ, tự bỏ cache khi file KB được thay). Chỉ khi KB không có (hoặc chưa có
dữ liệu EPSS/KEV) mới dùng cache JSON cũ tại <storage>/intel/. Tải trực tiếp từ nguồn bên ngoài mặc định TẮT
(`INTEL_DIRECT_FETCH=true` mới bật) và đã được siết: không theo redirect sang host khác, giới hạn dung lượng, giới hạn
giải nén gzip. Offline-capable: không có gì thì trả rỗng (scoring vẫn chạy, chỉ thiếu enrich).
"""
import csv
import io
import json
import logging
import os
import threading
import time
import zlib
from collections import OrderedDict
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

import httpx

from api.config import settings

logger = logging.getLogger(__name__)

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
# cisa.gov rejects non-browser clients; the CISA-maintained mirror on GitHub carries the same catalog
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
MAX_DOWNLOAD = 50 << 20              # bytes read from a feed response
MAX_UNCOMPRESSED = 200 << 20         # gzip output cap
MAX_REDIRECTS = 3

_cache: Dict[str, dict] = {"epss": None, "kev": None}


def _dir() -> str:
    d = os.path.join(settings.storage_dir, "intel")
    os.makedirs(d, exist_ok=True)
    return d


def _epss_path() -> str:
    return os.path.join(_dir(), "epss.json")


def _kev_path() -> str:
    return os.path.join(_dir(), "kev.json")


def _load_json(path: str) -> Optional[dict]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def _direct_enabled() -> bool:
    return bool(getattr(settings, "intel_direct_fetch", False))


def _download(url: str, timeout: int = 60) -> bytes:
    """GET with a byte cap, following at most MAX_REDIRECTS redirects that stay on the same host and https."""
    host = urlsplit(url).hostname
    with httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False) as c:
        for _ in range(MAX_REDIRECTS + 1):
            with c.stream("GET", url) as r:
                if r.status_code in (301, 302, 303, 307, 308):
                    nxt = urlsplit(str(httpx.URL(url).join(r.headers.get("location", ""))))
                    if nxt.hostname != host or nxt.scheme != "https":
                        raise ValueError("redirect to another host refused")
                    url = nxt.geturl()
                    continue
                r.raise_for_status()
                buf = bytearray()
                for chunk in r.iter_bytes():
                    buf += chunk
                    if len(buf) > MAX_DOWNLOAD:
                        raise ValueError("response larger than the feed size cap")
                return bytes(buf)
    raise ValueError("too many redirects")


def _gunzip(data: bytes) -> bytes:
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(data, MAX_UNCOMPRESSED + 1)
    if len(out) > MAX_UNCOMPRESSED or d.unconsumed_tail:
        raise ValueError("decompressed feed larger than the cap")
    return out


# ── Knowledge-base adapter ──
_KB_CACHE_MAX = 50_000
_kb_lru: "OrderedDict[Tuple[object, str, str], object]" = OrderedDict()
_kb_lock = threading.Lock()                 # the LRU is shared by the API threads, the scheduler and the job threads


def _kb():
    """The (thread-local) KB reader when the KB carries EPSS or KEV data, else None."""
    from scanner.knowledge.reader import get_reader
    r = get_reader()
    if r is None:
        return None
    return r if r.has_intel else None


def _kb_lookup(kind: str, cve: str):
    r = _kb()
    if r is None:
        return False, None
    key = ((r.path, r.sig), kind, cve)              # a swapped KB file has another signature: old entries never hit
    with _kb_lock:
        if key in _kb_lru:
            _kb_lru.move_to_end(key)
            return True, _kb_lru[key]
    val = r.epss(cve) if kind == "epss" else r.is_kev(cve)
    with _kb_lock:
        _kb_lru[key] = val
        while len(_kb_lru) > _KB_CACHE_MAX:
            _kb_lru.popitem(last=False)
    return True, val


# ── EPSS ──
def _parse_epss_csv(data: bytes) -> Dict[str, float]:
    text = _gunzip(data).decode("utf-8", errors="replace")
    out: Dict[str, float] = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 2 and row[0].startswith("CVE-"):
            try:
                out[row[0].upper()] = float(row[1])
            except ValueError:
                pass
    return out


def refresh_epss(timeout: int = 60) -> Tuple[bool, str]:
    try:
        scores = _parse_epss_csv(_download(EPSS_URL, timeout))
        if not scores:
            return False, "EPSS feed rỗng/không parse được"
        payload = {"updated_at": int(time.time()), "scores": scores}
        with open(_epss_path(), "w", encoding="utf-8") as f:
            json.dump(payload, f)
        _cache["epss"] = payload
        return True, f"Đã cập nhật EPSS: {len(scores)} CVE"
    except Exception as e:
        return False, f"Lỗi cập nhật EPSS: {e}"


def _epss_data() -> dict:
    if _cache["epss"] is None:
        _cache["epss"] = _load_json(_epss_path()) or {"scores": {}, "updated_at": None}
    return _cache["epss"]


def epss_for(cve: str) -> Optional[float]:
    c = (cve or "").upper()
    ok, val = _kb_lookup("epss", c)
    if ok:
        return val
    return _epss_data().get("scores", {}).get(c)


# ── KEV ──
def refresh_kev(timeout: int = 60) -> Tuple[bool, str]:
    try:
        data = json.loads(_download(KEV_URL, timeout))
        cves = sorted({v.get("cveID", "").upper() for v in data.get("vulnerabilities", []) if v.get("cveID")})
        payload = {"updated_at": int(time.time()), "cves": cves}
        with open(_kev_path(), "w", encoding="utf-8") as f:
            json.dump(payload, f)
        _cache["kev"] = payload
        return True, f"Đã cập nhật KEV: {len(cves)} CVE"
    except Exception as e:
        return False, f"Lỗi cập nhật KEV: {e}"


def _kev_data() -> dict:
    if _cache["kev"] is None:
        _cache["kev"] = _load_json(_kev_path()) or {"cves": [], "updated_at": None}
    return _cache["kev"]


def _kev_set() -> set:
    return set(_kev_data().get("cves", []))


def is_kev(cve: str) -> bool:
    c = (cve or "").upper()
    ok, val = _kb_lookup("kev", c)
    if ok:
        return bool(val)
    return c in _kev_set()


def kev_known() -> bool:
    """True when the active intel source actually holds KEV rows, i.e. a CVE missing from it is really not exploited.
    A KB built after a failed KEV download has none: then "not in KEV" says nothing and must not clear a flag."""
    r = _kb()
    if r is not None:
        return r.has_kev
    return bool(_kev_set())


def enrich(cve: str) -> Dict:
    return {"cve": (cve or "").upper(), "epss": epss_for(cve), "kev": is_kev(cve)}


def feed_status() -> Dict:
    r = _kb()
    if r is not None:
        m = r.meta
        upd = m.get("built_at")
        return {"source": "kb", "kb_version": m.get("version"), "kb_built_at": upd,
                "epss": {"count": r.count("epss"), "updated_at": _epoch(upd)},
                "kev": {"count": r.count("kev"), "updated_at": _epoch(upd)}}
    e, k = _epss_data(), _kev_data()
    has = bool(e.get("scores") or k.get("cves"))
    return {
        "source": "legacy-cache" if has else "none", "kb_version": None,
        "epss": {"count": len(e.get("scores", {})), "updated_at": e.get("updated_at")},
        "kev": {"count": len(k.get("cves", [])), "updated_at": k.get("updated_at")},
    }


def _epoch(iso) -> Optional[int]:
    import datetime
    try:
        return int(datetime.datetime.fromisoformat(str(iso).replace("Z", "+00:00")).timestamp())
    except (TypeError, ValueError):
        return None


def seed_for_test(epss: Dict[str, float], kev: list):
    """Dùng trong test/offline — nạp cache trực tiếp + ghi file."""
    _cache["epss"] = {"updated_at": int(time.time()), "scores": {k.upper(): v for k, v in epss.items()}}
    _cache["kev"] = {"updated_at": int(time.time()), "cves": [c.upper() for c in kev]}
    with open(_epss_path(), "w") as f:
        json.dump(_cache["epss"], f)
    with open(_kev_path(), "w") as f:
        json.dump(_cache["kev"], f)
