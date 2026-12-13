"""
Tenable.io connector (Vulnerability Management — cloud).

Auth: header 'X-ApiKeys: accessKey=<ak>;secretKey=<sk>' (tạo trong Tenable: Settings → API Keys).
base_url mặc định https://cloud.tenable.com
  - Asset ← GET /assets
  - Vuln  ← bulk export: POST /vulns/export → GET /vulns/export/{uuid}/status → GET .../chunks/{n}
    (one record per finding with its asset, CVE, CVSS and state; replaces the host-less /workbenches aggregate)
Với Tenable.sc (on-prem) API khác — dùng adapter riêng nếu cần.

Bounds: polling stops at ``export_timeout_s``; at most ``max_records`` findings are read (the rest is dropped and
logged); a 429/503 waits for ``Retry-After`` (capped at 60 s) and is retried at most 3 times; a chunk larger than
100 MB is refused. Chunks are downloaded only after the export is FINISHED, so a failed export writes nothing.
Error messages never contain request headers (the keys travel only in ``X-ApiKeys``).
"""
import asyncio
import json
import logging
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

import httpx

from scanner.connectors.base import (CVE_RE, BaseConnector, ConnectorError, NormAlert, NormAsset, NormVuln,
                                     describe_error, norm_status)

log = logging.getLogger("vulnguard.connectors.tenable")

DEFAULT_BASE = "https://cloud.tenable.com"
_SEV = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
_SEV_TEXT = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info",
             "informational": "info", "none": "info"}
EXPORT_STATES = ["OPEN", "REOPENED", "FIXED"]
NUM_ASSETS = 500
POLL_INTERVAL_S = 5.0
RETRY_AFTER_CAP_S = 60.0
MAX_RETRIES = 3
MAX_CHUNK_BYTES = 100 * 1024 * 1024

# indirections so tests can run without real waiting
_sleep = asyncio.sleep
_monotonic = time.monotonic
_warned_vulns_path = False


def _first(v):
    if isinstance(v, list):
        return v[0] if v else None
    return v


def _text(v) -> Optional[str]:
    v = _first(v)
    if v is None or isinstance(v, (dict, list, bool)):
        return None
    v = str(v).strip()
    return v or None


def _num(v) -> Optional[float]:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if f == f and abs(f) != float("inf") else None


def parse_asset(a: Dict[str, Any]) -> NormAsset:
    return NormAsset(
        hostname=_first(a.get("fqdn")) or _first(a.get("hostname")) or _first(a.get("netbios_name")),
        ip=_first(a.get("ipv4")) or _first(a.get("ipv6")),
        mac=_first(a.get("mac_address")),
        os=_first(a.get("operating_system")),
        external_id=str(a.get("id") or ""),
        tags=["tenable"],
    )


def parse_vuln(v: Dict[str, Any]) -> NormAlert:
    """Legacy /workbenches/vulnerabilities row (plugin aggregate, no host). Kept for the parser tests only;
    the connector no longer calls it."""
    return NormAlert(
        external_id=str(v.get("plugin_id") or ""),
        title=v.get("plugin_name") or v.get("name"),
        severity=_SEV.get(int(v.get("severity", 0) or 0), "info"),
        status="OPEN",
        raw={"count": v.get("count"), "vuln_count": v.get("vulnerability_count")},
    )


def parse_export_record(r: Any) -> Optional[NormVuln]:
    """One /vulns/export record → NormVuln, or None when it names no asset (hostname/IP/MAC) or no plugin."""
    if not isinstance(r, dict):
        return None
    asset = r.get("asset") if isinstance(r.get("asset"), dict) else {}
    plugin = r.get("plugin") if isinstance(r.get("plugin"), dict) else {}
    hostname = _text(asset.get("fqdn")) or _text(asset.get("hostname")) or _text(asset.get("netbios_name"))
    ip = _text(asset.get("ipv4"))
    mac = _text(asset.get("mac_address"))
    if not (hostname or ip or mac):
        return None
    cves: List[str] = []
    raw_cves = plugin.get("cve")
    for c in (raw_cves if isinstance(raw_cves, list) else [raw_cves]):
        c = (_text(c) or "").upper()
        if c and CVE_RE.fullmatch(c) and c not in cves:
            cves.append(c)
    pid = _text(plugin.get("id"))
    if not cves and not pid:
        return None
    cvss = _num(plugin.get("cvss3_base_score"))
    if cvss is None:
        cvss = _num(plugin.get("cvss_base_score"))
    return NormVuln(
        hostname=hostname, ip=ip, mac=mac, asset_external_id=_text(asset.get("uuid")),
        vuln_id=cves[0] if cves else f"TENABLE-{pid}", cves=cves, cvss=cvss,
        severity=_SEV_TEXT.get(str(r.get("severity") or "").strip().lower()),
        status=norm_status(r.get("state"), ("FIXED",)),
        title=(_text(plugin.get("name")) or "")[:500] or None,
        external_id=pid, first_found=r.get("first_found"), last_found=r.get("last_found"),
    )


def _int_cfg(config: Dict[str, Any], key: str, default: int, lo: int, hi: int) -> int:
    try:
        v = int(config.get(key, default))
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


class TenableConnector(BaseConnector):
    kind = "TENABLE_IO"
    secret_fields = ["access_key", "secret_key"]
    config_fields = ["assets_path", "fixed_window_days", "export_timeout_s", "max_records", "vulns_path"]
    supports_isolate = False
    emits_alerts = False       # findings are vulnerabilities (fetch_vulns), not EDR alerts
    transport: Optional[httpx.AsyncBaseTransport] = None   # tests inject httpx.MockTransport

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.truncated = False          # set when max_records cut the export short
        self.skipped_records = 0        # export records without asset keys / plugin id

    def _headers(self) -> Dict[str, str]:
        ak, sk = self.secrets.get("access_key"), self.secrets.get("secret_key")
        if not ak or not sk:
            raise ConnectorError("Thiếu access_key/secret_key Tenable")
        return {"X-ApiKeys": f"accessKey={ak};secretKey={sk}", "Accept": "application/json"}

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=40, trust_env=False, transport=self.transport)

    async def _get(self, path: str) -> Dict:
        base = self.base_url or DEFAULT_BASE
        async with self._client() as c:
            r = await c.get(base + path, headers=self._headers())
            r.raise_for_status()
            return r.json()

    async def test_connection(self) -> Dict[str, Any]:
        try:
            await self._get("/assets?limit=1")
            return {"ok": True, "message": "Kết nối Tenable.io OK", "detail": ""}
        except Exception as e:
            return {"ok": False, "message": describe_error(e)[:300], "detail": ""}

    async def fetch_assets(self) -> List[NormAsset]:
        data = await self._get(self.config.get("assets_path", "/assets"))
        return [parse_asset(a) for a in (data.get("assets") or [])]

    # ── bulk vulnerability export ─────────────────────────────────────────────
    async def _request(self, c: httpx.AsyncClient, method: str, path: str,
                       body: Optional[dict] = None, deadline: Optional[float] = None) -> httpx.Response:
        """One API call with Retry-After handling. Raises ConnectorError (no headers/body in the text).
        A 503 retry of POST /vulns/export may start a second export on Tenable's side; that is accepted.
        With ``deadline`` (monotonic) a Retry-After wait that would pass it fails instead of sleeping."""
        url = (self.base_url or DEFAULT_BASE) + path
        what = f"{method} {path}"
        headers = self._headers()
        for attempt in range(MAX_RETRIES + 1):
            try:
                r = await c.request(method, url, headers=headers, json=body)
            except httpx.HTTPError as e:
                raise ConnectorError(f"Tenable {what}: {type(e).__name__}") from None
            if r.status_code in (429, 503) and attempt < MAX_RETRIES:
                wait = _num(r.headers.get("Retry-After"))
                wait = max(0.0, min(POLL_INTERVAL_S if wait is None else wait, RETRY_AFTER_CAP_S))
                if deadline is not None and _monotonic() + wait > deadline:
                    raise ConnectorError(f"Tenable {what}: rate limited past the export timeout")
                await _sleep(wait)
                continue
            if r.status_code >= 400:
                raise ConnectorError(f"Tenable {what}: HTTP {r.status_code}")
            return r
        raise ConnectorError(f"Tenable {what}: retries exhausted")  # pragma: no cover

    async def _chunk(self, c: httpx.AsyncClient, uuid: str, n: int) -> list:
        r = await self._request(c, "GET", f"/vulns/export/{uuid}/chunks/{n}")
        if len(r.content) > MAX_CHUNK_BYTES:
            raise ConnectorError(f"Tenable export chunk {n} too large")
        try:
            data = json.loads(r.content)
        except ValueError:
            raise ConnectorError(f"Tenable export chunk {n}: invalid JSON") from None
        if not isinstance(data, list):
            raise ConnectorError(f"Tenable export chunk {n}: unexpected format")
        return data

    async def fetch_vulns(self) -> List[NormVuln]:
        global _warned_vulns_path
        if self.config.get("vulns_path") and not _warned_vulns_path:
            _warned_vulns_path = True
            log.warning("Tenable config 'vulns_path' is ignored; vulnerabilities come from the export API")
        window = _int_cfg(self.config, "fixed_window_days", 30, 1, 365)
        timeout_s = _int_cfg(self.config, "export_timeout_s", 600, 1, 3600)
        max_records = _int_cfg(self.config, "max_records", 100000, 1, 1000000)
        self.truncated, self.skipped_records = False, 0
        body = {"num_assets": NUM_ASSETS,
                "filters": {"state": list(EXPORT_STATES), "since": int(time.time()) - window * 86400}}
        out: List[NormVuln] = []
        async with self._client() as c:
            r = await self._request(c, "POST", "/vulns/export", body)
            try:
                uuid = str(r.json().get("export_uuid") or "")
            except (ValueError, AttributeError):
                uuid = ""
            if not uuid or not all(ch.isalnum() or ch == "-" for ch in uuid):
                raise ConnectorError("Tenable export: no valid export_uuid in response")
            deadline = _monotonic() + timeout_s
            while True:
                try:
                    st = (await self._request(c, "GET", f"/vulns/export/{uuid}/status", deadline=deadline)).json()
                except ValueError:
                    raise ConnectorError("Tenable export status: invalid JSON") from None
                status = str(st.get("status") or "").upper() if isinstance(st, dict) else ""
                if status == "FINISHED":
                    break
                if status in ("ERROR", "CANCELLED"):
                    raise ConnectorError(f"Tenable export ended with status {status}")
                if _monotonic() >= deadline:
                    raise ConnectorError(f"Tenable export not finished after {timeout_s}s (status {status or '?'})")
                await _sleep(POLL_INTERVAL_S)
            failed = st.get("chunks_failed")
            if failed:
                raise ConnectorError(f"Tenable export: {len(failed) if isinstance(failed, list) else '?'} chunk(s) failed")
            avail = st.get("chunks_available")
            seen = 0
            for n in avail if isinstance(avail, list) else []:
                if not isinstance(n, int) or isinstance(n, bool):
                    continue
                for rec in await self._chunk(c, uuid, n):
                    if seen >= max_records:
                        self.truncated = True
                        break
                    seen += 1
                    nv = parse_export_record(rec)
                    if nv is None:
                        self.skipped_records += 1
                    else:
                        out.append(nv)
                if self.truncated:
                    break
        self.vuln_scope = None
        # the export only lists findings seen within the window: older reports cannot be judged by absence
        self.reconcile_since = datetime.utcnow() - timedelta(days=window)
        if not self.truncated:
            # hosts present in the export; one with zero OPEN findings is closed by its explicit FIXED rows
            hosts = {(v.hostname, v.ip, v.mac): {"hostname": v.hostname, "ip": v.ip, "mac": v.mac} for v in out}
            self.vuln_scope = list(hosts.values())
        if self.truncated:
            log.warning("Tenable export truncated at max_records=%d", max_records)
        if self.skipped_records:
            log.info("Tenable export: %d record(s) skipped (no asset keys or plugin id)", self.skipped_records)
        return out
