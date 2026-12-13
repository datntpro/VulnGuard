"""
Wazuh connector (open-source SIEM/XDR/HIDS) — nhiều doanh nghiệp dùng miễn phí.

Auth: POST {base}/security/user/authenticate?raw=true  (HTTP Basic user:pass) → JWT.
      Gửi tiếp 'Authorization: Bearer <token>'. Wazuh Manager API mặc định cổng 55000,
      thường dùng cert self-signed (verify tắt).
Dữ liệu:
  - Asset  ← GET /agents            (agent = máy được giám sát)
  - Software ← GET /syscollector/{agent_id}/packages (+ /os for the distro release) → PURL + OSV ecosystem, so
             VulnGuard's own matcher covers the host offline (config fetch_packages, default on)
  - Vuln   ← GET /vulnerability/{agent_id}  (CVE theo agent; 4.x. Bản mới chuyển sang
             Indexer — nếu endpoint 404 thì bỏ qua, không làm hỏng sync)
base_url ví dụ: https://wazuh-manager:55000
"""
import contextlib
import logging
import re
import time
from typing import Any, Dict, List, Optional

import httpx

from scanner.connectors.base import (
    BaseConnector, ConnectorError, NormAsset, NormSoftware, NormVuln, describe_error, norm_status,
)
from scanner.inventory.purl import from_os_package

log = logging.getLogger(__name__)

_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
        "untriaged": "info", "informational": "info"}


def parse_agent(a: Dict[str, Any]) -> NormAsset:
    os_ = a.get("os") or {}
    status = a.get("status")
    return NormAsset(
        hostname=a.get("name"),
        ip=a.get("ip") or (a.get("registerIP")),
        os=(os_.get("name") or os_.get("platform")),
        os_version=os_.get("version"),
        asset_type="SERVER" if (os_.get("platform") in ("centos", "ubuntu", "debian", "rhel")) else "HOST",
        edr_agent_present=True,
        edr_health="active" if status == "active" else (status or None),
        external_id=str(a.get("id") or ""),
        tags=["wazuh"] + ([a.get("group")[0]] if a.get("group") else []),
    )


def _num(v) -> Optional[float]:
    try:
        f = float(str(v).strip())
    except (TypeError, ValueError):
        return None
    return f if f == f and abs(f) != float("inf") else None


def parse_vuln(v: Dict[str, Any], agent: Dict[str, Any]) -> NormVuln:
    cve = v.get("cve") or v.get("id")
    cve = cve if isinstance(cve, str) else None
    pkg = v.get("name") or v.get("package")
    version = v.get("version")
    if not cve:
        title = str(pkg or v.get("title") or "")[:200] or None
    elif pkg:
        title = f"{cve}: {pkg} {version or ''}".strip()
    else:
        title = f"{cve}: {v.get('title')}" if v.get("title") else cve
    return NormVuln(
        hostname=agent.get("name"), ip=agent.get("ip"), asset_external_id=str(agent.get("id") or "") or None,
        vuln_id=cve, cves=[cve] if cve else [],
        cvss=_num(v.get("cvss3_score")) if _num(v.get("cvss3_score")) is not None else _num(v.get("cvss2_score")),
        severity=_SEV.get(str(v.get("severity", "")).lower()),
        status=norm_status(v.get("status") or v.get("condition"), ("obsolete",)),
        title=title, external_id=str(cve or "") or None,
        first_found=v.get("detection_time"),
    )


MAX_VULN_AGENTS = 500
VULN_PAGE = 500
PKG_PAGE = 500                      # Wazuh API maximum page size
DEFAULT_MAX_PACKAGES = 5000
_VER = re.compile(r"^(\d+(?:\.\d+)?)")
_PKG_FORMATS = {"deb", "rpm", "apk"}
_AGENT_ID = re.compile(r"[0-9]{3,8}", re.ASCII)
_SRC_RPM = re.compile(r"^(.+)-[^-]+-[^-]+\.src\.rpm$")


def _distro(os_: Dict[str, Any]):
    """(platform, version) of a Wazuh `os` object (syscollector /os item or the agent list `os` field)."""
    plat = str(os_.get("platform") or os_.get("name") or "").strip().lower().split()[0:1]
    plat = plat[0] if plat else ""
    m = _VER.match(str(os_.get("version") or "").strip())
    return plat, (m.group(1) if m else None)


def parse_package(p: Dict[str, Any], plat: str, ver: Optional[str]) -> Optional[NormSoftware]:
    """One syscollector package item → NormSoftware (PURL built for deb/rpm/apk; other formats keep name/version)."""
    name = p.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    version = p.get("version")
    version = str(version) if version not in (None, "") else None
    fmt = str(p.get("format") or "").lower()
    arch = p.get("architecture")
    src = p.get("source") if isinstance(p.get("source"), str) else None
    if src:
        src = re.sub(r"\s*\(.*\)\s*$", "", src.strip()[:300])        # dpkg "Source: name (version)" form
        m = _SRC_RPM.match(src)
        src = m.group(1) if m else src
    epoch = str(p.get("epoch") or "").strip()
    if fmt == "rpm" and version and epoch.isdigit() and epoch != "0" and not re.match(r"^\d+:", version):
        version = f"{epoch}:{version}"
    purl = from_os_package(plat, ver, fmt, name, version, arch, src) if fmt in _PKG_FORMATS else None
    vendor = p.get("vendor") if isinstance(p.get("vendor"), str) else None
    return NormSoftware(name=name.strip(), version=version, vendor=vendor, purl=purl,
                        arch=arch if isinstance(arch, str) else None,
                        source_name=src.strip()[:300] if src and src.strip() != name.strip() else None)


class WazuhConnector(BaseConnector):
    kind = "WAZUH"
    secret_fields = ["username", "password"]
    config_fields = ["verify_tls", "max_agents", "fetch_packages", "max_packages_per_agent"]
    supports_isolate = False
    emits_alerts = False

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._saw_404 = False
        self._token: Optional[str] = None
        self._token_exp = 0.0
        self._client: Optional[httpx.AsyncClient] = None

    @contextlib.asynccontextmanager
    async def _session(self):
        """One HTTP client for a whole sync (connection reuse), closed on exit even when a call raised. Nested use
        shares the outer client; outside of it every request falls back to a one-off client."""
        if self._client is not None:
            yield self._client
            return
        client = httpx.AsyncClient(timeout=30, trust_env=False, verify=self._verify())  # nosec B501
        self._client = client
        try:
            yield client
        finally:
            self._client = None
            await client.aclose()

    @contextlib.asynccontextmanager
    async def _http(self):
        if self._client is not None:
            yield self._client
        else:
            async with httpx.AsyncClient(timeout=30, trust_env=False, verify=self._verify()) as c:  # nosec B501
                yield c

    def _verify(self) -> bool:
        return str(self.config.get("verify_tls", "")).lower() in ("1", "true", "yes")

    async def _get_token(self) -> str:
        if self._token and time.time() < self._token_exp - 30:
            return self._token
        user, pw = self.secrets.get("username"), self.secrets.get("password")
        if not user or not pw:
            raise ConnectorError("Thiếu username/password Wazuh")
        url = f"{self.base_url}/security/user/authenticate?raw=true"
        async with self._http() as c:
            r = await c.post(url, auth=(user, pw), timeout=20)
            r.raise_for_status()
            self._token = r.text.strip()
        self._token_exp = time.time() + 800          # token Wazuh mặc định ~900s
        return self._token

    async def _get(self, path: str) -> List[Dict]:
        token = await self._get_token()
        async with self._http() as c:
            r = await c.get(self.base_url + path, headers={"Authorization": f"Bearer {token}"})
            if r.status_code == 404:
                self._saw_404 = True       # callers that must tell "no data" from "no such endpoint" check this
                return []
            r.raise_for_status()
            data = r.json().get("data", {})
        return data.get("affected_items", []) if isinstance(data, dict) else (data or [])

    async def test_connection(self) -> Dict[str, Any]:
        try:
            async with self._session():
                await self._get_token()
                agents = await self._get("/agents?limit=1")
            return {"ok": True, "message": f"Kết nối Wazuh OK ({len(agents)}+ agent)", "detail": ""}
        except Exception as e:
            return {"ok": False, "message": describe_error(e)[:300], "detail": ""}

    async def fetch_assets(self) -> List[NormAsset]:
        async with self._session():
            return await self._fetch_assets()

    async def _fetch_assets(self) -> List[NormAsset]:
        limit = int(self.config.get("max_agents", 2000) or 2000)
        agents = await self._get(f"/agents?limit={min(limit, 100000)}&select=id,name,ip,os,status,group")
        out = []
        failed = capped = 0
        want_pkgs = str(self.config.get("fetch_packages", "true")).lower() not in ("0", "false", "no", "off")
        cap = self._max_packages()
        for a in agents:
            if a.get("id") in ("000", None):
                continue
            na = parse_agent(a)
            if want_pkgs and not _AGENT_ID.fullmatch(str(a.get("id"))):
                self.warnings.append("an agent with an unexpected id was skipped for packages")
            elif want_pkgs:
                try:
                    na.software, was_capped = await self._fetch_packages(str(a["id"]), a.get("os") or {}, cap)
                    capped += 1 if was_capped else 0
                except Exception:
                    failed += 1
            out.append(na)
        if failed:
            self.warnings.append(f"package list failed for {failed} agent(s); their software was not updated")
        if capped:
            self.warnings.append(f"{capped} agent(s) have more than {cap} packages; the list was cut")
        return out

    def _max_packages(self) -> int:
        try:
            n = int(self.config.get("max_packages_per_agent") or DEFAULT_MAX_PACKAGES)
        except (TypeError, ValueError):
            n = DEFAULT_MAX_PACKAGES
        return max(1, min(n, 50000))

    async def _fetch_packages(self, agent_id: str, agent_os: Dict[str, Any], cap: int):
        """Packages of one agent (paged, capped). Returns (software list, was_capped). Raises on API errors."""
        plat, ver = _distro(agent_os if isinstance(agent_os, dict) else {})
        try:
            items = await self._get(f"/syscollector/{agent_id}/os")
            if items and isinstance(items[0], dict):
                osd = items[0].get("os") if isinstance(items[0].get("os"), dict) else items[0]
                p2, v2 = _distro(osd)
                plat, ver = p2 or plat, v2 or ver
        except Exception:
            pass                                    # fall back to the agent list's os field
        out: List[NormSoftware] = []
        offset = 0
        while offset < cap:
            self._saw_404 = False
            page = await self._get(f"/syscollector/{agent_id}/packages?limit={PKG_PAGE}&offset={offset}"
                                   "&select=name,version,vendor,architecture,format,source,epoch")
            if self._saw_404:                       # endpoint missing: not the same as an empty package list
                raise RuntimeError("syscollector packages endpoint not found")
            for p in page:
                if isinstance(p, dict):
                    sw = parse_package(p, plat, ver)
                    if sw:
                        out.append(sw)
            if len(page) < PKG_PAGE:
                return out[:cap], False
            offset += PKG_PAGE
        return out[:cap], True

    async def fetch_vulns(self) -> List[NormVuln]:
        async with self._session():
            return await self._fetch_vulns()

    async def _fetch_vulns(self) -> List[NormVuln]:
        """CVE theo từng agent (Wazuh 4.x). Bản mới (Indexer) sẽ trả rỗng — không lỗi."""
        out: List[NormVuln] = []
        self.vuln_scope = None
        scope: List[Dict] = []                  # agents whose list is complete (call ok, below the page limit)
        errored = capped = 0
        agents = await self._get("/agents?limit=2000&select=id,name,ip")
        if len(agents) > MAX_VULN_AGENTS:
            self.warnings.append(f"{len(agents) - MAX_VULN_AGENTS} agent(s) beyond the first {MAX_VULN_AGENTS} "
                                 "were not queried for vulnerabilities")
        for a in agents[:MAX_VULN_AGENTS]:
            aid = a.get("id")
            if aid in ("000", None):
                continue
            self._saw_404 = False
            try:
                items = await self._get(f"/vulnerability/{aid}?limit={VULN_PAGE}")
            except Exception:
                errored += 1
                continue
            if self._saw_404:               # endpoint missing (Wazuh >= 4.8): not "no vulnerabilities"
                errored += 1
                continue
            if len(items) >= VULN_PAGE:
                capped += 1
            elif a.get("name") or a.get("ip"):
                scope.append({"hostname": a.get("name"), "ip": a.get("ip"), "mac": None})
            for v in items:
                if not isinstance(v, dict):
                    continue
                try:
                    out.append(parse_vuln(v, a))
                except Exception:
                    log.warning("[%s] skipped a malformed vulnerability item of agent %s", __name__, aid)
        if errored:
            self.warnings.append(f"vulnerability call failed for {errored} agent(s); they are not reconciled")
        if capped:
            self.warnings.append(f"{capped} agent(s) returned {VULN_PAGE}+ vulnerabilities (page limit); "
                                 "they are not reconciled")
        self.vuln_scope = scope
        return out
