"""
OpenVAS / Greenbone (GVM) connector (Vulnerability Management — open source).

Giao thức GMP (Greenbone Management Protocol) qua TLS socket (mặc định cổng 9390),
dùng thư viện python-gvm. Thư viện là OPTIONAL — nếu chưa cài, test_connection báo rõ.
base_url: host[:port] của Greenbone (vd gvm.corp.vn:9390). Secret: username/password.
  - Asset ← get_assets(asset_type=host)
  - Vuln  ← get_results  (mỗi result = 1 phát hiện lỗ hổng, severity CVSS; không có trạng thái 'fixed')
Hàm parse XML là pure (test được không cần GVM).
"""
import defusedxml.ElementTree as ET
import logging
from defusedxml import DefusedXmlException
from typing import Any, Dict, List, Tuple

from scanner.connectors.base import BaseConnector, ConnectorError, NormAsset, NormVuln, describe_error


log = logging.getLogger(__name__)

def _sev_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _txt(node, tag, default=None):
    el = node.find(tag)
    return el.text if el is not None and el.text else default


def _cves_from_nvt(nvt) -> List[str]:
    """CVE ids of an NVT: refs/ref[@type=cve] (GMP 8+), else the legacy comma-separated <cve>."""
    if nvt is None:
        return []
    ids = [(r.get("id") or "").strip() for r in nvt.iter("ref") if (r.get("type") or "").lower() == "cve"]
    if not ids:
        ids = [c.strip() for c in (_txt(nvt, "cve") or "").split(",")]
    return [i for i in dict.fromkeys(ids) if i and i.upper() != "NOCVE"]


def parse_results_xml(xml_text: str) -> List[NormVuln]:
    """Pure: <get_results_response><result>… → NormVuln. Results with severity <= 0 (log, false positive
    = -1) are skipped. GMP results carry no "fixed" state, so every finding is OPEN."""
    out: List[NormVuln] = []
    try:
        root = ET.fromstring(xml_text)
    except DefusedXmlException as e:
        # DTD/entity bị từ chối: có thể là MITM hoặc server lạ → không im lặng.
        log.warning("[%s] phản hồi XML bị từ chối (DTD/entity): %s", __name__, e)
        return out
    except ET.ParseError:
        return out
    for r in root.iter("result"):
        host_el = r.find("host")
        ip = (host_el.text or "").strip() if host_el is not None else None
        hostname = _txt(host_el, "hostname") if host_el is not None else None
        try:
            score = float(_txt(r, "severity", "0") or 0)
        except ValueError:
            score = 0.0
        if not score > 0 or score != score or score == float("inf"):
            continue
        nvt = r.find("nvt")
        oid = (nvt.get("oid") if nvt is not None else None) or ""
        cves = _cves_from_nvt(nvt)
        name = (_txt(nvt, "name") if nvt is not None else None) or _txt(r, "name") or "Phát hiện"
        vid = cves[0] if cves else (f"OPENVAS-{oid}" if oid else None)
        if vid is None:
            continue
        out.append(NormVuln(
            hostname=hostname, ip=ip or None, vuln_id=vid, cves=cves, cvss=min(score, 10.0),
            severity=_sev_from_cvss(score), status="OPEN", title=name, external_id=oid or r.get("id"),
        ))
    return out


RESULT_ROWS = 1000


def result_count(xml_text: str):
    """Number of <result> elements in a get_results response; None when the XML cannot be read."""
    try:
        return sum(1 for _ in ET.fromstring(xml_text).iter("result"))
    except (DefusedXmlException, ET.ParseError):
        return None


def results_complete(xml_text: str) -> bool:
    """True only when the page holds every matching result: gvmd reports the number of matching rows in
    ``<result_count><filtered>``, it must equal the number of results returned and be below our row limit (the
    server may also cap a page below ``rows`` with the user's "Max Rows Per Page"). Missing element → False."""
    try:
        root = ET.fromstring(xml_text)
    except (DefusedXmlException, ET.ParseError):
        return False
    n = sum(1 for _ in root.iter("result"))
    el = root.find(".//result_count/filtered")
    try:
        filtered = int((el.text or "").strip()) if el is not None else None
    except ValueError:
        filtered = None
    return filtered is not None and filtered == n < RESULT_ROWS


def parse_assets_xml(xml_text: str) -> List[NormAsset]:
    """Pure: <get_assets_response><asset type=host>… → NormAsset."""
    out = []
    try:
        root = ET.fromstring(xml_text)
    except DefusedXmlException as e:
        # DTD/entity bị từ chối: có thể là MITM hoặc server lạ → không im lặng.
        log.warning("[%s] phản hồi XML bị từ chối (DTD/entity): %s", __name__, e)
        return out
    except ET.ParseError:
        return out
    for a in root.iter("asset"):
        name = _txt(a, "name")                 # thường là IP
        host = a.find("host")
        hostname = None
        if host is not None:
            for idf in host.iter("identifier"):
                if _txt(idf, "name") == "hostname":
                    hostname = _txt(idf, "value")
                    break
        out.append(NormAsset(hostname=hostname, ip=name, external_id=a.get("id"), tags=["openvas"]))
    return out


class OpenVASConnector(BaseConnector):
    kind = "OPENVAS_GVM"
    secret_fields = ["username", "password"]
    config_fields = ["port"]
    supports_isolate = False
    emits_alerts = False

    def _host_port(self) -> Tuple[str, int]:
        hp = self.base_url.replace("https://", "").replace("http://", "")
        if ":" in hp:
            host, port = hp.split(":", 1)
            return host, int(port)
        return hp, int(self.config.get("port", 9390) or 9390)

    def _gmp(self):
        """Lazy import python-gvm; trả về context manager Gmp đã kết nối (chưa auth)."""
        try:
            from gvm.connections import TLSConnection
            from gvm.protocols.gmp import Gmp
        except ImportError:
            raise ConnectorError("Cần cài 'python-gvm' để kết nối OpenVAS/Greenbone (pip install python-gvm)")
        host, port = self._host_port()
        return Gmp(connection=TLSConnection(hostname=host, port=port))

    def _run(self, fn):
        user, pw = self.secrets.get("username"), self.secrets.get("password")
        if not user or not pw:
            raise ConnectorError("Thiếu username/password OpenVAS")
        with self._gmp() as gmp:
            gmp.authenticate(user, pw)
            return fn(gmp)

    async def test_connection(self) -> Dict[str, Any]:
        import asyncio
        try:
            ver = await asyncio.to_thread(self._run, lambda g: g.get_version())
            return {"ok": True, "message": "Kết nối Greenbone/GMP OK", "detail": ""}
        except Exception as e:
            return {"ok": False, "message": describe_error(e)[:300], "detail": ""}

    async def fetch_assets(self) -> List[NormAsset]:
        import asyncio
        xml = await asyncio.to_thread(self._run, lambda g: g.get_assets(asset_type="host"))
        return parse_assets_xml(xml if isinstance(xml, str) else str(xml))

    async def fetch_vulns(self) -> List[NormVuln]:
        import asyncio
        xml = await asyncio.to_thread(self._run, lambda g: g.get_results(
            filter_string=f"rows={RESULT_ROWS} severity>0 apply_overrides=1"))
        xml = xml if isinstance(xml, str) else str(xml)
        out = parse_results_xml(xml)
        # GMP results have no "fixed" state: a finding disappears from the list when it is gone. Hosts that appear in
        # a list that is not cut at the row limit are reconciled (hosts with no result at all are left alone).
        self.vuln_scope = None
        if results_complete(xml):
            hosts = {(v.hostname, v.ip): {"hostname": v.hostname, "ip": v.ip, "mac": None} for v in out}
            self.vuln_scope = list(hosts.values())
        else:
            self.warnings.append(f"result list is cut at a row limit, does not state its total, or could not be read; "
                                 "reconcile skipped")
        return out
