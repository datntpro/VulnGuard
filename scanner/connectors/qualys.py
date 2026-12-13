"""
Qualys VMDR connector (Vulnerability Management — cloud/on-prem).

Auth: HTTP Basic (username/password) + header 'X-Requested-With'. API trả XML.
base_url theo platform của bạn, vd https://qualysapi.qg2.apps.qualys.com
  - Asset ← GET /api/2.0/fo/asset/host/?action=list
  - Vuln  ← GET /api/2.0/fo/asset/host/vm/detection/?action=list (+ knowledge base for CVE/CVSS)
Severity Qualys 1..5 → info..critical.
"""
import defusedxml.ElementTree as ET
import logging
from defusedxml import DefusedXmlException
from typing import Any, Dict, List, Optional

import httpx

from scanner.connectors.base import BaseConnector, ConnectorError, NormAsset, NormVuln, describe_error, norm_status

log = logging.getLogger(__name__)

_SEV = {"5": "critical", "4": "high", "3": "medium", "2": "low", "1": "info"}


def _txt(node, tag):
    el = node.find(tag)
    return el.text if el is not None else None


def parse_hosts_xml(xml_text: str) -> List[NormAsset]:
    """Pure: parse <HOST_LIST_OUTPUT> → NormAsset."""
    out = []
    try:
        root = ET.fromstring(xml_text)
    except DefusedXmlException as e:
        # DTD/entity bị từ chối: có thể là MITM hoặc server lạ → không im lặng.
        log.warning("[%s] phản hồi XML bị từ chối (DTD/entity): %s", __name__, e)
        return out
    except ET.ParseError:
        return out
    for h in root.iter("HOST"):
        out.append(NormAsset(
            hostname=_txt(h, "DNS") or _txt(h, "NETBIOS") or _txt(h, "FQDN"),
            ip=_txt(h, "IP"),
            os=_txt(h, "OS"),
            external_id=_txt(h, "ID"),
            tags=["qualys"],
        ))
    return out


def _safe_root(xml_text: str):
    try:
        return ET.fromstring(xml_text)
    except DefusedXmlException as e:
        # DTD/entity bị từ chối: có thể là MITM hoặc server lạ → không im lặng.
        log.warning("[%s] phản hồi XML bị từ chối (DTD/entity): %s", __name__, e)
    except ET.ParseError:
        pass
    return None


_STATUS_OPEN = {"new", "active", "re-opened", "reopened"}


def parse_detections_xml(xml_text: str) -> List[NormVuln]:
    """Pure: detection list → NormVuln (one per HOST × DETECTION). TYPE=Info is skipped;
    Fixed → CLOSED; New/Active/Re-Opened/unknown → OPEN. CVEs/CVSS come from the knowledge base (merge_kb)."""
    out: List[NormVuln] = []
    root = _safe_root(xml_text)
    if root is None:
        return out
    for host in root.iter("HOST"):
        ip, dns, hid = _txt(host, "IP"), _txt(host, "DNS"), _txt(host, "ID")
        for d in host.iter("DETECTION"):
            qid = (_txt(d, "QID") or "").strip()
            dtype = (_txt(d, "TYPE") or "").strip()
            if not qid or dtype.lower() == "info":
                continue
            sev = _txt(d, "SEVERITY")
            potential = dtype.lower() == "potential"
            out.append(NormVuln(
                hostname=dns, ip=ip, asset_external_id=hid,
                vuln_id=f"QID-{qid}", severity=_SEV.get(str(sev), "info"),
                status=norm_status(_txt(d, "STATUS"), ("fixed",)),
                title=f"QID {qid}" + (" (potential)" if potential else ""),
                external_id=f"QID-{qid}",
                first_found=_txt(d, "FIRST_FOUND_DATETIME"), last_found=_txt(d, "LAST_FOUND_DATETIME"),
            ))
    return out


def parse_detection_hosts(xml_text: str):
    """Pure: ``(host keys, truncated)``. ``truncated`` is True when the response carries a WARNING element (Qualys
    adds one with the next-page URL when truncation_limit cut the list). Unparseable XML → ``(None, True)``."""
    root = _safe_root(xml_text)
    if root is None or (root.tag != "RESPONSE" and root.find(".//RESPONSE") is None):
        return None, True            # not a Qualys API answer (e.g. a proxy's HTML page): nothing is proven complete
    truncated = next(root.iter("WARNING"), None) is not None
    hosts = []
    for h in root.iter("HOST"):
        ip, dns = _txt(h, "IP"), _txt(h, "DNS")
        if ip or dns:
            hosts.append({"hostname": dns, "ip": ip, "mac": None})
    return hosts, truncated


def _num(v) -> Optional[float]:
    try:
        f = float(str(v).strip())
    except (TypeError, ValueError):
        return None
    return f if f == f and abs(f) != float("inf") else None


def parse_kb_xml(xml_text: str) -> Dict[str, Dict[str, Any]]:
    """Pure: knowledge-base list → {qid: {cves, cvss, title}} (CVSS v3 base preferred over v2)."""
    out: Dict[str, Dict[str, Any]] = {}
    root = _safe_root(xml_text)
    if root is None:
        return out
    for v in root.iter("VULN"):
        qid = (_txt(v, "QID") or "").strip()
        if not qid:
            continue
        cves = []
        cl = v.find("CVE_LIST")
        if cl is not None:
            cves = [(c.findtext("ID") or "").strip() for c in cl.findall("CVE")]
        cvss = None
        for tag in ("CVSS_V3", "CVSS"):
            el = v.find(tag)
            if el is not None:
                cvss = _num(el.findtext("BASE"))
                if cvss is not None:
                    break
        out[qid] = {"cves": [c for c in cves if c], "cvss": cvss, "title": _txt(v, "TITLE")}
    return out


def merge_kb(vulns: List[NormVuln], kb: Dict[str, Dict[str, Any]]) -> List[NormVuln]:
    """Attach CVE list / CVSS / title from the KB; a QID without CVE keeps its QID-<n> id."""
    for nv in vulns:
        info = kb.get((nv.external_id or "").replace("QID-", "", 1))
        if not info:
            continue
        nv.cves = list(info["cves"])
        nv.cvss = info["cvss"]
        if info.get("title"):
            nv.title = info["title"] + (" (potential)" if (nv.title or "").endswith("(potential)") else "")
    return vulns


class QualysConnector(BaseConnector):
    kind = "QUALYS_VMDR"
    secret_fields = ["username", "password"]
    config_fields = ["truncation_limit", "kb_batch"]
    supports_isolate = False
    emits_alerts = False

    def _auth(self):
        u, p = self.secrets.get("username"), self.secrets.get("password")
        if not u or not p:
            raise ConnectorError("Thiếu username/password Qualys")
        return (u, p)

    async def _get(self, path: str) -> str:
        async with httpx.AsyncClient(timeout=60, trust_env=False) as c:
            r = await c.get(self.base_url + path, auth=self._auth(),
                            headers={"X-Requested-With": "VulnGuard"})
            r.raise_for_status()
            return r.text

    async def test_connection(self) -> Dict[str, Any]:
        try:
            xml = await self._get("/api/2.0/fo/asset/host/?action=list&truncation_limit=1")
            n = len(parse_hosts_xml(xml))
            return {"ok": True, "message": f"Kết nối Qualys OK ({n}+ host)", "detail": ""}
        except Exception as e:
            return {"ok": False, "message": describe_error(e)[:300], "detail": ""}

    async def fetch_assets(self) -> List[NormAsset]:
        lim = int(self.config.get("truncation_limit", 1000) or 1000)
        return parse_hosts_xml(await self._get(f"/api/2.0/fo/asset/host/?action=list&truncation_limit={lim}"))

    async def fetch_vulns(self) -> List[NormVuln]:
        self.warnings = []
        lim = int(self.config.get("truncation_limit", 1000) or 1000)
        self.vuln_scope = None
        xml = await self._get(
            f"/api/2.0/fo/asset/host/vm/detection/?action=list&truncation_limit={lim}"
            "&status=New,Active,Re-Opened,Fixed&show_igs=0")
        vulns = parse_detections_xml(xml)
        hosts, truncated = parse_detection_hosts(xml)
        if truncated:
            self.warnings.append("detection list truncated by Qualys; reconcile skipped")
        qids = sorted({(v.external_id or "")[4:] for v in vulns if v.external_id},
                      key=lambda q: (len(q), q))
        batch = max(1, min(int(self.config.get("kb_batch", 300) or 300), 1000))
        kb: Dict[str, Dict[str, Any]] = {}
        kb_complete = True
        for i in range(0, len(qids), batch):
            ids = ",".join(q for q in qids[i:i + batch] if q.isascii() and q.isdigit())
            if ids:
                try:
                    got = parse_kb_xml(await self._get(
                        f"/api/2.0/fo/knowledge_base/vuln/?action=list&details=Basic&ids={ids}"))
                    kb.update(got)
                    if len(got) < len(ids.split(",")):
                        # an error page, or a KB that does not know every QID: the CVE ids are incomplete
                        kb_complete = False
                        self.warnings.append("knowledge base answered for fewer QIDs than asked; reconcile skipped")
                except Exception as e:
                    kb_complete = False
                    # e.g. a subscription without KnowledgeBase API access: keep the findings with QID-<n> ids
                    log.warning("[%s] knowledge base lookup failed: %s", __name__, e)
                    self.warnings.append(f"knowledge base lookup failed ({describe_error(e)[:120]}); "
                                         "findings in that batch keep QID ids without CVE/CVSS")
        if not truncated and hosts is not None and kb_complete:   # QID-only ids would look like dropped CVEs
            self.vuln_scope = hosts
        return merge_kb(vulns, kb)
