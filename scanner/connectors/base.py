"""
Base connector + schema chuẩn hoá (vendor-neutral).

Mỗi adapter (Trellix / Trend Vision One / FortiNAC) kế thừa BaseConnector và
map dữ liệu vendor về NormAsset / NormAlert / NormSoftware. Nhờ chuẩn hoá, tầng
Asset + risk scoring + MCP không cần biết vendor nào.

Hành động (action) như cô lập host là DESTRUCTIVE → luôn qua approval gate ở lớp gọi.
"""
import re
import ssl
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class NormSoftware:
    name: str
    version: Optional[str] = None
    vendor: Optional[str] = None
    cpe: Optional[str] = None
    purl: Optional[str] = None                 # canonical Package URL when the source gives one (or can be built)
    arch: Optional[str] = None
    source_name: Optional[str] = None          # deb/rpm source package


@dataclass
class NormAsset:
    hostname: Optional[str] = None
    ip: Optional[str] = None
    mac: Optional[str] = None
    asset_type: Optional[str] = None          # HOST|SERVER|WORKSTATION|NETWORK_DEVICE|SERVICE
    os: Optional[str] = None
    os_version: Optional[str] = None
    criticality: Optional[str] = None
    exposure: Optional[str] = None
    vlan: Optional[str] = None
    switch_port: Optional[str] = None
    nac_status: Optional[str] = None
    edr_agent_present: Optional[bool] = None
    edr_health: Optional[str] = None
    owner: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    software: List[NormSoftware] = field(default_factory=list)
    external_id: Optional[str] = None          # id bên vendor (cho action)

    def key_fields(self) -> Dict[str, Any]:
        return {"hostname": self.hostname, "ip": self.ip, "mac": self.mac}


@dataclass
class NormAlert:
    external_id: Optional[str] = None
    title: Optional[str] = None
    severity: Optional[str] = None             # critical|high|medium|low|info
    status: Optional[str] = None
    technique: Optional[str] = None            # MITRE ATT&CK id
    detected_at: Optional[Any] = None          # datetime
    # khoá để match về asset
    hostname: Optional[str] = None
    ip: Optional[str] = None
    mac: Optional[str] = None
    raw: Optional[Dict] = None


@dataclass
class NormVuln:
    """Vendor-neutral vulnerability finding on one host (VM scanners: Tenable, Qualys, OpenVAS, Wazuh)."""
    hostname: Optional[str] = None
    ip: Optional[str] = None
    mac: Optional[str] = None
    asset_external_id: Optional[str] = None
    vuln_id: Optional[str] = None              # CVE id, or a vendor id when the finding has no CVE
    cves: List[str] = field(default_factory=list)
    cvss: Optional[float] = None
    severity: Optional[str] = None             # critical|high|medium|low|info
    status: str = "OPEN"                       # OPEN|CLOSED
    title: Optional[str] = None
    external_id: Optional[str] = None          # plugin id / QID / NVT OID
    first_found: Optional[Any] = None
    last_found: Optional[Any] = None


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.ASCII)   # use fullmatch
_DEFAULT_CLOSED = ("closed", "fixed", "resolved")


def norm_status(value: Any, closed_values=_DEFAULT_CLOSED) -> str:
    """Map a vendor status text to OPEN|CLOSED (case/whitespace-insensitive; unknown → OPEN)."""
    return "CLOSED" if str(value or "").strip().lower() in {str(c).lower() for c in closed_values} else "OPEN"


class ConnectorError(Exception):
    pass


# OpenSSL verify messages produced by the VERIFY_X509_STRICT / PARTIAL_CHAIN defaults of Python 3.13+.
_STRICT_X509_HINTS = ("key identifier", "basic constraints", "key usage", "not marked critical",
                      "invalid ca certificate", "ca cert does not include")
TLS_DOCS = "docs/wiki/Troubleshooting.md (TLS certificate rejected)"


def describe_error(exc: BaseException) -> str:
    """Error text for the UI. A certificate rejected by strict X.509 checks says so and points to the docs.
    Verification is never relaxed here; the fix is a compliant certificate/CA."""
    cur, seen = exc, 0
    while cur is not None and seen < 8:
        if isinstance(cur, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(cur):
            reason = (getattr(cur, "verify_message", None) or str(cur)).strip()
            if any(h in reason.lower() for h in _STRICT_X509_HINTS):
                return (f"TLS certificate rejected: the certificate does not meet strict X.509 rules "
                        f"({reason}). Reissue the certificate/CA; see {TLS_DOCS}.")
            return f"TLS certificate verification failed ({reason}). See {TLS_DOCS}."
        cur, seen = (cur.__cause__ or cur.__context__), seen + 1
    return str(exc)


def brief_error(exc: BaseException) -> str:
    """One-line error text for sync messages: a database error shows only the driver message (no SQL text or
    bound parameters, which can hold vendor data); newlines are collapsed."""
    orig = getattr(exc, "orig", None)
    if orig is not None and type(exc).__module__.startswith("sqlalchemy"):
        text = f"{type(orig).__name__}: {orig}"
    else:
        text = describe_error(exc)
    return " ".join(str(text).split())


class BaseConnector:
    kind: str = "BASE"
    # field secret bắt buộc (dùng để validate + render form) — adapter override
    secret_fields: List[str] = []
    config_fields: List[str] = []
    supports_isolate: bool = False
    # False for vulnerability-management connectors: their findings are vulnerabilities, not EDR alerts
    emits_alerts: bool = True

    def __init__(self, base_url: Optional[str], config: Dict[str, Any], secrets: Dict[str, str]):
        self.warnings: List[str] = []              # non-fatal problems of the last fetch (shown in the sync message)
        # Reconcile scope: host keys ({hostname, ip, mac}) whose findings are COMPLETE in the last fetch. After a
        # successful sync, open reports of this source on those hosts that were not reported again are closed.
        # None (default) = no reconcile; a connector sets it only when it can prove the list is not cut short.
        self.vuln_scope: Optional[List[Dict[str, Optional[str]]]] = None
        self.alert_scope: Optional[List[Dict[str, Optional[str]]]] = None
        # vendor lists that only cover findings seen after this time (Tenable export window): reports this source last
        # made before it are not judged by absence
        self.reconcile_since = None
        self.base_url = (base_url or "").rstrip("/")
        self.config = config or {}
        self.secrets = secrets or {}

    async def test_connection(self) -> Dict[str, Any]:
        """Trả {ok, message, detail}."""
        raise NotImplementedError

    async def fetch_assets(self) -> List[NormAsset]:
        return []

    async def fetch_alerts(self) -> List[NormAlert]:
        return []

    async def fetch_vulns(self) -> List[NormVuln]:
        return []

    async def isolate_host(self, external_id: str) -> Dict[str, Any]:
        """DESTRUCTIVE — chỉ gọi sau approval. Mặc định không hỗ trợ."""
        raise ConnectorError("Connector này không hỗ trợ cô lập host")
