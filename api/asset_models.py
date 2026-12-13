"""
Asset inventory — "nguồn sự thật" về tài sản, làm giàu từ connector (XDR/EDR/NAC)
và là nền cho risk scoring kiểu VM (Tenable VPR / Nexpose Real Risk).

Asset          — 1 tài sản (host/IP/service). Dedup theo khoá ổn định.
AssetSoftware  — phần mềm/package cài trên asset (từ EDR inventory) → so khớp CVE.
AssetVuln      — lỗ hổng gắn với asset (từ scan hoặc CVE match) + điểm rủi ro.
AssetAlert     — cảnh báo EDR/XDR (đang bị tấn công thực tế) → đẩy risk lên.
"""
import enum
import uuid

from sqlalchemy import (
    Column, String, Integer, Float, DateTime, Text, Enum, ForeignKey, Index, JSON, Boolean, UniqueConstraint
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from api.database import Base


def gen_id():
    return str(uuid.uuid4())


VULN_OPEN = "OPEN"
VULN_CLOSED = "CLOSED"


class AssetType(str, enum.Enum):
    HOST = "HOST"
    SERVER = "SERVER"
    WORKSTATION = "WORKSTATION"
    NETWORK_DEVICE = "NETWORK_DEVICE"
    SERVICE = "SERVICE"
    UNKNOWN = "UNKNOWN"


class Criticality(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Exposure(str, enum.Enum):
    INTERNET = "INTERNET"      # public-facing
    INTERNAL = "INTERNAL"
    ISOLATED = "ISOLATED"
    UNKNOWN = "UNKNOWN"


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("dedup_key", name="uq_asset_dedup"),)

    id = Column(String, primary_key=True, default=gen_id)
    dedup_key = Column(String(300), nullable=False, index=True)   # khoá gộp trùng (mac|hostname|ip)
    hostname = Column(String(300), nullable=True, index=True)
    hostname_short = Column(String(300), nullable=True, index=True)   # first label, lowercase (dedup of FQDN/short)
    ip = Column(String(64), nullable=True, index=True)
    mac = Column(String(32), nullable=True)
    asset_type = Column(Enum(AssetType), default=AssetType.UNKNOWN)
    os = Column(String(200), nullable=True)
    os_version = Column(String(100), nullable=True)

    criticality = Column(Enum(Criticality), default=Criticality.MEDIUM)
    exposure = Column(Enum(Exposure), default=Exposure.UNKNOWN)
    owner = Column(String(200), nullable=True)
    tags = Column(JSON, default=list)
    user_set_fields = Column(JSON, default=list)         # fields edited by a user; connectors do not overwrite them

    # Ngữ cảnh từ NAC
    vlan = Column(String(50), nullable=True)
    switch_port = Column(String(100), nullable=True)
    nac_status = Column(String(50), nullable=True)       # connected|quarantined|...

    # Ngữ cảnh từ XDR/EDR
    edr_agent_present = Column(Boolean, default=False)
    edr_health = Column(String(50), nullable=True)
    last_edr_alert_at = Column(DateTime, nullable=True)
    active_alert_count = Column(Integer, default=0)

    sources = Column(JSON, default=list)                 # ["fortinac","trellix",...]
    risk_score = Column(Float, default=0.0, index=True)  # 0..100 (điểm rủi ro tổng hợp)
    risk_factors = Column(JSON, nullable=True)           # breakdown để giải thích
    first_seen = Column(DateTime, server_default=func.now())
    # Last time a connector or import reported this asset. Set only by upsert_asset: a PATCH or a risk recompute
    # must not look like "seen" (stale detection depends on it).
    last_seen = Column(DateTime, server_default=func.now(), index=True)
    source_last_seen = Column(JSON, nullable=True)       # {source: iso time of that source's last report}
    created_at = Column(DateTime, server_default=func.now())

    software = relationship("AssetSoftware", back_populates="asset", cascade="all, delete-orphan")
    vulns = relationship("AssetVuln", back_populates="asset", cascade="all, delete-orphan")
    alerts = relationship("AssetAlert", back_populates="asset", cascade="all, delete-orphan")


# case-insensitive owner filter (GET /api/assets?owner=) uses lower(owner); expression index, same name as m0018
Index("ix_assets_owner_lower", func.lower(Asset.owner))


class AssetSoftware(Base):
    __tablename__ = "asset_software"

    id = Column(String, primary_key=True, default=gen_id)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(300), nullable=False)
    version = Column(String(100), nullable=True)
    vendor = Column(String(200), nullable=True)
    source = Column(String(50), nullable=True)
    cpe = Column(String(300), nullable=True)
    purl = Column(String(500), nullable=True)            # canonical Package URL, when derivable
    ecosystem = Column(String(40), nullable=True)        # OSV ecosystem incl. release, e.g. "Debian:12", "PyPI"
    pkg_name = Column(String(300), nullable=True)        # normalised name used for knowledge-base lookup
    source_name = Column(String(300), nullable=True)     # deb/rpm source package
    created_at = Column(DateTime, server_default=func.now())

    asset = relationship("Asset", back_populates="software")


class AssetVuln(Base):
    __tablename__ = "asset_vulns"
    __table_args__ = (UniqueConstraint("asset_id", "cve", name="uq_assetvuln"),)

    id = Column(String, primary_key=True, default=gen_id)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    cve = Column(String(50), nullable=False, index=True)
    title = Column(String(500), nullable=True)
    cvss_score = Column(Float, nullable=True)
    epss = Column(Float, nullable=True)                  # 0..1 xác suất bị khai thác (EPSS)
    kev = Column(Boolean, default=False)                 # có trong CISA KEV không
    source = Column(String(50), nullable=True)           # edr|scan|manual
    severity = Column(String(10), nullable=True)
    risk_score = Column(Float, default=0.0)              # điểm rủi ro riêng của vuln này trên asset
    status = Column(String(20), default="OPEN", index=True)   # OPEN|CLOSED
    external_id = Column(String(200), nullable=True)     # plugin id / QID / NVT OID
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    closed_at = Column(DateTime, nullable=True)
    # {source: {"status": "OPEN|CLOSED", "last_seen": iso, "external_id": str|None}}; the row is OPEN while any
    # reporter says OPEN. `source` above stays the most recent OPEN reporter (display / back-compat).
    match_method = Column(String(30), nullable=True)     # purl_range | advisory_fixed | cpe_range (matcher findings)
    confidence = Column(String(10), nullable=True)       # exact | probable
    evidence = Column(JSON, nullable=True)               # {purl, installed, fixed, ecosystem, ...}
    reporters = Column(JSON(none_as_null=True), nullable=True)
    rep_version = Column(Integer, nullable=True, default=0)   # compare-and-set counter for reporters/status
    # Remediation (human decisions; connectors and reconcile never write these)
    assignee = Column(String(200), nullable=True)
    due_at = Column(DateTime, nullable=True, index=True)
    workflow_status = Column(String(20), nullable=True)       # NEW|IN_PROGRESS|RISK_ACCEPTED|FALSE_POSITIVE (NULL = NEW)
    workflow_reason = Column(String(1000), nullable=True)
    accepted_until = Column(DateTime, nullable=True)
    workflow_by = Column(String(200), nullable=True)
    workflow_at = Column(DateTime, nullable=True)
    reported_again = Column(Boolean, default=False)           # a scanner reported a row set to accepted/FP
    created_at = Column(DateTime, server_default=func.now())

    asset = relationship("Asset", back_populates="vulns")


class AssetAlert(Base):
    __tablename__ = "asset_alerts"

    id = Column(String, primary_key=True, default=gen_id)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    source = Column(String(50), nullable=True)           # trellix|trendmicro|...
    external_id = Column(String(200), nullable=True)
    title = Column(String(500), nullable=True)
    severity = Column(String(20), nullable=True)
    status = Column(String(50), nullable=True)
    technique = Column(String(100), nullable=True)       # MITRE ATT&CK id nếu có
    detected_at = Column(DateTime, nullable=True)
    raw = Column(JSON, nullable=True)
    created_at = Column(DateTime, server_default=func.now())

    asset = relationship("Asset", back_populates="alerts")


class AssetLink(Base):
    """An asset runs a code project, a web domain or a container image (VulnGuard's own scan targets). New table,
    created by create_all. ``''`` (not NULL) marks the unused column so the unique key works on SQLite."""
    __tablename__ = "asset_links"
    __table_args__ = (UniqueConstraint("asset_id", "kind", "target_id", "image_ref", name="uq_asset_link"),)

    id = Column(String, primary_key=True, default=gen_id)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    kind = Column(String(10), nullable=False)               # project | domain | image
    target_id = Column(String(64), nullable=False, default="", index=True)    # project/domain id; '' for images
    image_ref = Column(String(300), nullable=False, default="")               # normalised image ref; '' otherwise
    match_all_tags = Column(Boolean, default=False)
    created_by = Column(String(200), nullable=True)
    created_at = Column(DateTime, server_default=func.now())


class AssetImport(Base):
    """One CSV/SBOM import (dry runs included): who, which file (sha256, sanitised name) and the counts."""
    __tablename__ = "asset_imports"

    id = Column(String, primary_key=True, default=gen_id)
    kind = Column(String(20), nullable=False)             # assets|software|cyclonedx
    filename = Column(String(200), nullable=True)
    sha256 = Column(String(64), nullable=True)
    actor = Column(String(300), nullable=True)
    dry_run = Column(Boolean, default=True)
    counts = Column(JSON, nullable=True)
    created_at = Column(DateTime, server_default=func.now())


class NvdCpeCache(Base):
    """Answer of the NVD API for one CPE name (CVEs whose vulnerable configurations match it). Fetched at runtime with
    the API key an ADMIN stored in Settings; used offline by the matcher until it goes stale."""
    __tablename__ = "nvd_cpe_cache"

    cpe = Column(String(300), primary_key=True)
    fetched_at = Column(DateTime, nullable=False)
    # [{"id", "cvss", "severity", "summary"}], at most 1000; NULL = NVD gave no valid answer (unknown CPE)
    cves = Column(JSON(none_as_null=True), nullable=True)
    truncated = Column(Boolean, default=False)
