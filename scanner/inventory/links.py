"""Links between assets and VulnGuard's own scan targets (code projects, web domains, container images), and the
projection of their CVE findings onto the asset as asset vulnerabilities.

A target's latest completed scan is the full state of that target, so each projection reconciles: reports of the
target's source that the latest scan no longer has are closed (``close_report``; other reporters are untouched).
A partial scan (a scanner errored/skipped, nuclei timed out) never closes anything. Only CVE findings of SCA and
CONTAINER scans and of web scans are projected (SAST, secrets, IaC and pentest stay in their modules).
"""
import hashlib
import logging
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from api.asset_models import Asset, AssetLink, AssetVuln, VULN_OPEN
from scanner.assets.service import close_report, recompute_asset_risk, upsert_vuln
from scanner.connectors.base import CVE_RE

logger = logging.getLogger(__name__)

KINDS = ("project", "domain", "image")
MAX_LINKS_PER_ASSET = 50
IMAGE_REF_MAX = 300
_IMAGE_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-/:@]*", re.ASCII)
# finding statuses that mean "not a live finding" in the source module
_DEAD_PROJECT = ("FALSE_POSITIVE", "NOT_EXPLOITABLE", "ACCEPTED", "FIXED")
_DEAD_WEB = ("FALSE_POSITIVE", "ACCEPTED", "FIXED")


# ── image references ─────────────────────────────────────────────────────────────────────────────────

def split_image(ref: str) -> Tuple[str, str, str]:
    """(repository with registry, tag, digest) of an image reference; tag/digest may be ''. The repository is
    normalised (Docker Hub defaults), the tag is case-sensitive and kept as written."""
    ref = ref.strip()
    digest = ""
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    tag = ""
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref, tag = ref.rsplit(":", 1)
    parts = ref.lower().split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry, rest = parts[0], parts[1:]
    else:
        registry, rest = "docker.io", parts
    if registry in ("index.docker.io", "registry-1.docker.io"):
        registry = "docker.io"
    if registry == "docker.io" and len(rest) == 1:
        rest = ["library"] + rest
    return registry + "/" + "/".join(rest), tag, digest


def normalize_image_ref(ref: str) -> str:
    repo, tag, digest = split_image(ref)
    return repo + (":" + tag if tag else "") + ("@" + digest if digest else "")


def valid_image_ref(ref) -> bool:
    return isinstance(ref, str) and 0 < len(ref.strip()) <= IMAGE_REF_MAX and bool(_IMAGE_OK.fullmatch(ref.strip()))


def image_source(link_ref: str, match_all_tags: bool) -> str:
    key = split_image(link_ref)[0] if match_all_tags else normalize_image_ref(link_ref)
    return "vgi:" + hashlib.sha256(key.encode()).hexdigest()[:16]


def _image_matches(finding_image: str, link: AssetLink) -> bool:
    if link.match_all_tags:
        return split_image(finding_image)[0] == split_image(link.image_ref)[0]
    return normalize_image_ref(finding_image) == link.image_ref


_TITLE_IMAGE = re.compile(r"^\[Image:([^\]]+)\]")


# ── findings of a target ─────────────────────────────────────────────────────────────────────────────

def _sev(v) -> Optional[str]:
    s = str(getattr(v, "value", v) or "").strip().lower()
    return s or None


def _cvss(v) -> Optional[float]:
    try:
        return float(str(v).strip()) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _project_scan(db: Session, project_id: str, scan_type: Optional[str] = None):
    from api.models import Scan, ScanStatus
    q = db.query(Scan).filter(Scan.project_id == project_id, Scan.status == ScanStatus.COMPLETED)
    rows = q.order_by(Scan.completed_at.desc(), Scan.scan_number.desc()).all()
    for s in rows:
        if scan_type is None or scan_type in (s.scan_types or []):
            return s
    return None


def _complete(summary) -> bool:
    """False when a scanner errored, was skipped or ran partially: the finding list is then not the full state."""
    s = summary or {}
    return not (s.get("tools_errored") or s.get("tools_skipped") or s.get("tools_partial"))


def project_findings(db: Session, project_id: str) -> Tuple[Optional[List[dict]], bool]:
    """(CVE findings of the latest completed scan, complete?). None when the project has no completed scan."""
    from api.models import ScanType, Vulnerability
    scan = _project_scan(db, project_id)
    if scan is None:
        return None, False
    out = []
    for v in db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id,
                                            Vulnerability.scan_type.in_([ScanType.SCA, ScanType.CONTAINER])):
        cve = (v.cve or "").strip().upper()
        if not CVE_RE.fullmatch(cve) or getattr(v.status, "value", v.status) in _DEAD_PROJECT:
            continue
        if v.waiver is not None:
            continue
        out.append({"cve": cve, "cvss": _cvss(v.cvss_score), "severity": _sev(v.severity),
                    "title": f"{cve}: {v.package_name or ''} {v.package_version or ''}".strip()[:500]})
    return out, _complete(scan.summary)


def domain_findings(db: Session, domain_id: str) -> Tuple[Optional[List[dict]], bool]:
    from api.webscan_models import WebFinding, WebScan, WebScanStatus
    scan = db.query(WebScan).filter(WebScan.domain_id == domain_id, WebScan.status == WebScanStatus.COMPLETED) \
        .order_by(WebScan.completed_at.desc()).first()
    if scan is None:
        return None, False
    out = []
    for f in db.query(WebFinding).filter(WebFinding.scan_id == scan.id):
        cve = (f.cve or "").strip().upper()
        if not CVE_RE.fullmatch(cve) or getattr(f.status, "value", f.status) in _DEAD_WEB:
            continue
        out.append({"cve": cve, "cvss": _cvss(f.cvss_score), "severity": _sev(f.severity),
                    "title": f"{cve}: {f.name or ''}".strip()[:500]})
    return out, not (scan.summary or {}).get("timed_out")


def image_findings(db: Session, link: AssetLink) -> Tuple[Optional[List[dict]], bool]:
    """CVE findings of the image in the latest completed CONTAINER scan of each project. None when no such scan
    mentions the image (nothing is proven, nothing is closed)."""
    from api.models import Project, ScanType, Vulnerability
    out, seen_image, complete = [], False, True
    for (pid,) in db.query(Project.id).all():
        scan = _project_scan(db, pid, "CONTAINER")
        if scan is None:
            continue
        for v in db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id,
                                                Vulnerability.scan_type == ScanType.CONTAINER):
            m = _TITLE_IMAGE.match(v.title or "")
            if not m or not _image_matches(m.group(1), link):
                continue
            seen_image = True
            cve = (v.cve or "").strip().upper()
            if not CVE_RE.fullmatch(cve) or getattr(v.status, "value", v.status) in _DEAD_PROJECT or v.waiver is not None:
                continue
            out.append({"cve": cve, "cvss": _cvss(v.cvss_score), "severity": _sev(v.severity),
                        "title": f"{cve}: {v.package_name or ''} {v.package_version or ''}".strip()[:500]})
        complete = complete and _complete(scan.summary)
    return (out if seen_image else None), complete


def link_source(link: AssetLink) -> str:
    if link.kind == "project":
        return "vgp:" + link.target_id
    if link.kind == "domain":
        return "vgd:" + link.target_id
    return image_source(link.image_ref, bool(link.match_all_tags))


def _findings_for(db: Session, link: AssetLink):
    if link.kind == "project":
        return project_findings(db, link.target_id)
    if link.kind == "domain":
        return domain_findings(db, link.target_id)
    return image_findings(db, link)


# ── projection ───────────────────────────────────────────────────────────────────────────────────────

def project_link(db: Session, link: AssetLink, findings=None, complete: Optional[bool] = None) -> Dict[str, int]:
    """Write the target's findings onto the link's asset and close the reports the latest scan dropped."""
    asset = db.get(Asset, link.asset_id)
    if asset is None:
        return {"written": 0, "closed": 0}
    if findings is None and complete is None:
        findings, complete = _findings_for(db, link)
    if findings is None:
        return {"written": 0, "closed": 0}
    source = link_source(link)
    seen: Set[str] = set()
    written = 0
    for f in findings:
        try:
            row = upsert_vuln(db, asset, f["cve"], f["cvss"], f["title"], source, severity=f["severity"])
        except ValueError:
            continue
        seen.add(f["cve"])
        written += row is not None
    closed = 0
    if complete:
        closed = _close_missing(db, asset, source, seen)
    db.commit()
    recompute_asset_risk(db, asset)
    db.commit()
    return {"written": written, "closed": closed}


def _close_missing(db: Session, asset: Asset, source: str, seen: Set[str]) -> int:
    closed = 0
    for v in db.query(AssetVuln).filter(AssetVuln.asset_id == asset.id, AssetVuln.status == VULN_OPEN).all():
        rep = v.reporters if isinstance(v.reporters, dict) else {}
        if (rep.get(source) or {}).get("status") == VULN_OPEN and v.cve not in seen:
            closed += bool(close_report(db, v, source, "not in the latest scan"))
    return closed


def close_link_reports(db: Session, link: AssetLink) -> int:
    asset = db.get(Asset, link.asset_id)
    if asset is None:
        return 0
    n = _close_missing(db, asset, link_source(link), set())
    db.commit()
    recompute_asset_risk(db, asset)
    db.commit()
    return n


def links_of_target(db: Session, kind: str, target_id: str) -> List[AssetLink]:
    return db.query(AssetLink).filter(AssetLink.kind == kind, AssetLink.target_id == target_id).all()


def project_target(db: Session, kind: str, target_id: str) -> int:
    """After a scan completes: project the target's latest scan onto every asset linked to it."""
    links = links_of_target(db, kind, target_id)
    if not links:
        return 0
    findings, complete = _findings_for(db, links[0])
    n = 0
    for link in links:
        n += project_link(db, link, findings, complete)["written"]
    return n


def project_images_after_project_scan(db: Session) -> int:
    n = 0
    for link in db.query(AssetLink).filter(AssetLink.kind == "image").all():
        n += project_link(db, link)["written"]
    return n


def after_scan(kind: str, target_id: str) -> None:
    """Hook for scan completion (blocking: call it in a thread). Never raises and never touches the scan."""
    from api.database import SessionLocal
    db = SessionLocal()
    try:
        project_target(db, kind, target_id)
        if kind == "project":
            project_images_after_project_scan(db)
    except Exception:
        logger.exception("asset link projection failed (%s %s)", kind, target_id)
        db.rollback()
    finally:
        db.close()


def remove_links(db: Session, links: Iterable[AssetLink]) -> int:
    """Delete links and close the reports they projected (a target or asset is going away)."""
    n = 0
    for link in list(links):
        try:
            close_link_reports(db, link)
        except Exception:
            logger.exception("closing reports of link %s failed", link.id)
            db.rollback()
        db.delete(link)
        n += 1
    db.commit()
    return n


# ── counts for the drawer ────────────────────────────────────────────────────────────────────────────

def linked_findings(db: Session, asset_id: str) -> dict:
    """Counts by tool/severity of what the linked targets' latest scans hold (no copy of the findings)."""
    from api.models import Project, Vulnerability
    from api.webscan_models import WebFinding, WebScan, WebScanStatus
    out = {"projects": [], "domains": [], "images": []}
    for link in db.query(AssetLink).filter(AssetLink.asset_id == asset_id).order_by(AssetLink.created_at).all():
        if link.kind == "project":
            scan = _project_scan(db, link.target_id)
            p = db.get(Project, link.target_id)
            counts: Dict[str, Dict[str, int]] = {}
            if scan is not None:
                for tool, sev in db.query(Vulnerability.tool, Vulnerability.severity).filter(
                        Vulnerability.scan_id == scan.id):
                    d = counts.setdefault(tool, {})
                    k = _sev(sev) or "unknown"
                    d[k] = d.get(k, 0) + 1
            out["projects"].append({"link_id": link.id, "id": link.target_id, "name": p.name if p else None,
                                    "scan_id": scan.id if scan else None, "counts": counts})
        elif link.kind == "domain":
            from api.domain_models import Domain as DomainModel
            d = db.get(DomainModel, link.target_id)
            scan = db.query(WebScan).filter(WebScan.domain_id == link.target_id,
                                            WebScan.status == WebScanStatus.COMPLETED) \
                .order_by(WebScan.completed_at.desc()).first()
            counts = {}
            if scan is not None:
                for (sev,) in db.query(WebFinding.severity).filter(WebFinding.scan_id == scan.id):
                    counts["nuclei"] = counts.get("nuclei", {})
                    counts["nuclei"][sev] = counts["nuclei"].get(sev, 0) + 1
            out["domains"].append({"link_id": link.id, "id": link.target_id, "name": d.name if d else None,
                                   "scan_id": scan.id if scan else None, "counts": counts})
        else:
            counts = {}
            findings, _ = image_findings(db, link)
            for f in findings or []:
                counts.setdefault("trivy-container", {})
                s = f["severity"] or "unknown"
                counts["trivy-container"][s] = counts["trivy-container"].get(s, 0) + 1
            out["images"].append({"link_id": link.id, "image_ref": link.image_ref,
                                  "match_all_tags": bool(link.match_all_tags), "counts": counts,
                                  "seen": findings is not None})
    return out
