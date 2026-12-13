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
import threading
from datetime import datetime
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


BATCH = 500                      # rows per commit: short write transactions, the scheduler must not hit "locked"
_project_lock = threading.Lock()     # one projection at a time (SQLite has a single writer)
TYPES = ("SCA", "CONTAINER")


def _completed_scans(db: Session, project_id: Optional[str] = None) -> Dict[str, list]:
    """Completed scans per project, newest first (a project keeps at most a handful): one query."""
    from api.models import Scan, ScanStatus
    q = db.query(Scan).filter(Scan.status == ScanStatus.COMPLETED)
    if project_id is not None:
        q = q.filter(Scan.project_id == project_id)
    out: Dict[str, list] = {}
    for s in q.order_by(Scan.completed_at.desc(), Scan.scan_number.desc()):
        out.setdefault(s.project_id, []).append(s)
    return out


def _latest_of_type(scans: list, scan_type: str):
    for s in scans:
        if scan_type in (s.scan_types or []):
            return s
    return None


def _project_scan(db: Session, project_id: str):
    rows = _completed_scans(db, project_id).get(project_id) or []
    return rows[0] if rows else None


def _complete(summary) -> bool:
    """False when a scanner errored, was skipped or ran partially: the finding list is then not the full state."""
    s = summary or {}
    return not (s.get("tools_errored") or s.get("tools_skipped") or s.get("tools_partial"))


def _waived(v, now: datetime) -> bool:
    w = v.waiver
    return w is not None and (w.expiry_date is None or w.expiry_date > now)


def _finding(v, cve: str, kind: str) -> dict:
    return {"cve": cve, "cvss": _cvss(v.cvss_score), "severity": _sev(v.severity), "type": kind,
            "title": f"{cve}: {v.package_name or ''} {v.package_version or ''}".strip()[:500]}


def project_findings(db: Session, project_id: str) -> Tuple[Optional[List[dict]], Set[str]]:
    """(CVE findings, scan types that may close reports). Each type is judged by its own latest completed scan: an
    SCA-only rescan says nothing about container findings and the other way round. A type whose latest scan is
    partial, or that has no scan, closes nothing. None when the project has no scan with SCA or container data."""
    from sqlalchemy.orm import selectinload
    from api.models import ScanType, Vulnerability
    scans = _completed_scans(db, project_id).get(project_id) or []
    now = datetime.utcnow()
    out, closable, any_scan = [], set(), False
    for kind in TYPES:
        scan = _latest_of_type(scans, kind)
        if scan is None:
            continue
        any_scan = True
        if _complete(scan.summary):
            closable.add(kind)
        for v in db.query(Vulnerability).options(selectinload(Vulnerability.waiver)).filter(
                Vulnerability.scan_id == scan.id, Vulnerability.scan_type == ScanType[kind]):
            cve = (v.cve or "").strip().upper()
            if not CVE_RE.fullmatch(cve) or getattr(v.status, "value", v.status) in _DEAD_PROJECT or _waived(v, now):
                continue
            out.append(_finding(v, cve, kind))
    return (out if any_scan else None), closable


def domain_findings(db: Session, domain_id: str) -> Tuple[Optional[List[dict]], Set[str]]:
    from api.webscan_models import WebFinding, WebScan, WebScanStatus
    scan = db.query(WebScan).filter(WebScan.domain_id == domain_id, WebScan.status == WebScanStatus.COMPLETED) \
        .order_by(WebScan.completed_at.desc()).first()
    if scan is None:
        return None, set()
    out = []
    for f in db.query(WebFinding).filter(WebFinding.scan_id == scan.id):
        cve = (f.cve or "").strip().upper()
        if not CVE_RE.fullmatch(cve) or getattr(f.status, "value", f.status) in _DEAD_WEB:
            continue
        out.append({"cve": cve, "cvss": _cvss(f.cvss_score), "severity": _sev(f.severity), "type": "WEB",
                    "title": f"{cve}: {f.name or ''}".strip()[:500]})
    # a scan that timed out or whose engine step failed (error_message) lacks findings: not the full state
    ok = not (scan.summary or {}).get("timed_out") and not scan.error_message
    return out, ({"WEB"} if ok else set())


def container_index(db: Session) -> list:
    """Every container finding of the latest completed CONTAINER scan of each project, once: entries of
    (image string, finding or None when the finding is not live, scan complete?). Two queries, no per-link work."""
    from sqlalchemy.orm import selectinload
    from api.models import ScanType, Vulnerability
    latest = {}
    for pid, rows in _completed_scans(db).items():
        scan = _latest_of_type(rows, "CONTAINER")
        if scan is not None:
            latest[scan.id] = scan
    if not latest:
        return []
    now = datetime.utcnow()
    out = []
    ids = list(latest)
    for i in range(0, len(ids), 500):
        for v in db.query(Vulnerability).options(selectinload(Vulnerability.waiver)).filter(
                Vulnerability.scan_id.in_(ids[i:i + 500]), Vulnerability.scan_type == ScanType.CONTAINER,
                Vulnerability.title.like("[Image:%")):
            m = _TITLE_IMAGE.match(v.title or "")
            if not m:
                continue
            cve = (v.cve or "").strip().upper()
            live = CVE_RE.fullmatch(cve) and getattr(v.status, "value", v.status) not in _DEAD_PROJECT \
                and not _waived(v, now)
            out.append((m.group(1), _finding(v, cve, "IMAGE") if live else None, _complete(latest[v.scan_id].summary)))
    return out


def image_findings(db: Session, link: AssetLink, index: Optional[list] = None) -> Tuple[Optional[List[dict]], Set[str]]:
    """CVE findings of the image from the container index. None when no latest container scan mentions the image
    (nothing is proven, nothing is closed). Only the scans that mention the image decide completeness."""
    index = container_index(db) if index is None else index
    out, seen, complete = [], False, True
    for image, finding, ok in index:
        if _image_matches(image, link):
            seen = True
            complete = complete and ok
            if finding is not None:
                out.append(finding)
    if not seen:
        return None, set()
    return out, ({"IMAGE"} if complete else set())


def link_source(link: AssetLink) -> str:
    if link.kind == "project":
        return "vgp:" + link.target_id
    if link.kind == "domain":
        return "vgd:" + link.target_id
    return image_source(link.image_ref, bool(link.match_all_tags))


def _findings_for(db: Session, link: AssetLink, index: Optional[list] = None):
    if link.kind == "project":
        return project_findings(db, link.target_id)
    if link.kind == "domain":
        return domain_findings(db, link.target_id)
    return image_findings(db, link, index)


# ── projection ───────────────────────────────────────────────────────────────────────────────────────

def _link_alive(db: Session, link_id: str) -> bool:
    db.expire_all()
    return db.get(AssetLink, link_id) is not None


def project_link(db: Session, link: AssetLink, findings=None, closable: Optional[Set[str]] = None,
                 index: Optional[list] = None) -> Dict[str, int]:
    """Write the target's findings onto the link's asset and close the reports of the types the latest scans cover.
    Commits every BATCH rows; re-reads the link before and after, so an unlink / target delete that races this
    projection cannot leave reports behind."""
    link_id, asset_id, source = link.id, link.asset_id, link_source(link)
    if findings is None and closable is None:
        findings, closable = _findings_for(db, link, index)
    if findings is None:
        return {"written": 0, "closed": 0}
    with _project_lock:
        if not _link_alive(db, link_id):
            return {"written": 0, "closed": 0}
        asset = db.get(Asset, asset_id)
        if asset is None:
            return {"written": 0, "closed": 0}
        seen: Set[str] = set()
        written = 0
        for n, f in enumerate(findings, 1):
            try:
                row = upsert_vuln(db, asset, f["cve"], f["cvss"], f["title"], source, severity=f["severity"],
                                  external_id=f["type"])
            except ValueError:
                continue
            seen.add(f["cve"])
            written += row is not None
            if n % BATCH == 0:
                db.commit()
        db.commit()
        closed = _close_missing(db, asset, source, seen, closable or set()) if closable else 0
        db.commit()
        if not _link_alive(db, link_id):               # removed while we were writing: take back what we wrote
            asset = db.get(Asset, asset_id)
            if asset is not None:
                _close_missing(db, asset, source, set(), None)
                db.commit()
        asset = db.get(Asset, asset_id)
        if asset is not None:
            recompute_asset_risk(db, asset)
            db.commit()
    return {"written": written, "closed": closed}


def _close_missing(db: Session, asset: Asset, source: str, seen: Set[str], closable: Optional[Set[str]]) -> int:
    """Close this source's OPEN reports that are not in ``seen``. ``closable`` limits it to the reports of those
    finding types (the reporter's external_id holds the type); None = every report (the link is gone)."""
    closed = 0
    todo = []
    for v in db.query(AssetVuln).filter(AssetVuln.asset_id == asset.id, AssetVuln.status == VULN_OPEN):
        mine = (v.reporters if isinstance(v.reporters, dict) else {}).get(source) or {}
        if mine.get("status") != VULN_OPEN or v.cve in seen:
            continue
        kind = mine.get("external_id")
        if closable is None or kind in closable or (kind is None and closable):
            todo.append(v.id)
    for i, vid in enumerate(todo, 1):
        v = db.get(AssetVuln, vid)
        if v is not None:
            closed += bool(close_report(db, v, source, "not in the latest scan"))
        if i % 200 == 0:
            db.commit()
    return closed


def close_source_reports(db: Session, asset_id: str, source: str) -> int:
    """Close every report of ``source`` on the asset (a link was removed) and rescore."""
    with _project_lock:
        asset = db.get(Asset, asset_id)
        if asset is None:
            return 0
        n = _close_missing(db, asset, source, set(), None)
        db.commit()
        recompute_asset_risk(db, asset)
        db.commit()
    return n


def close_link_reports(db: Session, link: AssetLink) -> int:
    return close_source_reports(db, link.asset_id, link_source(link))


def links_of_target(db: Session, kind: str, target_id: str) -> List[AssetLink]:
    return db.query(AssetLink).filter(AssetLink.kind == kind, AssetLink.target_id == target_id).all()


def project_target(db: Session, kind: str, target_id: str) -> int:
    """After a scan completes: project the target's latest scan onto every asset linked to it."""
    links = links_of_target(db, kind, target_id)
    if not links:
        return 0
    findings, closable = _findings_for(db, links[0])
    ids = [l.id for l in links]                       # ids up front: a link deleted meanwhile is skipped, not fatal
    n = 0
    for lid in ids:
        link = db.get(AssetLink, lid)
        if link is not None:
            n += project_link(db, link, findings, closable)["written"]
    return n


def project_images_after_project_scan(db: Session) -> int:
    links = db.query(AssetLink).filter(AssetLink.kind == "image").all()
    if not links:
        return 0
    index = container_index(db)                        # once for every image link
    n = 0
    for lid in [l.id for l in links]:
        link = db.get(AssetLink, lid)
        if link is not None:
            n += project_link(db, link, index=index)["written"]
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


def project_link_bg(link_id: str) -> None:
    """Background task after a link was created: project the latest scan (own session, never raises)."""
    from api.database import SessionLocal
    db = SessionLocal()
    try:
        link = db.get(AssetLink, link_id)
        if link is not None:
            project_link(db, link)
    except Exception:
        logger.exception("projection after link add failed")
        db.rollback()
    finally:
        db.close()


def close_source_bg(asset_id: str, source: str) -> None:
    from api.database import SessionLocal
    db = SessionLocal()
    try:
        close_source_reports(db, asset_id, source)
    except Exception:
        logger.exception("closing reports after link removal failed")
        db.rollback()
    finally:
        db.close()


def remove_links(db: Session, links: Iterable[AssetLink], defer=None) -> int:
    """Delete links and close the reports they projected (a target or asset is going away). With ``defer`` (a
    callable taking a function and its arguments, e.g. BackgroundTasks.add_task) the closing runs after the
    response; without it, now."""
    n = 0
    pending = []
    for link in list(links):
        pending.append((link.asset_id, link_source(link)))
        db.delete(link)
        n += 1
    db.commit()
    for asset_id, source in pending:
        if defer is not None:
            defer(close_source_bg, asset_id, source)
        else:
            try:
                close_source_reports(db, asset_id, source)
            except Exception:
                logger.exception("closing reports of a removed link failed")
                db.rollback()
    return n


# ── counts for the drawer ────────────────────────────────────────────────────────────────────────────

def linked_findings(db: Session, asset_id: str) -> dict:
    """Counts by tool/severity of what the linked targets' latest scans hold (no copy of the findings)."""
    from api.models import Project, Vulnerability
    from api.webscan_models import WebFinding, WebScan, WebScanStatus
    out = {"projects": [], "domains": [], "images": []}
    index = None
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
                    counts.setdefault("nuclei", {})
                    counts["nuclei"][sev] = counts["nuclei"].get(sev, 0) + 1
            out["domains"].append({"link_id": link.id, "id": link.target_id, "name": d.name if d else None,
                                   "scan_id": scan.id if scan else None, "counts": counts})
        else:
            if index is None:
                index = container_index(db)
            counts = {}
            findings, _ = image_findings(db, link, index)
            for f in findings or []:
                counts.setdefault("trivy-container", {})
                sv = f["severity"] or "unknown"
                counts["trivy-container"][sv] = counts["trivy-container"].get(sv, 0) + 1
            out["images"].append({"link_id": link.id, "image_ref": link.image_ref,
                                  "match_all_tags": bool(link.match_all_tags), "counts": counts,
                                  "seen": findings is not None})
    return out
