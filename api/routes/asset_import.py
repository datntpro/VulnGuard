"""Manual asset create and bulk CSV import (assets / software) with dry-run preview, strict limits, audit."""
import hashlib
import logging
import os
import re
from typing import Annotated, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, field_validator
from sqlalchemy import func, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from api.asset_models import Asset, AssetImport, AssetSoftware, AssetType, Criticality, Exposure
from api.config import settings
from api.database import get_db
from api.routes.assets import _Owner, _Tag, _actor, _asset_out, _no_control_chars
from api.routes.auth import require_admin
from api.services.audit_log import LongValue, audit_event
from scanner.assets.service import (
    MAX_HOSTNAME_LEN, MAX_SOFTWARE_PER_ASSET, SOURCE_CSV, SOURCE_MANUAL, TAGS_MAX, classify_user_fields, find_asset, has_identity, norm_ip,
    norm_mac, recompute_asset_risk, replace_software, upsert_user_asset,
)
from scanner.inventory import importers
from scanner.inventory.batching import BATCH_SIZE, apply_in_batches
from scanner.inventory.cyclonedx import SbomError, parse_cyclonedx
from scanner.inventory.importers import ImportFileError, ParsedCsv, parse_csv

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/assets", tags=["assets"])

_Text = lambda n: Annotated[str, StringConstraints(strip_whitespace=True, max_length=n), AfterValidator(_no_control_chars)]  # noqa: E731


class AssetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: Optional[_Text(MAX_HOSTNAME_LEN)] = None
    ip: Optional[_Text(64)] = None
    mac: Optional[_Text(64)] = None
    asset_type: Optional[AssetType] = None
    os: Optional[_Text(200)] = None
    os_version: Optional[_Text(100)] = None
    criticality: Optional[Criticality] = None
    exposure: Optional[Exposure] = None
    owner: Optional[_Owner] = None
    tags: Optional[List[_Tag]] = Field(default=None, max_length=TAGS_MAX)

    @field_validator("ip")
    @classmethod
    def _ip(cls, v):
        if v and not norm_ip(v):
            raise ValueError("ip không hợp lệ")
        return v

    @field_validator("mac")
    @classmethod
    def _mac(cls, v):
        if v and not norm_mac(v):
            raise ValueError("mac không hợp lệ")
        return v


# ── single create ────────────────────────────────────────────────────────────
@router.post("", status_code=201)
def create_asset(payload: AssetCreate, request: Request, merge: bool = False, override_locks: bool = False,
                 db: Session = Depends(get_db)):
    norm = payload.model_dump(exclude_none=True)
    norm = {k: (v.value if hasattr(v, "value") else v) for k, v in norm.items() if v not in ("", [])}
    if not has_identity(norm):
        raise HTTPException(status_code=422, detail="Cần ít nhất một hostname, ip hoặc mac hợp lệ")
    existing = find_asset(db, norm)
    if existing and not merge:
        return _conflict(existing.id)
    try:
        # Fields a person set by hand are kept on a merge. Only an ADMIN who also passes override_locks=true (the same
        # explicit opt-in as the CSV import) overwrites them; anyone else's flag is ignored. The fields kept are
        # returned as locked_fields_kept.
        r = upsert_user_asset(db, norm, SOURCE_MANUAL,
                              override_locks=bool(override_locks and merge and existing and _is_admin(request)))
        a = r["asset"]
        recompute_asset_risk(db, a)
        db.commit()
    except IntegrityError:                    # a concurrent create of the same new host won the unique key
        db.rollback()
        again = find_asset(db, norm)
        if again is not None and not merge:
            return _conflict(again.id)
        raise HTTPException(status_code=409, detail="Asset vừa được tạo bởi yêu cầu khác, thử lại")
    audit_event("assets", "asset.create", _actor(request), "ok", asset_id=a.id, hostname=a.hostname, ip=a.ip,
                merged=int(bool(existing)), ip_only=int(r["ip_only"]), fields=",".join(sorted(norm)) or "-",
                locked_kept=",".join(r["conflicts"]) or "-")
    out = _asset_out(a, detail=True)
    if r["conflicts"]:
        out["locked_fields_kept"] = sorted(r["conflicts"])     # fields a person set by hand that this merge left alone
    return JSONResponse(status_code=201, content=_json(out))


def _is_admin(request: Request) -> bool:
    from api.auth_models import UserRole
    user = getattr(request.state, "user", None)
    return user is not None and getattr(user, "role", None) == UserRole.ADMIN


def _conflict(existing_id: str):
    return JSONResponse(status_code=409, content={
        "detail": "Asset đã tồn tại (thêm ?merge=true để gộp vào asset đó)", "existing_id": existing_id})


def _json(d):
    from fastapi.encoders import jsonable_encoder
    return jsonable_encoder(d)


# ── bulk import ──────────────────────────────────────────────────────────────
def _safe_filename(name: Optional[str]) -> str:
    base = os.path.basename((name or "").replace("\\", "/"))
    return re.sub(r"[^A-Za-z0-9._ \-]", "_", base)[:200] or "upload.csv"


def _identity_key(values: Dict) -> str:
    from scanner.assets.service import compute_dedup_key
    return compute_dedup_key(values.get("mac"), values.get("hostname"), values.get("ip"))


def _plan(db: Session, parsed: ParsedCsv, override_locks: bool = False) -> Dict:
    """Counts and conflicts only; nothing is written."""
    create = update = missing = 0
    seen, matched = set(), set()
    conflicts: List[Dict] = []
    ip_only: List[Dict] = []
    conflicts_total = 0
    ip_only_total = 0
    for line, values in parsed.rows:
        existing = find_asset(db, values)
        if parsed.kind == "software":
            if existing is None:
                missing += 1
            else:
                matched.add(existing.id)
            continue
        key = existing.id if existing else _identity_key(values)
        if existing is None and key not in seen:
            create += 1
        else:
            update += 1
        seen.add(key)
        v = classify_user_fields(existing, values, override_locks)
        label = existing.hostname or existing.ip if existing else None
        for f in v["conflicts"]:
            conflicts_total += 1
            if len(conflicts) < importers.MAX_ERRORS_LISTED:
                conflicts.append({"line": line, "asset": label, "field": f})
        if v["ip_only"]:
            ip_only_total += 1
            if len(ip_only) < importers.MAX_ERRORS_LISTED:
                ip_only.append({"line": line, "asset": label})
    out = {"rows": parsed.row_count, "valid_rows": len(parsed.rows), "override_locks": override_locks}
    if parsed.kind == "assets":
        out.update(would_create=create, would_update=update, locked_conflicts_total=conflicts_total,
                   locked_conflicts=conflicts, ip_only_merges_total=ip_only_total, ip_only_merges=ip_only)
    else:
        out.update(would_update=len(matched), unknown_assets=missing)
    return out


_LINE_RE = re.compile(r"\(line (\d+)\)")


def _apply(bind, parsed: ParsedCsv, override_locks: bool, stats: Dict) -> Dict:
    """Write in batches of 200 with its own session (runs in a worker thread). ``stats`` is filled in place so the
    caller can still report partial progress if this raises."""
    touched: set = set()
    changes = stats["changes"]      # {(line, field): text}; keyed so a replayed record overwrites, not duplicates
    with Session(bind=bind) as db:
        if parsed.kind == "assets":
            def _do(item):
                line, values = item
                r = upsert_user_asset(db, values, SOURCE_CSV, override_locks)
                a = r["asset"]
                recompute_asset_risk(db, a)
                out = [("updated" if r["existed"] else "created", a.id, 1)]
                if r["conflicts"]:
                    out.append(("locked_conflicts", None, len(r["conflicts"])))
                if r["ip_only"]:
                    out.append(("ip_only_skipped", None, 1))
                if r["changes"]:
                    out.append(("fields_changed", None, len(r["changes"])))
                    for f, (old, new) in r["changes"].items():
                        changes[(line, f)] = f"L{line} {a.hostname or a.ip} {f} {old}->{new}"
                return out
            apply_in_batches(db, list(parsed.rows), _do, stats, touched, "asset", BATCH_SIZE,
                             describe=lambda it: f"line {it[0]}")
        else:
            by_asset: Dict[str, List[Dict]] = {}
            first_line: Dict[str, int] = {}
            for line, values in parsed.rows:
                a = find_asset(db, values)
                if a is None:
                    stats["unknown_assets"] += 1
                    continue
                rows = by_asset.setdefault(a.id, [])
                first_line.setdefault(a.id, line)
                if all((r.get("name", "").lower(), r.get("version")) != (values.get("name", "").lower(), values.get("version"))
                       for r in rows):
                    rows.append(values)                      # identical (name, version) rows are one package

            changed: List[str] = []

            def _do_sw(asset_id):
                a = db.get(Asset, asset_id)
                if replace_software(db, a, by_asset[asset_id], SOURCE_CSV):
                    changed.append(asset_id)
                return [("software", asset_id, len(by_asset[asset_id]))]
            apply_in_batches(db, list(by_asset), _do_sw, stats, touched, "software", BATCH_SIZE,
                             describe=lambda aid: f"line {first_line[aid]}")
            if changed:
                from scanner.inventory.matcher import run_matcher
                try:
                    m = run_matcher(bind, changed)
                    stats["sw_matched"], stats["sw_closed"] = m["matched"], m["closed"]
                except Exception:
                    logger.exception("software matcher after CSV import failed")
    stats["assets_touched"] = len(touched)
    return stats


def _record(db: Session, kind: str, filename: str, digest: str, actor: str, dry_run: bool, counts: Dict) -> None:
    db.add(AssetImport(kind=kind, filename=filename, sha256=digest, actor=actor[:300], dry_run=dry_run,
                       counts=counts))
    db.commit()


async def _read_upload(request: Request, limit: Optional[int] = None):
    from starlette.datastructures import UploadFile
    from starlette.formparsers import MultiPartException
    limit = limit or settings.asset_import_max_bytes
    try:
        form = await request.form(max_files=1, max_fields=4)
    except MultiPartException as e:
        raise HTTPException(status_code=422, detail=f"Multipart không hợp lệ: {str(e.message)[:100]}")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=422, detail="Multipart không hợp lệ")
    up = form.get("file")
    if not isinstance(up, UploadFile) or len(form.getlist("file")) != 1:
        raise HTTPException(status_code=422, detail="Cần đúng một phần multipart 'file'")
    chunks, size = [], 0
    while True:
        chunk = await up.read(1 << 20)
        if not chunk:
            break
        size += len(chunk)
        if size > limit:
            raise HTTPException(status_code=413, detail="File quá lớn")
        chunks.append(chunk)
    await up.close()
    return b"".join(chunks), _safe_filename(up.filename)


@router.post("/import")
async def import_assets(request: Request, kind: Literal["assets", "software", "cyclonedx"] = "assets",
                        dry_run: bool = True, override_locks: bool = False,
                        asset_id: Optional[str] = Query(default=None, max_length=64),
                        db: Session = Depends(get_db), _admin=Depends(require_admin)):
    """Admin only. ``dry_run=true`` (default) validates and counts; ``dry_run=false`` writes.

    Fields a user set by hand (``user_set_fields``) are kept unless ``override_locks=true``; the dry run lists the
    rows that would hit a lock or that are IP-only rows matching a named host (their user fields are never applied).

    ``kind=cyclonedx`` (with ``asset_id``) attaches the components of a CycloneDX JSON SBOM to that asset as software."""
    if kind == "cyclonedx":
        return await _import_sbom(request, db, asset_id, dry_run)
    raw, filename = await _read_upload(request)
    actor = _actor(request)
    digest = hashlib.sha256(raw).hexdigest()
    base = dict(kind=kind, filename=filename, sha256=digest, dry_run=int(dry_run), override_locks=int(override_locks))
    try:
        parsed = await run_in_threadpool(parse_csv, raw, kind)
    except ImportFileError as e:
        audit_event("assets", "asset.import", actor, "rejected", reason=str(e)[:100], **base)
        raise HTTPException(status_code=e.status, detail=str(e))
    plan = await run_in_threadpool(_plan_in_thread, db.get_bind(), parsed, override_locks)
    result = {"kind": kind, "dry_run": dry_run, **plan, "errors": [e.__dict__ for e in parsed.errors],
              "errors_total": parsed.errors_total, "warnings": list(parsed.warnings[:20])}
    if plan.get("ip_only_merges_total"):
        result["warnings"].append(f"{plan['ip_only_merges_total']} dòng chỉ có IP khớp host đã có tên: "
                                  "không áp dụng criticality/exposure/owner/tags")
    counts = {k: v for k, v in plan.items() if isinstance(v, int)}
    counts["errors_total"] = parsed.errors_total
    if not dry_run:
        stats = {"created": 0, "updated": 0, "software": 0, "unknown_assets": 0, "locked_conflicts": 0,
                 "ip_only_skipped": 0, "fields_changed": 0, "errors_total": 0, "errors": [], "changes": {}}
        try:
            await run_in_threadpool(_apply, db.get_bind(), parsed, override_locks, stats)
        except Exception as e:
            logger.exception("asset import failed after partial progress")
            _finish(db, actor, base, "error", parsed, counts, stats, error=type(e).__name__)
            raise HTTPException(status_code=500, detail="Nhập dữ liệu bị lỗi giữa chừng; một phần dòng đã được ghi "
                                                        "(xem audit/asset_imports)")
        for m in stats["errors"]:
            mt = _LINE_RE.search(m)
            result["errors"].append({"line": int(mt.group(1)) if mt else 0, "field": "-", "reason": m})
        result["errors_total"] = parsed.errors_total + stats["errors_total"]
        result["applied"] = {k: stats[k] for k in ("created", "updated", "software", "unknown_assets",
                                                   "locked_conflicts", "ip_only_skipped", "fields_changed",
                                                   "errors_total", "assets_touched") if k in stats}
        counts["applied"] = result["applied"]
        counts["errors_total"] = result["errors_total"]
        _finish(db, actor, base, "ok", parsed, counts, stats)
        return result
    _finish(db, actor, base, "ok", parsed, counts, None)
    return result


def _finish(db: Session, actor: str, base: Dict, outcome: str, parsed: ParsedCsv, counts: Dict,
            stats: Optional[Dict], error: Optional[str] = None) -> None:
    """Record the run (``asset_imports`` row) and write the audit line, also for a failed apply."""
    if stats is not None:
        counts = {**counts, "applied": {k: v for k, v in stats.items() if isinstance(v, int)}}
    try:
        _record(db, base["kind"], base["filename"], base["sha256"], actor, bool(base["dry_run"]), counts)
    except Exception:
        db.rollback()
        logger.exception("could not record asset import")
    extra = {k: v for k, v in (stats or counts).items() if isinstance(v, int) and k not in ("rows", "errors") and k not in base}
    if stats is not None and stats.get("changes"):
        shown = [stats["changes"][k] for k in sorted(stats["changes"])[:20]]
        extra["changes"] = LongValue("; ".join(shown))
    if error:
        extra["error"] = error
    audit_event("assets", "asset.import", actor, outcome, rows=parsed.row_count, errors=parsed.errors_total,
                **{k: v for k, v in base.items()}, **extra)


def _plan_in_thread(bind, parsed: ParsedCsv, override_locks: bool = False) -> Dict:
    with Session(bind=bind) as s:
        return _plan(s, parsed, override_locks)


# ── CycloneDX SBOM ───────────────────────────────────────────────────────────
MAX_SBOMS_PER_ASSET = 10          # distinct ``sbom:`` sources per asset (the same SBOM re-imported replaces itself)


def _sbom_sources(db: Session, asset_id: str) -> Dict[str, int]:
    rows = (db.query(AssetSoftware.source, func.count(AssetSoftware.id))
            .filter(AssetSoftware.asset_id == asset_id, AssetSoftware.source.like("sbom:%"))
            .group_by(AssetSoftware.source).all())
    return {src: n for src, n in rows}


def _rematch(bind, asset_id: str) -> None:
    from scanner.inventory.matcher import run_matcher
    try:
        run_matcher(bind, [asset_id])
    except Exception:
        logger.exception("software matcher after SBOM change failed")


class SbomCapReached(Exception):
    def __init__(self, n: int):
        super().__init__(n)
        self.n = n


def _apply_sbom(bind, asset_id: str, sbom) -> int:
    """Replace the rows of this SBOM's source; returns the number of rows really stored. The per-asset SBOM cap is
    checked here, inside the transaction that writes, behind a write lock on the asset row (a no-op UPDATE: a row lock
    on PostgreSQL, the database write lock on SQLite), so concurrent imports cannot both pass the check."""
    with Session(bind=bind) as s:
        s.execute(update(Asset).where(Asset.id == asset_id).values(id=Asset.id))
        a = s.get(Asset, asset_id)
        if a is None:
            raise LookupError("asset")
        others = {k for k in _sbom_sources(s, asset_id) if k != sbom.source}
        if len(others) >= MAX_SBOMS_PER_ASSET:
            s.rollback()
            raise SbomCapReached(len(others))
        replace_software(s, a, sbom.components, sbom.source)
        recompute_asset_risk(s, a)                       # software changed: keep the asset's score and factors current
        s.commit()
        _rematch(bind, asset_id)
        return s.query(func.count(AssetSoftware.id)).filter(
            AssetSoftware.asset_id == asset_id, AssetSoftware.source == sbom.source).scalar() or 0


def _is_lock_error(e: Exception) -> bool:
    m = str(e).lower()
    return "database is locked" in m or "lock timeout" in m or "deadlock" in m or "could not obtain lock" in m


def _cap_message(n: int) -> str:
    return (f"Asset đã có {n} SBOM khác nhau (tối đa {MAX_SBOMS_PER_ASSET}); "
            "xoá bớt bằng DELETE /api/assets/{id}/software?source=sbom:...")


def _sbom_reject(actor: str, base: Dict, status: int, detail: str, outcome: str = "rejected"):
    audit_event("assets", "asset.import", actor, outcome, reason=detail[:100], status=status, **base)
    raise HTTPException(status_code=status, detail=detail)


async def _import_sbom(request: Request, db: Session, asset_id: Optional[str], dry_run: bool):
    actor = _actor(request)
    base = dict(kind="cyclonedx", filename="-", sha256="-", dry_run=int(dry_run), asset_id=asset_id or "-")
    if not asset_id:
        _sbom_reject(actor, base, 422, "Cần asset_id cho kind=cyclonedx")
    if db.get(Asset, asset_id) is None:
        _sbom_reject(actor, base, 404, "Asset không tồn tại")
    try:
        raw, filename = await _read_upload(request, settings.sbom_max_bytes)
    except HTTPException as e:
        _sbom_reject(actor, base, e.status_code, str(e.detail))
    digest = hashlib.sha256(raw).hexdigest()
    base.update(filename=filename, sha256=digest)
    try:
        sbom = await run_in_threadpool(parse_cyclonedx, raw, settings.sbom_max_bytes)
    except SbomError as e:
        _sbom_reject(actor, base, e.status, str(e))
    others = {k: v for k, v in _sbom_sources(db, asset_id).items() if k != sbom.source}
    if len(others) >= MAX_SBOMS_PER_ASSET:
        _sbom_reject(actor, base, 409, _cap_message(len(others)))
    existing = _sbom_sources(db, asset_id).get(sbom.source, 0)
    storable = min(len(sbom.components), MAX_SOFTWARE_PER_ASSET)
    result = {"kind": "cyclonedx", "dry_run": dry_run, "asset_id": asset_id, "source": sbom.source,
              "replaces_rows": existing, "other_sboms": len(others),
              "spec_version": sbom.spec_version, "distro": sbom.distro, "components_seen": sbom.total_seen,
              "components": len(sbom.components), "truncated": len(sbom.components) - storable,
              "by_type": sbom.by_type, "by_ecosystem": sbom.by_ecosystem,
              "without_purl": sbom.without_purl, "purl_invalid": sbom.purl_invalid,
              "skipped_types": sbom.skipped_types, "rejected_total": sbom.rejected_total,
              "rejected": sbom.rejected}
    if result["truncated"]:
        result["warning"] = (f"Chỉ lưu {MAX_SOFTWARE_PER_ASSET} component đầu tiên của SBOM này "
                             f"(giới hạn {MAX_SOFTWARE_PER_ASSET} cho mỗi nguồn SBOM của asset)")
    counts = {k: v for k, v in result.items() if isinstance(v, int) and not isinstance(v, bool)}
    counts["asset_id"] = asset_id
    outcome = "ok"
    if not dry_run:
        try:
            result["applied"] = {"software": await run_in_threadpool(_apply_sbom, db.get_bind(), asset_id, sbom)}
        except LookupError:
            _sbom_reject(actor, base, 404, "Asset không tồn tại")
        except SbomCapReached as e:
            _sbom_reject(actor, base, 409, _cap_message(e.n))
        except OperationalError as e:
            if not _is_lock_error(e):
                logger.exception("SBOM import failed")
                _record_sbom(db, base, actor, counts)
                audit_event("assets", "asset.import", actor, "error", error=type(e).__name__, **base)
                raise HTTPException(status_code=500, detail="Nhập SBOM bị lỗi")
            _sbom_reject(actor, base, 409, "Asset đang được nhập SBOM khác; thử lại sau ít giây")
        except Exception as e:
            logger.exception("SBOM import failed")
            _record_sbom(db, base, actor, counts)
            audit_event("assets", "asset.import", actor, "error", error=type(e).__name__, **base)
            raise HTTPException(status_code=500, detail="Nhập SBOM bị lỗi")
        counts["applied"] = result["applied"]
    _record_sbom(db, base, actor, counts)
    audit_event("assets", "asset.import", actor, outcome, components=len(sbom.components), rejected=sbom.rejected_total,
                source=sbom.source, truncated=result["truncated"], **base)
    return result


def _record_sbom(db: Session, base: Dict, actor: str, counts: Dict) -> None:
    try:
        _record(db, "cyclonedx", base["filename"], base["sha256"], actor, bool(base["dry_run"]), counts)
    except Exception:
        db.rollback()
        logger.exception("could not record SBOM import")


@router.delete("/{asset_id}/software")
def delete_sbom_software(asset_id: str, request: Request,
                         source: str = Query(..., min_length=6, max_length=50, pattern=r"^sbom:[A-Za-z0-9._\-]+$"),
                         db: Session = Depends(get_db), _admin=Depends(require_admin)):
    """ADMIN: remove the software rows of one imported SBOM (``source=sbom:...``) from an asset. Only ``sbom:`` sources
    can be removed here; connector and CSV software is untouched."""
    a = db.get(Asset, asset_id)
    if a is None:
        raise HTTPException(status_code=404, detail="Asset không tồn tại")
    n = db.query(AssetSoftware).filter(AssetSoftware.asset_id == asset_id, AssetSoftware.source == source).delete()
    recompute_asset_risk(db, a)
    db.commit()
    _rematch(db.get_bind(), asset_id)                    # findings that came from the removed packages close
    audit_event("assets", "asset.software.delete", _actor(request), "ok", asset_id=asset_id, source=source, rows=n)
    return {"deleted": n, "source": source}
