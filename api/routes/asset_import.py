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
from sqlalchemy.orm import Session

from api.asset_models import Asset, AssetImport, AssetType, Criticality, Exposure
from api.config import settings
from api.database import get_db
from api.routes.assets import _Owner, _Tag, _actor, _asset_out, _no_control_chars
from api.routes.auth import require_admin
from api.services.audit_log import audit_event
from scanner.assets.service import (
    MAX_HOSTNAME_LEN, SOURCE_CSV, SOURCE_MANUAL, TAGS_MAX, find_asset, has_identity, norm_ip, norm_mac,
    recompute_asset_risk, replace_software, upsert_user_asset,
)
from scanner.inventory.batching import BATCH_SIZE, apply_in_batches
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
def create_asset(payload: AssetCreate, request: Request, merge: bool = False, db: Session = Depends(get_db)):
    norm = payload.model_dump(exclude_none=True)
    norm = {k: (v.value if hasattr(v, "value") else v) for k, v in norm.items() if v not in ("", [])}
    if not has_identity(norm):
        raise HTTPException(status_code=422, detail="Cần ít nhất một hostname, ip hoặc mac hợp lệ")
    existing = find_asset(db, norm)
    if existing and not merge:
        return JSONResponse(status_code=409, content={
            "detail": "Asset đã tồn tại (thêm ?merge=true để gộp vào asset đó)", "existing_id": existing.id})
    a = upsert_user_asset(db, norm, SOURCE_MANUAL)
    recompute_asset_risk(db, a)
    db.commit()
    audit_event("assets", "asset.create", _actor(request), "ok", asset_id=a.id, hostname=a.hostname, ip=a.ip,
                merged=int(bool(existing)), fields=",".join(sorted(norm)) or "-")
    return JSONResponse(status_code=201, content=_json(_asset_out(a, detail=True)))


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


def _plan(db: Session, parsed: ParsedCsv) -> Dict:
    """Counts only; nothing is written."""
    create = update = missing = 0
    seen = set()
    for _line, values in parsed.rows:
        existing = find_asset(db, values)
        key = existing.id if existing else _identity_key(values)
        if parsed.kind == "software":
            if existing is None:
                missing += 1
            continue
        if existing is None and key not in seen:
            create += 1
        else:
            update += 1
        seen.add(key)
    out = {"rows": parsed.row_count, "valid_rows": len(parsed.rows)}
    if parsed.kind == "assets":
        out.update(would_create=create, would_update=update)
    else:
        out.update(would_update=len({find_asset(db, v).id for _l, v in parsed.rows if find_asset(db, v)}),
                   unknown_assets=missing)
    return out


def _apply(bind, parsed: ParsedCsv, actor: str) -> Dict:
    """Write in batches of 200 with its own session (runs in a worker thread)."""
    stats = {"created": 0, "updated": 0, "software": 0, "unknown_assets": 0, "errors_total": 0, "errors": []}
    touched: set = set()
    with Session(bind=bind) as db:
        if parsed.kind == "assets":
            def _do(item):
                _line, values = item
                existed = find_asset(db, values) is not None
                a = upsert_user_asset(db, values, SOURCE_CSV)
                recompute_asset_risk(db, a)
                return [("updated" if existed else "created", a.id, 1)]
            apply_in_batches(db, list(parsed.rows), _do, stats, touched, "asset", BATCH_SIZE)
        else:
            by_asset: Dict[str, List[Dict]] = {}
            order: List[str] = []
            for _line, values in parsed.rows:
                a = find_asset(db, values)
                if a is None:
                    stats["unknown_assets"] += 1
                    continue
                if a.id not in by_asset:
                    by_asset[a.id] = []
                    order.append(a.id)
                by_asset[a.id].append(values)

            def _do_sw(asset_id):
                a = db.get(Asset, asset_id)
                replace_software(db, a, by_asset[asset_id], SOURCE_CSV)
                return [("software", asset_id, len(by_asset[asset_id]))]
            apply_in_batches(db, order, _do_sw, stats, touched, "software", BATCH_SIZE)
    stats["assets_touched"] = len(touched)
    return stats


def _record(db: Session, kind: str, filename: str, digest: str, actor: str, dry_run: bool, counts: Dict) -> None:
    db.add(AssetImport(kind=kind, filename=filename, sha256=digest, actor=actor[:300], dry_run=dry_run,
                       counts=counts))
    db.commit()


async def _read_upload(request: Request):
    from starlette.datastructures import UploadFile
    from starlette.formparsers import MultiPartException
    limit = settings.asset_import_max_bytes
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
async def import_assets(request: Request, kind: Literal["assets", "software"] = "assets",
                        dry_run: bool = True, db: Session = Depends(get_db), _admin=Depends(require_admin)):
    """Admin only. ``dry_run=true`` (default) validates and counts; ``dry_run=false`` writes."""
    raw, filename = await _read_upload(request)
    actor = _actor(request)
    digest = hashlib.sha256(raw).hexdigest()
    try:
        parsed = await run_in_threadpool(parse_csv, raw, kind)
    except ImportFileError as e:
        audit_event("assets", "asset.import", actor, "rejected", kind=kind, filename=filename, sha256=digest,
                    dry_run=int(dry_run), reason=str(e)[:100])
        raise HTTPException(status_code=e.status, detail=str(e))
    plan = await run_in_threadpool(_plan_in_thread, db.get_bind(), parsed)
    result = {"kind": kind, "dry_run": dry_run, **plan, "errors": [e.__dict__ for e in parsed.errors],
              "errors_total": parsed.errors_total, "warnings": parsed.warnings[:20]}
    counts = {k: v for k, v in plan.items()}
    counts["errors_total"] = parsed.errors_total
    if not dry_run:
        applied = await run_in_threadpool(_apply, db.get_bind(), parsed, actor)
        result["applied"] = {k: applied[k] for k in ("created", "updated", "software", "unknown_assets",
                                                    "errors_total", "assets_touched")}
        result["errors"] += [{"line": 0, "field": "-", "reason": m} for m in applied["errors"]]
        counts["applied"] = result["applied"]
    _record(db, kind, filename, digest, actor, dry_run, counts)
    extra = {k: v for k, v in (result.get("applied") or plan).items() if isinstance(v, int) and k != "rows"}
    audit_event("assets", "asset.import", actor, "ok", kind=kind, filename=filename, sha256=digest,
                dry_run=int(dry_run), rows=parsed.row_count, errors=parsed.errors_total, **extra)
    return result


def _plan_in_thread(bind, parsed: ParsedCsv) -> Dict:
    with Session(bind=bind) as s:
        return _plan(s, parsed)
