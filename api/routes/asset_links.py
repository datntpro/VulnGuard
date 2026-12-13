"""Links between an asset and VulnGuard scan targets (code project, web domain, container image)."""
from typing import Literal, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from api.asset_models import Asset, AssetLink
from api.database import get_db
from api.domain_models import Domain
from api.models import Project
from api.routes.assets import _actor
from api.services.audit_log import audit_event
from scanner.assets.service import has_bad_chars
from scanner.inventory import links as L

router = APIRouter(prefix="/api/assets", tags=["asset-links"])


class LinkIn(BaseModel):
    kind: Literal["project", "domain", "image"]
    target_id: Optional[str] = Field(default=None, max_length=64)
    image_ref: Optional[str] = Field(default=None, max_length=5000)
    match_all_tags: bool = False


def _out(l: AssetLink) -> dict:
    return {"id": l.id, "kind": l.kind, "target_id": l.target_id or None, "image_ref": l.image_ref or None,
            "match_all_tags": bool(l.match_all_tags), "created_by": l.created_by, "created_at": l.created_at}


def _asset(db: Session, asset_id: str) -> Asset:
    a = db.query(Asset).filter(Asset.id == asset_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="Asset không tồn tại")
    return a


@router.get("/{asset_id}/links")
def list_links(asset_id: str, db: Session = Depends(get_db)):
    _asset(db, asset_id)
    return [_out(l) for l in db.query(AssetLink).filter(AssetLink.asset_id == asset_id).order_by(AssetLink.created_at)]


@router.post("/{asset_id}/links", status_code=201)
def add_link(asset_id: str, payload: LinkIn, request: Request, background: BackgroundTasks,
             db: Session = Depends(get_db)):
    a = _asset(db, asset_id)
    if payload.kind == "image":
        ref = (payload.image_ref or "").strip()
        if has_bad_chars(ref) or not L.valid_image_ref(ref):
            raise HTTPException(status_code=422, detail="image_ref không hợp lệ")
        link = AssetLink(asset_id=a.id, kind="image", target_id="", image_ref=L.normalize_image_ref(ref),
                         match_all_tags=payload.match_all_tags)
        if payload.match_all_tags:
            link.image_ref = L.split_image(ref)[0]
    else:
        tid = (payload.target_id or "").strip()
        model = Project if payload.kind == "project" else Domain
        if not tid or not db.query(model).filter(model.id == tid).first():
            raise HTTPException(status_code=404, detail="Đối tượng liên kết không tồn tại")
        link = AssetLink(asset_id=a.id, kind=payload.kind, target_id=tid, image_ref="")
    if db.query(func.count(AssetLink.id)).filter(AssetLink.asset_id == a.id).scalar() >= L.MAX_LINKS_PER_ASSET:
        raise HTTPException(status_code=422, detail=f"Tối đa {L.MAX_LINKS_PER_ASSET} liên kết cho mỗi asset")
    link.created_by = _actor(request)[:200]
    db.add(link)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Liên kết đã tồn tại")
    audit_event("assets", "asset.link.add", _actor(request), "ok", asset_id=a.id, kind=link.kind,
                target=link.target_id or link.image_ref)
    background.add_task(L.project_link_bg, link.id)      # after the response: a big project must not hold the request
    return _out(link)


@router.delete("/{asset_id}/links/{link_id}", status_code=204)
def remove_link(asset_id: str, link_id: str, request: Request, background: BackgroundTasks,
                db: Session = Depends(get_db)):
    link = db.query(AssetLink).filter(AssetLink.id == link_id, AssetLink.asset_id == asset_id).first()
    if not link:
        raise HTTPException(status_code=404, detail="Liên kết không tồn tại")
    info = dict(asset_id=asset_id, kind=link.kind, target=link.target_id or link.image_ref)
    L.remove_links(db, [link], defer=background.add_task)      # the link goes now, its reports close after the response
    audit_event("assets", "asset.link.remove", _actor(request), "ok", **info)
    return None


@router.get("/{asset_id}/linked-findings")
def linked_findings(asset_id: str, db: Session = Depends(get_db)):
    _asset(db, asset_id)
    return L.linked_findings(db, asset_id)
