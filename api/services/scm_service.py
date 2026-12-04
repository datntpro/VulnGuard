"""
Clone repo từ SCM rồi chạy scan (tái dùng orchestrator qua _run_scan_background),
sau đó tuỳ chọn gửi báo cáo cho owner.

Dùng cho: scan tay ("scan now") và scan theo lịch (scheduler).
"""
import asyncio
import logging
import os
import shutil
import subprocess  # nosec B404 — git clone có kiểm soát tham số
import tempfile
import time
from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from api.config import settings
from api.database import SessionLocal
from api.models import Project, Scan, ScanStatus
from api.security import decrypt_secret
from api.services.path_policy import (SCM_WORKDIR_PREFIX, legacy_scm_base, scm_workspace_base,
                                      storage_aliases)
from api.scm_models import ScmConnection, ScmRepo
from scanner.scm import providers
from scanner.scanners.base import scrubbed_env

logger = logging.getLogger(__name__)

DEFAULT_SCAN_TYPES = ["SAST", "SCA", "SECRETS", "IAC"]
# A clone directory this old at start-up was left by an interrupted run.
LEFTOVER_CLONE_AGE_S = 600


def _clone_dirs(base: str) -> list[os.DirEntry]:
    """The real (not symlinked) `vgscm_*` directories directly below `base`."""
    try:
        with os.scandir(base) as entries:
            return [e for e in entries
                    if e.name.startswith(SCM_WORKDIR_PREFIX) and e.is_dir(follow_symlinks=False)]
    except OSError:
        return []


def sweep_leftover_clones() -> int:
    """Remove old clone directories from the app storage; returns how many were removed.

    The legacy base (SCAN_WORKSPACE / system temp) may hold user data: warn only, never delete."""
    base = scm_workspace_base()
    removed, cutoff = 0, time.time() - LEFTOVER_CLONE_AGE_S
    if os.path.islink(base):
        logger.warning("[scm] %r is a symlink: leftover clones are not removed", base)
    for e in ([] if os.path.islink(base) else _clone_dirs(base)):
        try:
            if e.stat(follow_symlinks=False).st_mtime > cutoff:
                continue
        except OSError:
            continue
        shutil.rmtree(e.path, ignore_errors=True)
        if os.path.lexists(e.path):
            logger.warning("[scm] could not remove leftover clone directory %r", e.path)
        else:
            removed += 1
    if removed:
        logger.info("[scm] removed %d leftover clone directories", removed)
    legacy = legacy_scm_base()
    if os.path.realpath(legacy) != os.path.realpath(base):
        for e in _clone_dirs(legacy):
            logger.warning("[scm] leftover clone directory, remove it manually: %r", e.path)
    return removed


def startup_path_checks() -> None:
    """Start-up: warn when a scan root exposes the app storage, then sweep leftover clones.
    Neither stops the app: path scans refuse the aliases."""
    try:
        for alias in storage_aliases():
            logger.warning("[path-policy] %r is the app storage (STORAGE_DIR) under another path; "
                           "scanning it or its parents is refused", alias)
    except Exception as e:
        logger.warning("[path-policy] storage alias check failed (%s)", type(e).__name__)
    try:
        sweep_leftover_clones()
    except Exception as e:
        logger.warning("[scm] leftover clone sweep failed (%s)", type(e).__name__)


def _check_repo_size(dest: str) -> None:
    """Bounded walk (no symlink following): reject a clone over the configured size or file count."""
    max_bytes = int(settings.scm_max_repo_mb) * 1024 * 1024
    max_files = int(settings.scm_max_repo_files)
    total = count = 0
    for dirpath, dirnames, filenames in os.walk(dest, followlinks=False):
        for name in filenames:
            count += 1
            if count > max_files:
                raise RuntimeError("Repository exceeds size limit")
            try:
                total += os.lstat(os.path.join(dirpath, name)).st_size
            except OSError:
                continue
            if total > max_bytes:
                raise RuntimeError("Repository exceeds size limit")
        count += len(dirnames)


def _clone(conn: ScmConnection, repo: ScmRepo, dest: str) -> None:
    """git clone shallow nhánh mặc định. Token được redact trong mọi log/lỗi."""
    providers.check_base_url(conn.base_url)   # L-1: kiểm tra lại lúc dùng (thu hẹp DNS rebinding)
    token = decrypt_secret(conn.token_enc) or ""
    url = providers.clone_url(conn.provider.value, conn.base_url, token, repo.repo_full_name)
    branch = (repo.default_branch or "main").strip()
    # C2: không theo redirect (SSRF qua 30x từ host SCM), chỉ cho giao thức https (http khi SCM_ALLOW_HTTP)
    hard = ["git", "-c", "http.followRedirects=false", "-c", "protocol.allow=never",
            "-c", "protocol.https.allow=always", "-c", "core.symlinks=false"]
    if settings.scm_allow_http:
        hard += ["-c", "protocol.http.allow=always"]
    cmd = hard + ["clone", "--depth", "1", "--single-branch", "--branch", branch, url, dest]
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=600, env=scrubbed_env())  # nosec B603
    except subprocess.CalledProcessError as e:
        # thử lại không chỉ định branch (repo có thể dùng master/khác)
        err = providers.redact((e.stderr or e.stdout or ""), token)
        logger.warning(f"[scm] clone branch '{branch}' lỗi, thử nhánh mặc định: {err[-200:]}")
        cmd2 = hard + ["clone", "--depth", "1", url, dest]
        try:
            subprocess.run(cmd2, check=True, capture_output=True, text=True, timeout=600, env=scrubbed_env())  # nosec B603
        except subprocess.CalledProcessError as e2:
            raise RuntimeError("Clone thất bại: " + providers.redact((e2.stderr or e2.stdout or "")[-300:], token))
    try:
        _check_repo_size(dest)
    except RuntimeError:
        shutil.rmtree(dest, ignore_errors=True)
        raise


def _ensure_project(db: Session, repo: ScmRepo) -> Project:
    if repo.project_id:
        p = db.query(Project).filter(Project.id == repo.project_id).first()
        if p:
            return p
    p = Project(name=repo.repo_full_name)
    db.add(p)
    db.commit()
    db.refresh(p)
    repo.project_id = p.id
    db.commit()
    return p


async def run_repo_scan(repo_id: str, email_report: bool = False,
                        schedule_id: Optional[str] = None, user_id: Optional[str] = None) -> Optional[str]:
    """Pipeline đầy đủ: clone → tạo scan → chạy → (tuỳ chọn) gửi report. Trả scan_id."""
    from api.config import settings as _settings
    from api.routes.scans import _run_scan_background

    db = SessionLocal()
    workdir = None
    try:
        repo = db.query(ScmRepo).filter(ScmRepo.id == repo_id).first()
        if not repo:
            return None
        conn = db.query(ScmConnection).filter(ScmConnection.id == repo.connection_id).first()
        if not conn:
            raise RuntimeError("Kết nối SCM không tồn tại")

        project = _ensure_project(db, repo)

        # Clone vào workspace tạm (trong storage của app, ngoài mọi cây path-scan được chọn)
        base_ws = scm_workspace_base()
        os.makedirs(base_ws, mode=0o700, exist_ok=True)
        workdir = tempfile.mkdtemp(prefix=SCM_WORKDIR_PREFIX, dir=base_ws)
        clone_dest = os.path.join(workdir, "repo")
        await asyncio.to_thread(_clone, conn, repo, clone_dest)

        scan_types = list(repo.scan_types or []) or DEFAULT_SCAN_TYPES

        # Tạo scan (rolling, giữ lịch sử tối đa max_scans_per_project)
        scans = db.query(Scan).filter(Scan.project_id == project.id).order_by(Scan.scan_number).all()
        if len(scans) >= _settings.max_scans_per_project:
            db.delete(scans[0]); db.commit()
            scans = scans[1:]
        next_number = (scans[-1].scan_number + 1) if scans else 1
        # [AI PR-3] credential AI: người bấm "scan now" → job của họ (ghim default); lịch/hệ thống → policy lịch
        from api.scm_models import ScanSchedule as _Sch
        from api.services.llm_resolver import pin_for_user, schedule_pin
        pin, sp, so = None, None, None
        if user_id:
            pin = pin_for_user(user_id)
        else:
            sch = db.query(_Sch).filter(_Sch.id == schedule_id).first() if schedule_id else None
            sp, so, pin = schedule_pin(getattr(sch, "created_by_user_id", None), getattr(sch, "ai_credential_policy", None),
                                     getattr(sch, "ai_owner_consent", True))
        scan = Scan(project_id=project.id, scan_number=next_number, scan_path=clone_dest,
                    scan_types=scan_types, status=ScanStatus.PENDING, triggered_by_user_id=user_id,
                    ai_credential_id=pin, ai_sched_policy=sp, ai_sched_owner_id=so)
        db.add(scan); db.commit(); db.refresh(scan)
        scan_id = scan.id

        # Chạy scan (đồng bộ trong task này)
        await _run_scan_background(scan_id, clone_dest, scan_types, repo.run_ai)

        # Gửi report
        if email_report and repo.owner_email:
            try:
                from api.services.mailer import send_scan_report
                await asyncio.to_thread(send_scan_report, db, scan_id, repo.owner_email, project.name)  # PDF render blocks
            except Exception as e:
                logger.warning(f"[scm] gửi report lỗi: {e}")

        if schedule_id:
            _mark_schedule(db, schedule_id, "OK", None)
        return scan_id
    except Exception as e:
        logger.exception("[scm] run_repo_scan lỗi")
        if schedule_id:
            _mark_schedule(db, schedule_id, "ERROR", str(e)[:1000])
        return None
    finally:
        db.close()
        if workdir and os.path.isdir(workdir):
            shutil.rmtree(workdir, ignore_errors=True)


def _mark_schedule(db: Session, schedule_id: str, status: str, error: Optional[str]):
    from api.scm_models import ScanSchedule
    sch = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    if sch:
        sch.last_run_at = datetime.utcnow()
        sch.last_status = status
        sch.last_error = error
        sch.next_run_at = sch.compute_next()
        db.commit()
