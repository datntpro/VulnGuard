"""
Đặt lại mật khẩu cho một tài khoản ADMIN ngay trên máy chủ (self-service khi quên
mật khẩu, không phải sửa DB tay).

Dùng:
    python -m scripts.reset_admin_password --email admin@vulnguard.local

- Mật khẩu mới nhập qua getpass (nhập 2 lần để xác nhận), KHÔNG nhận qua argv/biến
  môi trường để không lộ qua `ps`, history hay log.
- Kiểm chính sách mật khẩu bằng `validate_password_strength` (giống Web UI / /setup).
- Fail-closed: email không tồn tại hoặc không phải role ADMIN → báo lỗi, KHÔNG đổi gì.
- Tái sử dụng `hash_password` (scrypt) — không tự hash kiểu khác.
- Xoá cờ `must_change_password` (admin tự đặt mật khẩu ngay tại console) và tăng
  `token_version` để thu hồi mọi phiên/token cũ (giống /api/auth/change-password).
- DATABASE_URL: nếu chưa đặt và không chạy trong Docker, mặc định trỏ tới
  <thư mục dự án>/storage/db/vulnguard.db (giống run.sh). Trong Docker dùng mặc định
  của api.config (/app/storage/db/vulnguard.db). Đường dẫn DB được in ra trước khi hỏi.
- Từ chối đọc mật khẩu khi stdin không phải TTY, trừ khi truyền --password-stdin.
- Từ chối tài khoản bị vô hiệu hoá (trừ khi có --reactivate), từ chối dùng lại mật khẩu cũ.
- Ghi audit event (không chứa mật khẩu/hash) cho mọi kết quả.
"""
import argparse
import getpass
import logging
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _in_docker() -> bool:
    return os.path.exists("/.dockerenv") or os.environ.get("VULNGUARD_IN_DOCKER") == "1"


# Phải đặt TRƯỚC khi import api.* (settings đọc env lúc import).
if not os.environ.get("DATABASE_URL") and not _in_docker():
    os.environ["DATABASE_URL"] = f"sqlite:///{ROOT}/storage/db/vulnguard.db"

import api.main  # noqa: E402,F401  — import để tạo bảng (giống bootstrap_admin)
from sqlalchemy.exc import SQLAlchemyError  # noqa: E402
from api.auth_models import User, UserRole  # noqa: E402
from api.config import settings  # noqa: E402
from api.database import SessionLocal, engine  # noqa: E402
from api.security import hash_password, validate_password_strength, verify_password  # noqa: E402

audit = logging.getLogger("vulnguard.audit.admin")


def _audit(target: str, outcome: str) -> None:
    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001
        user = "unknown"
    audit.info("admin_password_reset via=cli target=%s os_user=%s outcome=%s", target, user, outcome)


def _mask_email(email: str) -> str:
    local, _, domain = (email or "").partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"


def _safe_db_url(url: str) -> str:
    """Che credentials (user:pass@) trong URL DB trước khi in."""
    import re
    return re.sub(r"://[^/@]*@", "://***@", url)


class ResetError(Exception):
    """Lỗi nghiệp vụ — in thông báo rồi thoát mã 1, không để lộ traceback."""


def reset_admin_password(email: str, new_password: str, reactivate: bool = False) -> str:
    """Đặt lại mật khẩu cho ADMIN. Trả về email đã chuẩn hoá khi thành công.

    Raise ResetError (không đổi gì) nếu email trống, không tồn tại, không phải ADMIN,
    bị vô hiệu hoá (khi không có reactivate) hoặc mật khẩu mới trùng mật khẩu cũ.
    Raise ValueError nếu mật khẩu không đạt chính sách.
    Mọi kết quả đều ghi một audit event (không chứa mật khẩu/hash).
    """
    email = (email or "").strip().lower()
    if not email:
        raise ResetError("Thiếu email.")
    target = _mask_email(email)
    # Kiểm chính sách TRƯỚC khi mở transaction — mật khẩu yếu thì không chạm DB.
    try:
        validate_password_strength(new_password, email)
    except ValueError:
        _audit(target, "weak_policy")
        raise

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        if user is None:
            _audit(target, "not_found")
            raise ResetError(f"Không tìm thấy tài khoản với email: {email}")
        if user.role != UserRole.ADMIN:
            _audit(target, "not_admin")
            raise ResetError(
                f"Tài khoản {email} có vai trò {user.role.value}, không phải ADMIN — từ chối đặt lại."
            )
        if not user.is_active and not reactivate:
            _audit(target, "disabled")
            raise ResetError(
                f"Tài khoản {email} đang bị vô hiệu hoá — từ chối đặt lại "
                "(dùng --reactivate nếu muốn kích hoạt lại)."
            )
        if verify_password(new_password, user.password_hash):
            _audit(target, "same_password")
            raise ResetError("Mật khẩu mới phải khác mật khẩu hiện tại.")
        user.password_hash = hash_password(new_password)
        user.must_change_password = False
        if reactivate:
            user.is_active = True
        user.token_version = (user.token_version or 0) + 1  # thu hồi phiên/token cũ
        db.commit()
        _audit(target, "ok_reactivated" if reactivate else "ok")
        return email
    finally:
        db.close()


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(
        prog="python -m scripts.reset_admin_password",
        description="Đặt lại mật khẩu cho một tài khoản ADMIN của VulnGuard.",
    )
    ap.add_argument("--email", required=True, help="Email của tài khoản ADMIN cần đặt lại.")
    ap.add_argument("--reactivate", action="store_true",
                    help="Kích hoạt lại tài khoản nếu đang bị vô hiệu hoá.")
    ap.add_argument("--password-stdin", action="store_true",
                    help="Đọc mật khẩu từ stdin (1 dòng, không cần TTY). CẢNH BÁO: dễ lộ qua "
                         "shell history/process list nếu dùng không cẩn thận.")
    args = ap.parse_args(argv)

    from api.services.pdf_export import configure_audit_logging
    configure_audit_logging()  # uvicorn không cấu hình root → bật INFO cho vulnguard.audit.*

    # Không để SQLAlchemy echo (dev mode) in câu UPDATE kèm hash ra stdout.
    engine.echo = False
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)

    if not args.password_stdin and not sys.stdin.isatty():
        print("❌ Cần TTY để nhập mật khẩu (Docker: dùng `docker exec -it`). "
              "Hoặc dùng --password-stdin (xem rủi ro trong docs).")
        sys.exit(1)

    print(f"Database: {_safe_db_url(settings.database_url)}")

    try:
        if args.password_stdin:
            pw = sys.stdin.readline().rstrip("\r\n")
            confirm = pw
        else:
            pw = getpass.getpass("Mật khẩu mới: ")
            confirm = getpass.getpass("Nhập lại mật khẩu mới: ")
    except (EOFError, KeyboardInterrupt):
        print("\n❌ Đã huỷ.")
        sys.exit(1)

    if pw != confirm:
        _audit(_mask_email(args.email.strip().lower()), "mismatch")
        print("❌ Hai lần nhập không khớp — không đổi gì.")
        sys.exit(1)

    try:
        email = reset_admin_password(args.email, pw, reactivate=args.reactivate)
    except ValueError as e:  # chính sách mật khẩu
        print(f"❌ Mật khẩu không đạt chính sách: {e}")
        sys.exit(1)
    except ResetError as e:
        print(f"❌ {e}")
        sys.exit(1)
    except SQLAlchemyError as e:
        # Không in e (có thể chứa tham số/hash) và không in traceback.
        _audit(_mask_email(args.email.strip().lower()), "db_error")
        print(f"❌ Lỗi database ({type(e).__name__}) tại {_safe_db_url(settings.database_url)}. "
              "Kiểm tra DATABASE_URL / quyền ghi.")
        sys.exit(1)

    print(f"✅ Đã đặt lại mật khẩu cho ADMIN {email}. Mọi phiên/token cũ đã bị thu hồi.")
    print("ℹ️  Bộ đếm khoá đăng nhập nằm trong bộ nhớ API: nếu tài khoản đang bị khoá, "
          "đợi 15 phút hoặc restart API.")


if __name__ == "__main__":
    main()
