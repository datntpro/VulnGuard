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
- Tôn trọng cấu hình hiện có: DATABASE_URL (mặc định sqlite:///storage/db/vulnguard.db),
  AI_CONFIG_FILE, SCANNER_CONFIG_FILE... đều đọc qua api.config.settings.
"""
import argparse
import getpass
import sys

import api.main  # noqa: F401  — import để tạo bảng (giống bootstrap_admin)
from api.auth_models import User, UserRole
from api.database import SessionLocal
from api.security import hash_password, validate_password_strength


class ResetError(Exception):
    """Lỗi nghiệp vụ — in thông báo rồi thoát mã 1, không để lộ traceback."""


def reset_admin_password(email: str, new_password: str) -> str:
    """Đặt lại mật khẩu cho ADMIN. Trả về email đã chuẩn hoá khi thành công.

    Raise ResetError (không đổi gì) nếu email trống, không tồn tại, hoặc không phải ADMIN.
    Raise ValueError nếu mật khẩu không đạt chính sách.
    """
    email = (email or "").strip().lower()
    if not email:
        raise ResetError("Thiếu email.")
    # Kiểm chính sách TRƯỚC khi mở transaction — mật khẩu yếu thì không chạm DB.
    validate_password_strength(new_password, email)

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        if user is None:
            raise ResetError(f"Không tìm thấy tài khoản với email: {email}")
        if user.role != UserRole.ADMIN:
            raise ResetError(
                f"Tài khoản {email} có vai trò {user.role.value}, không phải ADMIN — từ chối đặt lại."
            )
        user.password_hash = hash_password(new_password)
        user.must_change_password = False
        user.token_version = (user.token_version or 0) + 1  # thu hồi phiên/token cũ
        db.commit()
        return email
    finally:
        db.close()


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(
        prog="python -m scripts.reset_admin_password",
        description="Đặt lại mật khẩu cho một tài khoản ADMIN của VulnGuard.",
    )
    ap.add_argument("--email", required=True, help="Email của tài khoản ADMIN cần đặt lại.")
    args = ap.parse_args(argv)

    try:
        pw = getpass.getpass("Mật khẩu mới: ")
        confirm = getpass.getpass("Nhập lại mật khẩu mới: ")
    except (EOFError, KeyboardInterrupt):
        print("\n❌ Đã huỷ.")
        sys.exit(1)

    if pw != confirm:
        print("❌ Hai lần nhập không khớp — không đổi gì.")
        sys.exit(1)

    try:
        email = reset_admin_password(args.email, pw)
    except ValueError as e:  # chính sách mật khẩu
        print(f"❌ Mật khẩu không đạt chính sách: {e}")
        sys.exit(1)
    except ResetError as e:
        print(f"❌ {e}")
        sys.exit(1)

    print(f"✅ Đã đặt lại mật khẩu cho ADMIN {email}. Mọi phiên/token cũ đã bị thu hồi.")


if __name__ == "__main__":
    main()
