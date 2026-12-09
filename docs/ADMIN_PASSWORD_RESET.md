# 🔑 VulnGuard — Đổi / khôi phục mật khẩu ADMIN

> English version below — [Reset the ADMIN password](#-vulnguard--reset-the-admin-password).

Khi ADMIN **quên mật khẩu** và không còn ADMIN nào khác đăng nhập được, dùng lệnh
CLI này ngay trên máy chủ để đặt lại mật khẩu — không phải sửa database bằng tay.

## Cách dùng

Chạy tại thư mục gốc dự án (cùng virtualenv như khi chạy app):

```bash
python -m scripts.reset_admin_password --email admin@vulnguard.local
```

Lệnh sẽ hỏi mật khẩu mới **2 lần** (nhập ẩn). Khi thành công:

```
✅ Đã đặt lại mật khẩu cho ADMIN admin@vulnguard.local. Mọi phiên/token cũ đã bị thu hồi.
```

Sau đó đăng nhập lại bằng mật khẩu mới ở trang `/login`.

## Hành vi

- Mật khẩu mới phải đạt **chính sách mật khẩu** (giống Web UI / `/setup`): 10–200 ký
  tự, có ít nhất 3 trong 4 loại (chữ thường, chữ hoa, số, ký tự đặc biệt), không
  chứa phần tên của email, không lặp một ký tự.
- Băm bằng `scrypt` (tái dùng `api.security.hash_password`) — cùng định dạng như login.
- Xoá cờ `must_change_password` (admin tự đặt mật khẩu ngay tại console).
- Tăng `token_version` → **thu hồi mọi phiên và token cũ** (web + CLI/CI) của tài khoản đó.
- **Fail-closed**: email không tồn tại, hoặc tài khoản không phải role `ADMIN` → báo
  lỗi và **không đổi gì**. Mật khẩu yếu hoặc 2 lần nhập không khớp cũng không chạm DB.

## Lưu ý bảo mật

- Mật khẩu **chỉ nhập qua getpass**, không nhận qua tham số dòng lệnh hay biến môi
  trường — tránh lộ qua `ps`, lịch sử shell hay log.
- Lệnh chạy **trực tiếp trên máy chủ**: ai chạy được lệnh này cũng có quyền trên
  database. Chỉ dùng khi có quyền truy cập máy chủ (SSH / console).
- Lệnh đọc cấu hình DB hiện có (`DATABASE_URL`, mặc định
  `sqlite:///storage/db/vulnguard.db`). Chạy với **đúng user và biến môi trường**
  như khi chạy app, nếu không sẽ đổi nhầm một DB khác.
- Lệnh này **chỉ** đặt lại mật khẩu cho tài khoản `ADMIN`. Để admin đặt lại mật khẩu
  cho user thường, dùng trang **Settings → Người dùng** trong Web UI.

---

# 🔑 VulnGuard — Reset the ADMIN password

When an ADMIN **forgets their password** and no other ADMIN can log in, use this
server-side CLI to reset it — no manual database editing required.

## Usage

Run it from the project root (same virtualenv you run the app with):

```bash
python -m scripts.reset_admin_password --email admin@vulnguard.local
```

It prompts for the new password **twice** (hidden input). On success:

```
✅ Đã đặt lại mật khẩu cho ADMIN admin@vulnguard.local. Mọi phiên/token cũ đã bị thu hồi.
```

Then log in with the new password at `/login`.

## Behaviour

- The new password must meet the **password policy** (same as the Web UI / `/setup`):
  10–200 characters, at least 3 of 4 classes (lower, upper, digit, special), must not
  contain the email local part, and must not be a single repeated character.
- Hashed with `scrypt` (reuses `api.security.hash_password`) — same format as login.
- Clears the `must_change_password` flag (the admin sets the password at the console).
- Bumps `token_version`, which **revokes every existing session and token** (web + CLI/CI)
  for that account.
- **Fail-closed**: an unknown email, or an account that is not an `ADMIN`, is rejected
  and **nothing changes**. A weak password or a confirmation mismatch never touches the DB.

## Security notes

- The password is **only read via getpass**, never from a command-line argument or an
  environment variable — so it is not exposed through `ps`, shell history or logs.
- The command runs **directly on the server**: anyone who can run it already has
  database access. Use it only with server (SSH / console) access.
- It reads the existing DB configuration (`DATABASE_URL`, default
  `sqlite:///storage/db/vulnguard.db`). Run it as the **same user with the same
  environment** as the app, or you may reset a different database by mistake.
- This command **only** resets an `ADMIN` account. To let an admin reset a regular
  user's password, use **Settings → Users** in the Web UI.
