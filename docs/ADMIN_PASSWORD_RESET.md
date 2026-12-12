# 🔑 VulnGuard — Đổi / khôi phục mật khẩu ADMIN

> English version below — [Reset the ADMIN password](#-vulnguard--reset-the-admin-password).

Khi ADMIN **quên mật khẩu** và không còn ADMIN nào khác đăng nhập được, dùng lệnh
CLI này ngay trên máy chủ để đặt lại mật khẩu — không phải sửa database bằng tay.

## Cách dùng

Chạy tại thư mục gốc dự án (cùng virtualenv như khi chạy app):

```bash
python -m scripts.reset_admin_password --email admin@vulnguard.local
```

**Docker:** chạy trong container API, **bắt buộc có `-it`** (cần TTY để nhập ẩn):

```bash
docker exec -it vulnguard-api python -m scripts.reset_admin_password --email admin@vulnguard.local
```

Lệnh in đường dẫn DB đang dùng trước khi hỏi mật khẩu. Lệnh sẽ hỏi mật khẩu mới **2 lần** (nhập ẩn). Khi thành công:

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
- Chọn DB: dùng `DATABASE_URL` nếu đã đặt trong môi trường; nếu không, cài đặt native
  dùng `<thư mục dự án>/storage/db/vulnguard.db` (giống `run.sh`), còn trong Docker dùng
  `/app/storage/db/vulnguard.db`. Lưu ý `run.sh` chỉ export `DATABASE_URL` cho tiến trình
  của nó, không ghi vào `.env`. Kiểm tra dòng `Database: ...` trước khi nhập mật khẩu;
  nếu app dùng DB khác, tự đặt `DATABASE_URL` cho đúng.
- **Cần TTY**: không có TTY (pipe, CI, `docker exec` thiếu `-t`) lệnh từ chối chạy.
  Tự động hoá: `--password-stdin` đọc đúng 1 dòng từ stdin — **rủi ro**: mật khẩu dễ lộ qua
  shell history/process list, chỉ dùng với nguồn an toàn (file quyền 600, secret manager).
- Tài khoản bị **vô hiệu hoá** bị từ chối; thêm `--reactivate` để vừa đặt mật khẩu vừa
  kích hoạt lại. Mật khẩu mới **không được trùng** mật khẩu hiện tại.
- Mỗi lần chạy ghi một audit event `vulnguard.audit.admin` (`admin_password_reset via=cli
  target=<email che> os_user=<user hệ điều hành> outcome=<kết quả>`), không chứa mật khẩu/hash.
- Bộ đếm khoá đăng nhập nằm trong **bộ nhớ** của API nên CLI không xoá được: nếu admin đã
  bị khoá do đăng nhập sai, đợi 15 phút hoặc restart API.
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

**Docker:** run it inside the API container; **`-it` is required** (a TTY is needed for hidden input):

```bash
docker exec -it vulnguard-api python -m scripts.reset_admin_password --email admin@vulnguard.local
```

It prints the database in use before prompting. It prompts for the new password **twice** (hidden input). On success:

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
- DB selection: uses `DATABASE_URL` if set in the environment; otherwise native installs
  use `<project root>/storage/db/vulnguard.db` (same as `run.sh`) and Docker uses
  `/app/storage/db/vulnguard.db`. Note `run.sh` exports `DATABASE_URL` only for its own
  process, not via `.env`. Check the `Database: ...` line before typing the password; if
  the app uses another DB, set `DATABASE_URL` accordingly.
- **A TTY is required**: without one (pipe, CI, `docker exec` missing `-t`) the command
  refuses to run. For automation, `--password-stdin` reads exactly one line from stdin —
  **risk**: the password can leak via shell history/process lists; use only with a safe
  source (mode-600 file, secret manager).
- **Disabled** accounts are rejected; add `--reactivate` to set the password and
  re-enable the account. The new password must **differ** from the current one.
- Every run writes an audit event on `vulnguard.audit.admin` (`admin_password_reset via=cli
  target=<masked email> os_user=<OS user> outcome=<result>`) without any password/hash.
- The login lockout counter lives in the API process **memory**, so the CLI cannot clear
  it: if the admin was locked out by failed logins, wait 15 minutes or restart the API.
- This command **only** resets an `ADMIN` account. To let an admin reset a regular
  user's password, use **Settings → Users** in the Web UI.
