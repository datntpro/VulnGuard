# Cài đặt

VulnGuard có 4 cách chạy. Tất cả đều dùng chung mã trong `api/`, `scanner/`, `web/`.

| Cách | Lệnh | Thư mục venv | Bind mặc định |
|---|---|---|---|
| Installer đa nền tảng (Native) | `bash setup.sh` / `python3 scripts/setup.py` | `.venv/` | xem lưu ý bên dưới |
| Chạy lại bản Native | `bash run.sh` (Windows: `.\run.ps1`) | `.venv/` | `127.0.0.1` |
| Docker Compose | `bash setup.sh --docker` hoặc `docker compose up -d --build` | trong image | `127.0.0.1` (publish chỉ trên loopback; mở LAN bằng `VULNGUARD_BIND=0.0.0.0`) |
| systemd (Oracle Linux / RHEL / Debian / Ubuntu) | `sudo bash install/install.sh` | `venv/` | `127.0.0.1` (theo `install/vulnguard.service.template`) |
| Demo có dữ liệu mẫu | `bash run_demo.sh` | `.venv-demo/` | `127.0.0.1` (`VULNGUARD_BIND` để đổi) |

## Yêu cầu

- Python **3.11+** cho Native (`setup.sh` và `setup.ps1` kiểm tra có `python3`/`python`). Docker image dùng `python:3.11-slim`.
- Hoặc Docker + Docker Compose.
- Công cụ quét chỉ cần khi quét thật. Chỉ dùng UI / Document Review thì có thể bỏ qua.
- Windows: `semgrep` không chạy native, installer khuyên dùng Docker/WSL cho SAST Semgrep.
- macOS: nên có Homebrew để installer cài CLI tool.
- Ollama (tuỳ chọn) cho AI local, mặc định model `llama3.2`.

## 1. Native bằng installer đa nền tảng (khuyên dùng)

```bash
git clone https://github.com/datntpro/VulnGuard.git
cd VulnGuard
bash setup.sh --mode native --tools sast,sca,secrets,iac,web --no-run
bash run.sh
```

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1 --mode native --tools sast,sca,secrets --no-run
.\run.ps1
```

### Cờ của `scripts/setup.py`

| Cờ | Ý nghĩa |
|---|---|
| `--mode docker\|native` | Chọn cách chạy. Chế độ tương tác mặc định là Docker nếu bấm Enter |
| `--docker` | Như `--mode docker` |
| `--tools <nhóm>` | Danh sách nhóm, cách nhau bởi dấu phẩy hoặc dấu cách. `all` = `sast sca secrets iac container web pentest` (không gồm `ai`, `sonar`). `none` = không cài tool |
| `--no-run` | Cài xong không chạy server |
| `--check` | Chỉ in trạng thái các tool |
| `--admin-email <email>` | Email ADMIN đầu tiên (mặc định `admin@vulnguard.local`) |
| `--skip-admin` | Không tạo ADMIN |

### Nhóm công cụ

| Nhóm | Cài gì | Cách cài |
|---|---|---|
| `sast` | semgrep (trừ Windows), bandit | `pip --require-hashes`, venv riêng trong `.venv/tools/` |
| `sca` | pip-audit, trivy | pip-audit như trên; trivy qua trình quản lý gói, nếu không được thì release 0.76.2 kiểm `sha256` |
| `secrets` | detect-secrets, gitleaks | detect-secrets đi cùng dependency của app; gitleaks qua trình quản lý gói |
| `iac` | checkov, hadolint | checkov `pip --require-hashes`, venv riêng; hadolint qua trình quản lý gói |
| `container` | grype | trình quản lý gói, nếu không được thì release 0.122.1 kiểm `sha256` |
| `web` | katana 1.5.0, nuclei 3.4.7, nuclei-templates 10.5.2 | release kiểm `sha256`; template là archive theo commit kiểm `sha256` |
| `pentest` | nmap, sqlmap, ffuf 2.1.0 | trình quản lý gói / binary; trên Linux clone SecLists vào `/usr/share/seclists` (dùng `sudo`) |
| `ai` | Ollama | tự tải tại [ollama.com/download](https://ollama.com/download) (installer không chạy script từ xa) |
| `sonar` | sonar-scanner CLI 6.2.1.4610 | brew (macOS) hoặc zip chính thức |

Binary được đặt vào `/usr/local/bin` nếu ghi được, nếu không thì `~/.local/bin` (Windows: `%LOCALAPPDATA%\VulnGuard\bin`). Hãy chắc thư mục này có trong `PATH`.

Lockfile của các tool Python nằm ở `scripts/tool-requirements-<tool>.txt` (có hash, `--universal`).

### nuclei-templates

Template được pin theo commit và `sha256` khi cài/build, đặt ở `~/nuclei-templates` của user chạy app. App chạy nuclei với `-duc` nên không tự cập nhật. Thư mục `~/nuclei-templates` có sẵn do bạn tự quản thì được giữ nguyên. Cài lại bản pin: `python3 scripts/setup.py --nuclei-templates`. Bản mới đến cùng bản cập nhật VulnGuard.

Đổi pin (làm mới template): sửa `NUCLEI_TEMPLATES_VERSION`/`_COMMIT`/`_SHA256` trong `scripts/setup.py` và `api/Dockerfile`, `NUCLEI_TEMPLATES_COMMIT` trong `docker/pentest-runner/Dockerfile` (`SHA256` là của file `archive/<commit>.tar.gz` trên GitHub), rồi chạy lại installer ở trên hoặc build lại image.

### Tài khoản ADMIN đầu tiên

`scripts/bootstrap_admin.py` chạy sau khi cài:

- Nếu DB đã có user thì bỏ qua.
- Mật khẩu lấy từ biến `ADMIN_PASSWORD`, nếu không có thì sinh ngẫu nhiên 20 ký tự.
- Mật khẩu **không** in ra màn hình. Nó được ghi vào `storage/admin_credentials.txt` (chmod 600, đã nằm trong `.gitignore`).
- User được đánh dấu `must_change_password=True`. UI bắt đổi mật khẩu ở lần đăng nhập đầu.

Việc cần làm: mở file, đăng nhập, đổi mật khẩu, rồi **xoá file**.

#### Đăng nhập lần đầu: Native vs Docker

Trang đăng nhập tự dò trạng thái qua `GET /api/auth/status` (`setup_required` / `setup_token_required`) rồi hiện đúng màn hình:

- **Native (`setup.sh`):** `bootstrap_admin.py` đã tạo sẵn ADMIN → mở app thấy **form đăng nhập**. Mật khẩu ban đầu lấy trong `storage/admin_credentials.txt`.
- **Docker (`docker compose up`):** **không** chạy bootstrap → DB chưa có user → mở app thấy **màn hình thiết lập lần đầu** (`POST /api/auth/setup`, chỉ dùng được khi DB chưa có user). Màn này yêu cầu **setup token** để tránh người lạ trong LAN chiếm tài khoản ADMIN đầu tiên. Lấy token:
  - đọc file `storage/setup_token` trên máy chủ, hoặc
  - `docker exec vulnguard-api cat /app/storage/setup_token`, hoặc
  - đặt sẵn biến môi trường `VULNGUARD_SETUP_TOKEN` (≥ 16 ký tự).

> **Nên dùng `--no-run` rồi `bash run.sh`.** Khi `setup.py` tự chạy server (không có `--no-run`), nó bind `VULNGUARD_BIND` (mặc định `127.0.0.1`) nhưng không thêm `.venv/bin` vào `PATH`. Khi đó các tool cài trong `.venv` (semgrep, bandit, pip-audit, detect-secrets, checkov) sẽ bị báo `skipped`. `run.sh` thì đưa `.venv/bin` lên đầu `PATH`.

### `run.sh` làm gì

- Nạp `.env` nếu có.
- Đặt mặc định: `DATABASE_URL=sqlite:///$PWD/storage/db/vulnguard.db`, `AI_CONFIG_FILE`, `SCANNER_CONFIG_FILE` trong `storage/`, `AUTH_ENABLED=true`, `APP_ENV=production`, `DEPLOY_MODE=native`.
- `PATH="$PWD/.venv/bin:$HOME/.local/bin:$PATH"`.
- Host: `VULNGUARD_BIND` (mặc định `127.0.0.1`; `VULNGUARD_HOST` là alias deprecated — xem [[LAN Access|LAN-Access]]), cổng `VULNGUARD_PORT` (mặc định `8080`), `VULNGUARD_WORKERS` luôn bị ép về `1`; `AUTH_ENABLED=false` chỉ chạy được với host loopback.

## 2. Docker Compose

```bash
cp .env.example .env        # sửa SCAN_WORKSPACE trỏ tới thư mục mã nguồn cần quét
docker compose up -d --build
# SonarQube tuỳ chọn:
docker compose --profile sonar up -d
```

Theo `docker-compose.yml`:

- Service `vulnguard` (container `vulnguard-api`) build từ `api/Dockerfile`, image có sẵn trivy, gitleaks, hadolint, grype, katana, nuclei 3.4.7, ffuf 2.1.0, sonar-scanner và các tool Python.
- Cổng publish: `${VULNGUARD_PORT:-8080}:8080` và `${PENTEST_PROXY_PORT:-8788}:8788` (MITM proxy).
- Volume: `./storage:/app/storage`, `${SCAN_WORKSPACE:-/tmp}:/workspace`. **Không còn mount `docker.sock`** (mount `:ro` vẫn cho phép tạo container privileged → root trên host).
- Container chạy non-root (uid 10001). Nếu `./storage` thuộc root (nâng cấp từ bản cũ): `sudo chown -R 10001:10001 storage` (không dùng `chmod 777`); entrypoint sẽ báo lỗi kèm lệnh này nếu thư mục không ghi được.
- `OLLAMA_URL=http://host.docker.internal:11434` (Ollama chạy trên host), `COWORKER_URL=http://host.docker.internal:8765`.
- Profile `sonar`: `sonarqube:community` + `postgres:16-alpine`. Host Linux cần `sysctl -w vm.max_map_count=524288`.

### Quét image chỉ có ở máy local (tuỳ chọn)

Image công khai quét được ngay (Trivy tự pull từ registry). Để quét image **chỉ có ở Docker daemon local**, dùng override `docker-compose.local-images.yml`: app nói chuyện với `tecnativa/docker-socket-proxy` (pin digest) chỉ cho phép `GET /_ping`, `/version`, `/images/*`; mọi `POST` (tạo container, exec, build) bị `403`. Cổng proxy không publish ra host.

```bash
docker compose -f docker-compose.yml -f docker-compose.local-images.yml up -d
# macOS Docker Desktop: đặt DOCKER_SOCK=$HOME/.docker/run/docker.sock trong .env nếu /var/run/docker.sock không tồn tại
```

### Supply chain: lockfile và binary được pin

- Python: `api/requirements.in` là nguồn; `api/requirements.txt` là lockfile **có hash**, sinh bằng
  `uv pip compile --universal --python-version 3.11 --generate-hashes api/requirements.in -o api/requirements.txt`. Dockerfile cài một lần với `--require-hashes`.
- Scanner CLI (semgrep, bandit, checkov, pip-audit) mỗi cái một venv riêng từ `docker/scanners/<tool>.txt` (không chia sẻ dependency với app). `detect-secrets` ở lại env của app vì được import như thư viện.
- Binary (trivy, gitleaks, grype, hadolint, katana, nuclei, ffuf, sonar-scanner) tải theo phiên bản cố định và kiểm `sha256` theo kiến trúc (`ARG *_SHA256_AMD64/_ARM64` trong `api/Dockerfile`; lấy từ file checksums chính thức của release). Tool lõi lỗi → build fail; tool tuỳ chọn lỗi → bỏ qua kèm cảnh báo. SecLists pin theo tag; nuclei-templates pin theo commit + `sha256`.
- Lock native `scripts/tool-requirements-<tool>.txt` bám theo lock của image. Sau khi đổi `docker/scanners/<tool>.txt`, chạy từ thư mục gốc repo:
  `uv pip compile --universal --python-version 3.11 --generate-hashes -c docker/scanners/<tool>.txt docker/scanners/<tool>.in -o scripts/tool-requirements-<tool>.txt`.
- Chỉ truyền cho `uv pip compile` đường dẫn **tương đối** trong repo (`.in`, `-c`, `-o`): uv ghi nguyên đường dẫn vào comment của lockfile, nên file tạm bên ngoài repo sẽ lộ đường dẫn máy bạn.
- `.github/dependabot.yml` chỉ mở PR hàng tuần cho docker và GitHub Actions. Mọi lock pip (trừ lock sqlmap, nâng bằng tay) do workflow `Relock` xử lý vì Dependabot không sinh được lock `--universal`: workflow `Relock` (hàng tuần hoặc chạy tay) compile lại mọi lock và mở một PR từ nhánh `deps/relock` (đóng rồi mở lại PR đó để chạy đủ các check). Muốn nâng một gói ngoài lịch: chạy lệnh ở đầu file, thêm `-P <gói>==<bản>`. Nếu có PR đổi `.txt` từ nơi khác, chạy lại lệnh compile để đồng bộ với `.in`.
- `FORWARDED_ALLOW_IPS` (mặc định `127.0.0.1`): chỉ tin `X-Forwarded-For` từ các IP này. Đặt IP reverse proxy nếu có.

Khi tạo scan trong Docker, `scan_path` là đường dẫn **trong container** (ví dụ `/workspace/my-app`).

## 3. systemd (`install/install.sh`)

Dành cho máy không cài được Docker (nhắm tới Oracle Linux 8/9, vẫn hỗ trợ apt):

```bash
sudo bash install/install.sh
sudo systemctl status vulnguard
```

Script cài system package, các binary scanner, nuclei-templates bản pin (vào home của user chạy service), tạo `venv/`, pre-cache Semgrep rules, tạo `.env` từ `.env.native.example`, và đăng ký service. Chạy tay không qua systemd: `bash install/run.sh` (cần `venv/` và `.env`). Gỡ: `sudo bash install/uninstall.sh` (thêm `--purge` để xoá cả venv và storage). Chi tiết: `docs/NATIVE_INSTALL.md` trong repo.

## 4. Demo

```bash
bash run_demo.sh            # tạo .venv-demo, seed dữ liệu, chạy server
bash run_demo.sh --no-seed  # chạy lại, giữ dữ liệu
```

Đăng nhập demo: `demo@vulnguard.local` / `VulnGuardDemo!` (công khai trong README, chỉ dùng cho dữ liệu demo). DB demo ở `storage/demo/`. Script này bind `0.0.0.0`.

## Kiểm tra sau khi cài

```bash
curl -s http://127.0.0.1:8080/api/health
# {"status":"ok","service":"VulnGuard","deploy_mode":"native"}
bash setup.sh --check
```

Swagger: `http://127.0.0.1:8080/docs` (cần đăng nhập cho các API `/api/*`).

## Kiểm thử thủ công: chặn thư mục dữ liệu trên Windows / WSL2

CI không có máy Windows/WSL2, nên kiểm một lần bằng tay. Đặt `SCAN_ALLOWED_ROOTS` là một thư mục thử bằng đường dẫn tuyệt đối (vd `/home/<user>/vgtest`; `~` không được mở rộng) chứa `clean/` và `proj/`, rồi tạo scan (UI hoặc API) cho từng đường dẫn. "Từ chối" = HTTP 400 có chữ `STORAGE_DIR`. `<VG>` là thư mục cài VulnGuard.

| # | Môi trường | Chuẩn bị | Kết quả mong đợi |
|---|---|---|---|
| 1 | WSL2 native | `ln -s <VG>/storage/db ~/vgtest/proj/data` | `proj` và `~/vgtest` bị từ chối; `clean` quét được |
| 2 | WSL2 native | `mkdir -p ~/vgtest/a/b/c/d/copy && sudo mount --bind <VG>/storage ~/vgtest/a/b/c/d/copy` | `~/vgtest`, `a`, `a/b/c/d/copy` bị từ chối (`sudo umount` sau khi thử) |
| 3 | WSL2, cài dưới `/mnt/c/...` | Chọn `<VG>/STORAGE` (viết hoa), `SCAN_ALLOWED_ROOTS` là thư mục cha của `<VG>` | `<VG>`, `<VG>/storage`, `<VG>/STORAGE` bị từ chối |
| 4 | Docker Desktop (Windows) | `SCAN_WORKSPACE` trỏ vào thư mục cha của `<VG>` | `/workspace` và đường dẫn tới `storage` bị từ chối; thư mục dự án khác quét được |
| 5 | Windows native | `mklink /J <root>\proj\data <VG>\storage\db` | `proj` bị từ chối (junction không được tính là symlink; việc chặn dựa vào so inode) |
| 6 | WSL2 hoặc Windows, bật File Assistant | `FILE_ASSISTANT_ALLOWED_ROOTS` là thư mục cha của `<VG>`, mở một file trong `<VG>/storage/db` | Bị từ chối; file trong `clean` mở được |
| 7 | Mỗi môi trường | Quét một repo lớn thật (có `node_modules`), kể cả trên `/mnt/c` | Ghi thời gian chờ. Quá giới hạn (mặc định 5 giây hoặc 100.000 thư mục, xem `PATH_CHECK_MAX_SECONDS` / `PATH_CHECK_MAX_DIRS`) thì bị từ chối với thông báo "thư mục quá lớn" |

Ghi lại phiên bản Windows/WSL và kết quả từng dòng vào issue #209.

### Giới hạn kiểm tra thư mục

Việc duyệt thư mục quét có hai giới hạn, đặt trong `.env`: `PATH_CHECK_MAX_DIRS` (mặc định 100000, từ 1000 đến 2000000) và `PATH_CHECK_MAX_SECONDS` (mặc định 5, từ 1 đến 120). Giá trị ngoài khoảng làm app không khởi động. Chạm giới hạn thì thư mục vẫn bị từ chối (không bao giờ cho qua khi chưa duyệt hết). Trên bind mount chậm (Docker Desktop, WSL2 `/mnt/c`) có thể tăng lên, ví dụ `PATH_CHECK_MAX_SECONDS=30`; đổi lại một lần kiểm tra giữ một trong hai worker lâu hơn. Việc tìm bí danh lúc khởi động (`_ALIAS_*`) không đổi; việc so bảng mount vẫn bao phủ mọi độ sâu.

Số lần kiểm tra đồng thời được giới hạn: mỗi người dùng tối đa `PATH_CHECK_MAX_QUEUED_PER_USER` (mặc định 2: một đang chạy, một đang chờ), quá thì nhận HTTP 429 kèm `Retry-After`; toàn hệ thống tối đa `PATH_CHECK_MAX_QUEUED_TOTAL` (mặc định 32), quá thì HTTP 503. Chỗ chỉ được trả khi lần duyệt kết thúc, kể cả khi client đã ngắt kết nối. Số worker kiểm tra vẫn là 2.

## Cập nhật code mới

- Docker: `docker compose up -d --build`. Thiếu `--build` thì container vẫn chạy image cũ.
- Native: dừng tiến trình cũ trên cổng 8080 trước khi `bash run.sh` (xem [[Troubleshooting]]).
- Chỉ chạy **một** kiểu (Native hoặc Docker) trên cùng cổng.

## Gỡ cài (Native)

Dữ liệu nằm trong `storage/` của thư mục repo. Ngoài thư mục repo, installer còn có thể ghi:

- binary scanner vào `/usr/local/bin` hoặc `~/.local/bin` (Windows: `%LOCALAPPDATA%\VulnGuard\bin`), sonar-scanner vào thư mục `sonar-scanner/` cạnh thư mục bin đó;
- nuclei-templates vào `~/nuclei-templates`, `.nuclei-ignore` vào thư mục cấu hình nuclei (nhóm `web`);
- SecLists vào `/usr/share/seclists` (nhóm `pentest` trên Linux);
- Ollama (nhóm `ai`);
- dữ liệu Coworker Host vào `~/.vulnguard_coworker` (nếu chạy `coworker_host/run.sh`).

Xoá thư mục repo (gồm `.venv/` và `storage/`) và các mục trên nếu không cần nữa.
