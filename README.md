<div align="center">

<img src="web/assets/logo.svg" width="88" alt="VulnGuard logo" />

# VulnGuard

**Bảo mật từ code đến hạ tầng — chạy local, AI hỗ trợ.**
_Security from code to infrastructure — local-first, AI-assisted._

Unified, local-first security platform: code · web · documents · automated pentest · context-aware asset & risk management. **In local-only mode your data stays on your machine**; cloud AI is opt-in and sends only findings + redacted context (see [`docs/DATA_FLOW.md`](docs/DATA_FLOW.md)).

**🌐 [English](#-english) · [Tiếng Việt](#-tiếng-việt)**

Powered by **[1VISION](https://1vision.work)**

</div>

<div align="center">

| Risk Dashboard | Pentest Agent |
| :---: | :---: |
| <img src="docs/screenshots/dashboard-risk-dark.png" width="420" alt="Risk dashboard" /> | <img src="docs/screenshots/pentest-run.png" width="420" alt="Pentest Agent run" /> |
| **Asset Inventory & Risk** | **Login** |
| <img src="docs/screenshots/asset-inventory-dark.png" width="420" alt="Asset inventory" /> | <img src="docs/screenshots/login.png" width="420" alt="Login" /> |

</div>

> ⚠️ The Pentest Agent is for assets you **own or are authorized to test**; every destructive action goes through human approval.
> Pentest Agent chỉ dùng cho tài sản **bạn sở hữu hoặc được uỷ quyền**; mọi hành động phá huỷ đều qua người duyệt.

---

# 🇬🇧 English

## What is VulnGuard?

VulnGuard runs entirely on your own machine and brings together, in one dashboard:

- 🔐 **Login & RBAC** — ADMIN / ANALYST / VIEWER roles, HttpOnly JWT sessions.
- 🤖 **AI analysis that cuts false positives** — local **Ollama**, or cloud **Claude API** (API key / Workload Identity Federation / environment) and **Amazon Bedrock** (AWS IAM — the platform Kiro uses). Three modes: *local-only · hybrid · cloud-only*.
- 🧰 **9+ scanners in parallel** — SAST, SCA, IaC, Container, Secrets, with cross-tool dedup.
- 🌐 **Web scanning (Nuclei)** on URLs discovered by the Katana crawler.
- 🎯 **Pentest Agent** — an autonomous, *controlled* planner/worker loop (Claude-driven) running real tools (nmap, nuclei, ffuf, sqlmap) behind scope/risk gates, approvals, budgets and a full audit trail. Findings carry real request/response evidence via a recording MITM proxy.
- 🗂️ **Asset inventory + context-aware risk scoring** (Tenable VPR / Nexpose style): `CVSS × EPSS × KEV × criticality × exposure`, boosted by active EDR alerts.
- 🔌 **XDR/EDR/NAC connectors** — Trellix XDR, Trend Micro Vision One, FortiNAC — plus an **MCP server** that exposes your data to agents / Claude Desktop.
- 📊 **System-wide risk dashboard** aggregating code + web + pentest + assets.
- 📑 **Document Review** of SRS/HLD/API specs against OWASP ASVS/SAMM.

> **Language:** the UI is **Vietnamese-first**. Only the *Settings › AI* panel has a VI/EN toggle; this README and the `docs/` wiki are bilingual. A global app-wide language switch is not implemented yet.

## Quick Start — runs on **macOS · Linux · Windows**

A single cross-platform installer (`scripts/setup.py`) lets you choose Docker or Native, pick the tools you need, **auto-generates an ADMIN password**, and starts production at **http://localhost:8080**.

| OS | Command |
|---|---|
| **macOS / Linux** | `bash setup.sh` |
| **Windows** (PowerShell) | `powershell -ExecutionPolicy Bypass -File setup.ps1` |
| **Any OS** (Python) | `python3 scripts/setup.py` (Windows: `python scripts\setup.py`) |
| **Any OS** (Docker) | `bash setup.sh --docker` · or `docker compose up -d --build` |

Common flags: `--check` (list installed tools) · `--tools "sast sca web pentest" --no-run` (non-interactive) · `--docker` · `--admin-email you@corp.vn`. Re-run later with `bash run.sh` / `.\run.ps1`. Try the seeded **demo** with `bash run_demo.sh` (login `demo@vulnguard.local` / `VulnGuardDemo!`).

**Recommendations:** On **Windows**, Docker Desktop (`--docker`) is the fullest path (`semgrep` SAST needs Docker/WSL natively). On **macOS**, install Homebrew so the installer can fetch CLI tools. **Requirements:** Python 3.11+ (Native) or Docker. Scanner binaries are only needed for real scans — skip them if you only use the UI / Document Review.

## Integrated scanners

| Tool | Type | Scope |
|---|---|---|
| Semgrep / Bandit | SAST | Python, JS/TS, Java, Go, C… |
| Trivy / pip-audit | SCA | npm, pip, Maven, Go… (OSV, PyPI Advisory) |
| Checkov / Hadolint | IaC | Terraform, K8s, Dockerfile, CloudFormation |
| Grype | Container | CVEs in images & filesystems |
| Gitleaks / detect-secrets | Secrets | keys, tokens, high-entropy strings |
| Nuclei | DAST / Web | 10k+ templates (CVE, misconfig, exposure) |
| **SonarQube** (Community) | SAST (deep) | data-flow analysis, fewer false positives — needs a Sonar server (bundled: `docker compose --profile sonar up -d`, or external via `SONARQUBE_URL`/`SONARQUBE_TOKEN`) |

The Pentest Agent additionally uses **katana** (crawl), **nmap**, **ffuf**, **sqlmap**.

## Highlighted features

- **Cloud AI to reduce false positives** — structured output + real code context around each finding; secrets redacted before leaving the machine; API keys encrypted (Fernet). "Re-analyze with Claude" per finding. Configure in *Settings › AI* (ADMIN edits the org setup; every ANALYST/ADMIN can add their **own** key — see [`docs/wiki/AI-Per-User-Keys.md`](docs/wiki/AI-Per-User-Keys.md); Kiro shops: [`Bedrock via IAM Identity Center`](docs/wiki/AI-Kiro-Bedrock-IAM-Identity-Center.md); rotation: [`runbook`](docs/wiki/AI-Key-Rotation-Runbook.md)).
- **Pentest Agent (controlled automation)** — **scope gate** (blocks out-of-scope & loopback), **risk gate** (recon/safe scans auto-run; intrusive/destructive need approval), authorization + expiry, step/token budgets, **kill switch**, audit trail. Durable attack chains (todolist), **parallel** tool execution. Evidence binding + recording **MITM proxy** (generated CA) + in-scope replay. → `docs/PENTEST_AGENT.md`
- **Report exports** — after a scan: **PDF** (Vietnamese, server-side), **Markdown** & **AI-JSON** (for LLMs/agents to read), plus JSON/CSV and the AI HTML report.
- **Context-aware risk** — the same CVE can score 100 on a critical/internet asset and ~6 on an isolated one. EPSS (FIRST) + CISA KEV feeds, cached offline. → `docs/CONNECTORS_MCP.md`
- **Connectors + MCP** — pull assets/alerts/software from XDR/EDR/NAC; encrypted secrets; add a vendor by writing one adapter. MCP server is read-only (host isolation still requires approval).

## API (summary)

`/api/auth/*` (login, RBAC, users) · `/api/ai/config` + `/api/vulns/{id}/reanalyze` · `/api/projects|scans|vulns|compare|report` · `/api/domains/{id}/webscans` · `/api/pentest/*` (engagements, runs, approvals, traffic, proxy) · `/api/assets` + `/api/intel` · `/api/connectors/*` · `/api/dashboard/overview`. Full Swagger at **http://localhost:8080/docs**.

## Security & privacy

- **Local by default** — scanners + Ollama run on your machine. In **local-only mode** no scan data is sent out. Cloud AI / connectors are opt-in and do send data — see [`docs/DATA_FLOW.md`](docs/DATA_FLOW.md).
- **Listens on `127.0.0.1` by default** — to reach it from other machines on your LAN set `VULNGUARD_BIND=0.0.0.0` (Docker **and** native; `VULNGUARD_HOST` is a deprecated alias) with auth enabled, `ALLOWED_HOSTS` set and ideally TLS — see [LAN access](docs/wiki/LAN-Access.md). The app refuses to start on a non-loopback bind with `AUTH_ENABLED=false`; the pentest MITM proxy has its own `PENTEST_PROXY_BIND` (loopback).
- **Auth + RBAC — first login depends on how you installed:**
  - **Native (`setup.sh`):** the ADMIN account is created automatically; the password is written to `storage/admin_credentials.txt` (chmod 600, **not printed to the terminal**). Read it, log in, change the password, delete the file.
  - **Forgot the ADMIN password?** Reset it on the server with `python -m scripts.reset_admin_password --email <admin-email>` — see [`docs/ADMIN_PASSWORD_RESET.md`](docs/ADMIN_PASSWORD_RESET.md).
  - **Docker (`docker compose up`):** no ADMIN is pre-created — the login page shows a first-time **setup** form that asks for a **setup token**. Get it from `storage/setup_token`, or `docker exec vulnguard-api cat /app/storage/setup_token`, or set `VULNGUARD_SETUP_TOKEN`.
- **Secrets encrypted at rest** (Fernet): cloud AI keys, connector credentials — only hints are shown, never raw values.
- **Cloud AI is opt-in**; in hybrid/cloud mode only findings + redacted code context are sent (secrets and Vietnamese PII such as CCCD/phone/email/internal IPs are masked first).
- **Authorized scanning only** — active scan/crawl/pentest require ownership verification; see [`EULA.md`](EULA.md).
- **License:** AGPL-3.0 (Community) with a commercial option (Pro) — see [`LICENSE`](LICENSE) and [`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md).
- The **Pentest Agent** operates only within an authorized scope; destructive actions require approval.

## Open core & plugins

The core is AGPL-3.0-only. A signed-plugin system is **planned (not in this release)**; paid first-party plugins, starting with the Pentest Agent when it is split out, will have their own EULA ([details, tiếng Việt](COMMERCIAL-LICENSE.md)). Contributions need a [CLA](CONTRIBUTING.md).

**These stay in the open-source core and will never become paid** (no limits on projects, scans or users when self-hosted):
- the scanner engine with the SAST, SCA, IaC, Container and Secrets scanners, deduplication and knowledge-base enrichment, plus the signed daily knowledge-base feed;
- vulnerability management (projects, scans, findings, compare, dashboard, assets, waivers), login with the three roles (ADMIN / ANALYST / VIEWER) and session revocation;
- the standard PDF report, local AI (Ollama) and bring-your-own-key cloud AI, basic web scan and domain crawl with ownership verification;
- the installer, the MCP server, and (once added) the plugin SDK and entitlement verifier.

_Tiếng Việt: các mục trên luôn miễn phí trong core, không bao giờ chuyển sang trả phí._

## CI/CD (DevSecOps)

GitHub Actions close the loop: **`ci.yml`** runs the test suite and a **Bandit security gate** (fails the build on un-triaged HIGH findings) on every push/PR; **`security.yml`** dogfoods VulnGuard's own scanners (Bandit, Semgrep, pip-audit, Gitleaks, Trivy) and publishes a report artifact. Add VulnGuard to your pipeline by running `bash setup.sh --tools "..." --no-run` then your scan step, or wire the CLI into a job that fails on policy.

## Documentation

`docs/PENTEST_AGENT.md` · `docs/CONNECTORS_MCP.md` · `docs/BRAND.md` · `docs/NATIVE_INSTALL.md` · screenshots in `docs/screenshots/`.

---

# 🇻🇳 Tiếng Việt

## VulnGuard là gì?

VulnGuard chạy hoàn toàn trên máy của bạn và gom vào một bảng điều khiển:

- 🔐 **Đăng nhập & phân quyền (RBAC)** — vai trò ADMIN / ANALYST / VIEWER, session JWT cookie HttpOnly.
- 🤖 **AI phân tích giảm false positive** — **Ollama** local, hoặc **Claude API** (API key / Workload Identity Federation / environment) và **Amazon Bedrock** (AWS IAM — nền tảng Kiro dùng). 3 chế độ: *local-only · hybrid · cloud-only*.
- 🧰 **9+ scanner chạy song song** — SAST, SCA, IaC, Container, Secrets, gộp trùng cross-tool.
- 🌐 **Quét web (Nuclei)** trên URL do **Katana** crawl.
- 🎯 **Pentest Agent** — vòng lặp planner/worker tự động *có kiểm soát* (Claude lái), chạy công cụ thật (nmap, nuclei, ffuf, sqlmap) sau scope/risk gate, approval, budget và audit trail. Finding gắn bằng chứng request/response thật qua recording MITM proxy.
- 🗂️ **Asset inventory + risk scoring theo ngữ cảnh** (kiểu Tenable VPR / Nexpose): `CVSS × EPSS × KEV × độ quan trọng × mức phơi bày`, cộng khi có cảnh báo EDR đang hoạt động.
- 🔌 **Connector XDR/EDR/NAC** — Trellix XDR, Trend Micro Vision One, FortiNAC — kèm **MCP server** expose dữ liệu cho agent / Claude Desktop.
- 📊 **Dashboard rủi ro toàn hệ thống** gom code + web + pentest + tài sản.
- 📑 **Document Review** tài liệu SRS/HLD/API theo OWASP ASVS/SAMM.

> **Ngôn ngữ:** giao diện **chính tiếng Việt**. Chỉ panel *Settings › AI* có nút đổi VI/EN; README này và wiki trong `docs/` là song ngữ. Nút đổi ngôn ngữ cho toàn bộ ứng dụng hiện **chưa** có.

## Quick Start — chạy trên **macOS · Linux · Windows**

Trình cài đặt chung đa nền tảng (`scripts/setup.py`): chọn Docker hoặc Native, tự chọn công cụ, **tự sinh mật khẩu ADMIN**, chạy production tại **http://localhost:8080**.

| OS | Lệnh |
|---|---|
| **macOS / Linux** | `bash setup.sh` |
| **Windows** (PowerShell) | `powershell -ExecutionPolicy Bypass -File setup.ps1` |
| **Mọi OS** (có Python) | `python3 scripts/setup.py` (Windows: `python scripts\setup.py`) |
| **Mọi OS** (Docker) | `bash setup.sh --docker` · hoặc `docker compose up -d --build` |

Cờ dùng chung: `--check` (liệt kê tool) · `--tools "sast sca web pentest" --no-run` (không tương tác) · `--docker` · `--admin-email you@corp.vn`. Chạy lại: `bash run.sh` / `.\run.ps1`. Bản **demo** có dữ liệu mẫu: `bash run_demo.sh` (đăng nhập `demo@vulnguard.local` / `VulnGuardDemo!`).

**Khuyến nghị:** Trên **Windows**, Docker Desktop (`--docker`) là cách đủ nhất (`semgrep` SAST cần Docker/WSL khi chạy native). Trên **macOS**, nên cài Homebrew để trình cài đặt lấy công cụ CLI. **Yêu cầu:** Python 3.11+ (Native) hoặc Docker. Công cụ quét chỉ cần khi quét thật — bỏ qua nếu chỉ dùng UI / Document Review.

## Scanner tích hợp

| Tool | Loại | Phạm vi |
|---|---|---|
| Semgrep / Bandit | SAST | Python, JS/TS, Java, Go, C… |
| Trivy / pip-audit | SCA | npm, pip, Maven, Go… (OSV, PyPI Advisory) |
| Checkov / Hadolint | IaC | Terraform, K8s, Dockerfile, CloudFormation |
| Grype | Container | CVE trong image & filesystem |
| Gitleaks / detect-secrets | Secrets | key, token, chuỗi entropy cao |
| Nuclei | DAST / Web | 10k+ template (CVE, misconfig, exposure) |
| **SonarQube** (Community) | SAST (sâu) | phân tích data-flow, ít false positive hơn — cần server Sonar (bundled: `docker compose --profile sonar up -d`, hoặc server ngoài qua `SONARQUBE_URL`/`SONARQUBE_TOKEN`) |

Pentest Agent dùng thêm **katana** (crawl), **nmap**, **ffuf**, **sqlmap**.

## Tính năng nổi bật

- **Cloud AI giảm false positive** — structured output + gửi ngữ cảnh code thật quanh dòng lỗi; **redact secret** trước khi gửi; API key **mã hoá Fernet**. Nút "Phân tích lại bằng Claude" cho từng vuln. Cấu hình ở *Settings › AI* (ADMIN sửa cấu hình tổ chức; ANALYST/ADMIN thêm **khoá riêng** của mình — xem [`docs/wiki/AI-Per-User-Keys.md`](docs/wiki/AI-Per-User-Keys.md); công ty dùng Kiro: [`Bedrock qua IAM Identity Center`](docs/wiki/AI-Kiro-Bedrock-IAM-Identity-Center.md); xoay khoá: [`runbook`](docs/wiki/AI-Key-Rotation-Runbook.md)).
- **Pentest Agent (tự động có kiểm soát)** — **scope gate** (chặn ngoài phạm vi & loopback), **risk gate** (recon/quét an toàn tự chạy; xâm lấn/phá huỷ cần duyệt), uỷ quyền + hạn, budget bước/token, **kill switch**, audit trail. Chuỗi tấn công bền (todolist), chạy tool **song song**. Gắn bằng chứng + recording **MITM proxy** (CA tự sinh) + replay trong scope. → `docs/PENTEST_AGENT.md`
- **Xuất báo cáo** — sau khi scan: **PDF** (tiếng Việt, server-side), **Markdown** & **AI-JSON** (cho AI/agent đọc), kèm JSON/CSV và báo cáo HTML (AI).
- **Risk theo ngữ cảnh** — cùng 1 CVE: máy critical/internet có thể 100đ, máy isolated chỉ ~6đ. Feed EPSS (FIRST) + CISA KEV, cache offline. → `docs/CONNECTORS_MCP.md`
- **Connectors + MCP** — kéo asset/alert/software từ XDR/EDR/NAC; secret mã hoá; thêm vendor = 1 adapter. MCP server read-only (cô lập host vẫn phải qua duyệt).

## API (tóm tắt)

`/api/auth/*` (đăng nhập, RBAC, user) · `/api/ai/config` + `/api/vulns/{id}/reanalyze` · `/api/projects|scans|vulns|compare|report` · `/api/domains/{id}/webscans` · `/api/pentest/*` (engagement, run, approval, traffic, proxy) · `/api/assets` + `/api/intel` · `/api/connectors/*` · `/api/dashboard/overview`. Swagger đầy đủ tại **http://localhost:8080/docs**.

## CI/CD (DevSecOps)

GitHub Actions khép vòng: **`ci.yml`** chạy bộ test + **gate bảo mật Bandit** (fail build nếu có lỗ hổng HIGH chưa triage) ở mỗi push/PR; **`security.yml`** tự quét chính dự án bằng đúng bộ công cụ VulnGuard tích hợp (Bandit, Semgrep, pip-audit, Gitleaks, Trivy) và xuất báo cáo artifact. Nhúng vào pipeline của bạn: `bash setup.sh --tools "..." --no-run` rồi thêm bước scan, hoặc dùng CLI trả exit-code theo policy.

## Bảo mật & Privacy

- **Mặc định local** — scanner + Ollama chạy tại chỗ; ở **chế độ local-only, dữ liệu quét không rời máy**. Tính năng AI đám mây / connector là tùy chọn và CÓ gửi dữ liệu — xem [`docs/DATA_FLOW.md`](docs/DATA_FLOW.md).
- **Chỉ nghe `127.0.0.1` mặc định** — mở cho máy khác trong LAN bằng `VULNGUARD_BIND=0.0.0.0` (dùng chung cho Docker và native; `VULNGUARD_HOST` là alias deprecated) cùng `ALLOWED_HOSTS=<ip/hostname LAN>`, auth bật và nên có TLS — xem [Truy cập từ máy khác trong LAN](docs/wiki/LAN-Access.md). App từ chối khởi động nếu bind LAN mà `AUTH_ENABLED=false`; proxy MITM của Pentest có `PENTEST_PROXY_BIND` riêng (mặc định loopback).
- **Đăng nhập + RBAC — lần đầu khác nhau tuỳ cách cài:**
  - **Native (`setup.sh`):** tài khoản ADMIN được tạo tự động; mật khẩu ghi vào `storage/admin_credentials.txt` (chmod 600, **không in ra màn hình**). Đọc file, đăng nhập, đổi mật khẩu rồi xoá file.
  - **Quên mật khẩu ADMIN?** Đặt lại ngay trên máy chủ bằng `python -m scripts.reset_admin_password --email <email-admin>` — xem [`docs/ADMIN_PASSWORD_RESET.md`](docs/ADMIN_PASSWORD_RESET.md).
  - **Docker (`docker compose up`):** **không** tạo sẵn ADMIN — trang đăng nhập hiện form **thiết lập lần đầu** yêu cầu **setup token**. Lấy token tại `storage/setup_token`, hoặc `docker exec vulnguard-api cat /app/storage/setup_token`, hoặc đặt `VULNGUARD_SETUP_TOKEN`.
- **Secret mã hoá at-rest** (Fernet): key cloud AI, credential connector — chỉ hiện hint, không lộ raw.
- **Cloud AI là opt-in**; chế độ hybrid/cloud chỉ gửi finding + ngữ cảnh code đã redact.
- **Pentest Agent** chỉ chạy trong scope đã uỷ quyền; hành động phá huỷ qua người duyệt.

## Cấu hình `.env` (tuỳ chọn)

```bash
VULNGUARD_PORT=8080
OLLAMA_MODEL=llama3.2
OLLAMA_TIMEOUT=120
AUTH_ENABLED=true
VULNGUARD_SECRET_KEY=        # trống = tự sinh storage/secret.key
SESSION_TTL_HOURS=12
COOKIE_SECURE=false          # true khi sau HTTPS
MAX_SCANS_PER_PROJECT=5
BLOCK_SEVERITY_THRESHOLD=HIGH
MAX_WEBSCANS_PER_DOMAIN=5
NUCLEI_TIMEOUT_MINUTES=60
PENTEST_PROXY_PORT=8788
VULNGUARD_BIND=127.0.0.1     # 0.0.0.0 = mở LAN (cần ALLOWED_HOSTS, auth bật; xem docs/wiki/LAN-Access.md)
ALLOWED_HOSTS=               # vd 192.168.1.63,vulnguard.lan
PENTEST_PROXY_BIND=127.0.0.1 # Docker: bind riêng của proxy MITM
```

> **Cloud AI** (Claude API key / WIF / Bedrock) cấu hình trong **Settings › AI** (mã hoá at-rest), không qua `.env`.

## Cấu trúc Project

```
VulnGuard/
├── setup.sh · setup.ps1 · run.sh · run.ps1 · run_demo.sh   # cài & chạy đa nền tảng
├── scripts/            # setup.py (installer chung), bootstrap_admin.py, seed_demo.py
├── docker-compose.yml  · .env.example · .env.native.example
├── api/
│   ├── main.py config.py database.py security.py          # app + auth/mã hoá
│   ├── *_models.py  schemas.py                             # Project/Scan/Vuln, Asset, Pentest, Connector…
│   └── routes/         # auth, ai, projects, scans, vulns, webscans, domains,
│                       # pentest, assets, intel, connectors, dashboard, docreview…
├── scanner/
│   ├── orchestrator.py ai_analyzer.py cloud_ai.py          # scan engine + AI (local/cloud)
│   ├── scanners/ crawler/ intel/ assets/ connectors/ pentest/
├── mcp_server/server.py   # MCP server
├── web/                   # index.html (SPA), login.html, agent.html, brand.css
├── docs/                  # PENTEST_AGENT, CONNECTORS_MCP, BRAND, screenshots
└── storage/               # SQLite, config, secret.key, pentest_ca, intel cache
```

## Troubleshooting

```bash
# Kiểm tra công cụ đã cài / Check installed tools
bash setup.sh --check            # Windows: .\setup.ps1 --check

# AI local không kết nối / Local AI not connecting
ollama list && curl http://localhost:11434/api/tags
ollama serve

# Rebuild Docker
docker compose down && docker compose build --no-cache && docker compose up -d
```

---

<div align="center">

_Generated by [Claude Code](https://claude.ai/code) · Powered by [1VISION](https://1vision.work)_

</div>
