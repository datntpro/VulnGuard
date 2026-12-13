# Knowledge Base (DB tri thức lỗ hổng)

Mã nguồn: `scanner/knowledge/store.py`, `scanner/knowledge/build.py`, `scanner/knowledge/updater.py`, `api/routes/knowledge.py`, `.github/workflows/kb-build.yml`.

Knowledge Base (KB) là cơ sở dữ liệu lỗ hổng từ **nguồn mở công khai**, dùng để **làm giàu kết quả scan** (fix version, CWE, tham chiếu) và **xếp ưu tiên triage** (EPSS, CISA KEV). KB được phân phối theo mô hình feed-update giống **Trivy DB / nuclei-templates**: vendor build hằng ngày qua CI → publish bản snapshot ký `sha256` → máy đã cài tự tải về, verify và hoán đổi nguyên khối.

> **Local-first:** KB chỉ chứa dữ liệu công khai. Quá trình cập nhật chỉ **tải xuống** từ GitHub Releases, **không gửi** bất kỳ dữ liệu nào từ máy bạn đi đâu.

## Nguồn dữ liệu

| Nguồn | Nội dung | Dùng để |
|---|---|---|
| **OSV** (osv.dev) | Advisory CVE/GHSA theo ecosystem (PyPI, npm, Go, Maven, RubyGems, crates.io, Packagist, NuGet) + khoảng version bị ảnh hưởng và `fixed` | fix version, CWE, GHSA, tham chiếu |
| **EPSS** (FIRST) | Xác suất một CVE bị khai thác trong 30 ngày tới (0–1) + percentile | xếp ưu tiên theo khả năng bị khai thác |
| **CISA KEV** | Danh mục CVE **đang bị khai thác thực tế**, kèm cờ ransomware và hạn khắc phục | ưu tiên fix cao nhất |

File KB là một SQLite riêng tại `<storage>/knowledge/kb.sqlite` (tách khỏi DB ứng dụng) gồm bảng `advisory`, `epss`, `kev`, `meta`.

## Cập nhật tri thức

### Máy đã cài tự cập nhật (online)

- Scheduler nội bộ (`api/services/scheduler.py`) kiểm tra manifest mỗi `KB_UPDATE_INTERVAL_HOURS` (mặc định 24h) khi `KB_AUTO_UPDATE=true`.
- Luồng: đọc `kb-manifest.json` → so version → tải `kb.sqlite.gz` → **verify `sha256`** → giải nén → **hoán đổi nguyên khối** (giữ bản `.bak` để rollback). Không tải lại nếu version local đã mới nhất.
- Cập nhật tay (chỉ ADMIN): nút **Cập nhật ngay** ở Settings → 📚 Tri thức, hoặc `POST /api/knowledge/update` (thêm `?force=true` để tải lại cả khi đã mới nhất).

### Import offline / air-gap

Môi trường cô lập không ra Internet: tải `kb.sqlite.gz` từ máy khác rồi upload ở Settings → 📚 Tri thức, hoặc `POST /api/knowledge/import` (multipart `file`, tùy chọn `sha256`). Hệ thống kiểm tra tính hợp lệ (mở được bảng `advisory`) trước khi hoán đổi.

### Vendor build hằng ngày (CI)

`.github/workflows/kb-build.yml` chạy cron **14:17 UTC** (sau khi EPSS publish ~13:30 UTC) hoặc kích hoạt tay (`workflow_dispatch`):

1. `python -m scanner.knowledge.build kb.sqlite` — nạp OSV + EPSS + KEV.
2. Nén `kb.sqlite.gz`, tính `sha256`, sinh `kb-manifest.json` (`version`, `built_at`, `sha256`, `url`, `advisory_count`).
3. Publish lên GitHub Releases tag `kb-latest` (xoá release cũ để link `download/kb-latest/...` luôn trỏ bản mới nhất).

> Cần bật quyền ghi cho Actions: **Settings → Actions → General → Workflow permissions → Read and write**.

## Làm giàu & nâng ưu tiên khi scan

Sau khi orchestrator gộp findings, `scanner.knowledge.store`:

1. **`enrich_findings`** — với mỗi finding SCA (có CVE hoặc package+ecosystem), điền **chỉ vào ô trống** `fixed_version` / `cwe` / `cvss_score` (không ghi đè dữ liệu scanner), và gắn `epss`, `kev`.
2. **`prioritize_findings`** — nâng mức ưu tiên theo tri thức khai thác (chỉ **nâng**, không hạ):

   | Điều kiện | Mức tối thiểu |
   |---|---|
   | KEV + ransomware | `CRITICAL` |
   | CISA KEV | `HIGH` |
   | EPSS ≥ 0.5 | `HIGH` |

   Khi nâng, lưu `severity_original` + `priority_reason` để kiểm toán.

Các trường này được lưu trong `raw_output._vulnguard_kb` (không thêm cột DB) và trả qua `VulnOut`. Giao diện hiển thị badge **🔥 KEV**, **💀 Ransomware**, **EPSS %** cạnh severity (bảng vuln, modal chi tiết) và trong báo cáo HTML; finding được nâng có mũi tên **↑** kèm lý do.

## API

| Method | Path | Quyền | Mô tả |
|---|---|---|---|
| GET | `/api/knowledge/status` | công khai | version, `advisory_count`, `epss_count`, `kev_count`, cấu hình auto-update |
| POST | `/api/knowledge/update?force=` | ADMIN | kiểm tra manifest và tải bản mới |
| POST | `/api/knowledge/import` | ADMIN | import offline `kb.sqlite`/`.gz` |
| POST | `/api/knowledge/enrich` | công khai | tra cứu làm giàu 1 CVE/package (`{cve, ecosystem, package}`) |

## Cấu hình

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `KB_MANIFEST_URL` | `…/releases/download/kb-latest/kb-manifest.json` | URL manifest vendor; để trống = tắt auto-update |
| `KB_AUTO_UPDATE` | `true` | bật kiểm tra + tải bản mới theo lịch |
| `KB_UPDATE_INTERVAL_HOURS` | `24` | chu kỳ kiểm tra |

Xem thêm [[Scanning and Triage|Scanning-and-Triage]] và [[Configuration]].


## KB v2: khoảng phiên bản và bản phân phối (`schema_version = 2`)

- Bảng mới `affected_range(adv_id, cve, ecosystem, package, range_type, introduced, fixed, last_affected, versions_json, source_package)`: mỗi dòng là một khoảng (`introduced ≤ v < fixed`, hoặc `≤ last_affected`, hoặc khoảng mở) của một package, theo **ecosystem đầy đủ gồm release** (`Debian:12`, `Ubuntu:22.04`, `Alpine:v3.19`, `Rocky Linux:9`, `AlmaLinux:9`, `PyPI`, …). `range_type = VERSIONS` là danh sách phiên bản liệt kê (≤ 2000). Range kiểu GIT bị bỏ qua. Bảng `advisory` giữ nguyên cho client cũ (id nay gồm cả release nên Debian:11/12 không đè nhau).
- Build theo lịch chỉ gồm 8 ecosystem ngôn ngữ. Các distro (Debian, Ubuntu, Alpine, Rocky Linux, AlmaLinux) được build khi chạy tay `workflow_dispatch` với input `ecosystems` hoặc biến `KB_ECOSYSTEMS`; chỉ đưa vào lịch hằng ngày sau khi chủ sở hữu chạy thử và ghi lại kích thước, thời gian, số dòng (D3). Ubuntu LTS của OSV (`Ubuntu:22.04:LTS`) được chuẩn hoá thành `Ubuntu:22.04` ở cả phía build và phía so khớp; bản Pro/ESM giữ khoá riêng `Ubuntu:Pro:22.04`.
- Build **thất bại** nếu bất kỳ ecosystem nào lỗi hoặc rỗng (không bao giờ publish KB thiếu ecosystem).
- CI từ chối build nếu `kb.sqlite.gz` > `KB_MAX_GZ_MB` (mặc định 400) hoặc `kb.sqlite` > `KB_MAX_SQLITE_MB` (mặc định 1700, thấp hơn trần giải nén của client) và in số dòng theo ecosystem vào job summary. Client giới hạn kích thước tải về bằng `kb_max_download_mb` (mặc định 600) và kích thước sau giải nén bằng `kb_max_uncompressed_mb` (mặc định 1800, riêng cho KB, không dùng chung giới hạn upload).
- `store.lookup_ranges(ecosystem, package)` trả `[]` với KB v1 (không có bảng) để bộ so khớp quay về dùng `advisory.introduced/fixed`.
- Khi đọc file OSV: tên member chứa `..`/đường dẫn tuyệt đối hoặc lớn hơn 20 MB bị bỏ qua; mỗi record bị chặn ở 2000 event/range và 500 khoảng/package.


## EPSS / KEV cho chấm điểm tài sản

- Chấm điểm asset đọc EPSS và KEV từ **KB đã ký** (bảng `epss`/`kev`): tra theo khoá chính qua một kết nối chỉ-đọc, có cache LRU nhỏ và tự bỏ cache khi file KB được thay. Chỉ khi KB không có hoặc không chứa dữ liệu EPSS/KEV mới dùng cache JSON cũ trong `<storage>/intel/`. `GET /api/intel/status` trả thêm `source` (`kb` | `legacy-cache` | `none`) và phiên bản KB.
- `POST /api/intel/refresh` (ADMIN) giờ kiểm tra/cài KB đã ký (cùng đường với cập nhật theo lịch) rồi tính lại điểm. Tải trực tiếp từ nguồn ngoài mặc định **tắt**; bật bằng `INTEL_DIRECT_FETCH=true` — khi đó KEV lấy từ bản sao `cisagov/kev-data` trên GitHub, không theo redirect sang host khác, giới hạn 50 MB tải về và 200 MB sau giải nén gzip.
- Khi KB đổi phiên bản — cập nhật theo lịch, `POST /api/intel/refresh`, `POST /api/knowledge/update`, import offline (`/api/knowledge/import`, kể cả khi tắt auto-update), hoặc lần khởi động đầu sau khi nâng cấp — một **tác vụ nền một-lần-một-thời-điểm** tính lại điểm mọi asset (500 asset/commit, ghi đè EPSS/KEV cũ bằng giá trị của KB mới) và chạy lại bộ so khớp phần mềm, đúng một lần cho mỗi phiên bản KB. Vòng lặp scheduler và các request không phải chờ tác vụ này. `/api/assets/recompute`, `/api/assets/rematch` và tác vụ này chờ nhau (một khoá chung).
