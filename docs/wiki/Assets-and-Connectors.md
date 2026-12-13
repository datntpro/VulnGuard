# Asset inventory, risk scoring và connector

Mã nguồn: `api/routes/assets.py`, `api/routes/connectors.py`, `api/routes/intel.py`, `scanner/assets/scoring.py`, `scanner/connectors/*`, `scanner/intel/feeds.py`.

## Connector XDR/EDR/NAC

Quản lý ở `/api/connectors` (**chỉ ADMIN**). Secret của connector được mã hoá Fernet trong DB, API chỉ trả gợi ý đã che (`secret_hints`), không trả giá trị thật.

| `kind` | Xác thực | Field secret | Field cấu hình |
|---|---|---|---|
| `TRELLIX_XDR` | OAuth2 client credentials, token lấy tại `iam_url` (mặc định `https://iam.mcafee-cloud.com/iam/v1.1/token`) | `client_id`, `client_secret` | `iam_url`, `scope`, `devices_path`, `detections_path` |
| `TRENDMICRO_VISION_ONE` | Bearer API token; `base_url` theo region (vd `https://api.xdr.trendmicro.com`) | `api_token` | `endpoints_path`, `alerts_path` |
| `FORTINAC` | `POST /api/v2/auth` bằng username/password để lấy token | `username`, `password` | `host_path`, `internet_vlans`, `isolated_vlans`, `verify_tls` |

Endpoint:

| Method | Path | Mô tả |
|---|---|---|
| GET | `/api/connectors/kinds` | Danh sách loại connector và field |
| GET / POST | `/api/connectors` | Liệt kê / tạo (`name`, `kind`, `base_url`, `enabled`, `config`, `secrets`) |
| PATCH / DELETE | `/api/connectors/{cid}` | Sửa (có `clear_secrets`) / xoá |
| POST | `/api/connectors/{cid}/test` | Kiểm tra kết nối |
| POST | `/api/connectors/{cid}/sync` | Đồng bộ asset + alert (chạy nền; 409 nếu đang chạy) |
| GET | `/api/connectors/scheduler` | `{enabled}`: scheduler có đang chạy không (ADMIN) |

### Xử lý lỗ hổng (SLA, người xử lý, trạng thái)

Mỗi vuln của asset có `assignee` (mặc định là owner của asset khi tạo), `due_at` theo SLA tính từ lần báo cáo đầu (KEV 7 ngày, critical 15, high 30, medium 90, low 180, info không có; cấu hình `SLA_DAYS_CRITICAL/HIGH/MEDIUM/LOW`, `SLA_KEV_DAYS`) và `workflow_status` (NEW, IN_PROGRESS, RISK_ACCEPTED, FALSE_POSITIVE) kèm lý do. `PATCH /api/assets/{id}/vulns/{vuln_id}` và `POST /api/assets/vulns/bulk` (tối đa 500 id): ANALYST đặt được assignee, hạn và NEW/IN_PROGRESS; RISK_ACCEPTED và FALSE_POSITIVE **chỉ ADMIN** (và bị chặn khi tắt auth), cần lý do ≥ 10 ký tự; RISK_ACCEPTED cần `accepted_until` tối đa 365 ngày và tự về NEW khi hết hạn (tick hàng ngày, audit `asset.vuln.accept_expired`). Vuln RISK_ACCEPTED (chưa hết hạn) và FALSE_POSITIVE có điểm 0 và nằm trong `risk_factors.excluded`. Connector/reconcile không bao giờ ghi các trường này. Lọc: `GET /api/assets?overdue=true&assignee=...`. Hạn KEV hiện tính 7 ngày từ lần báo cáo đầu (chưa dùng ngày `dueDate` của CISA vì KB chưa lưu).

### Liên kết asset với project, domain, image

Asset có thể gắn với project (scan code), domain (web scan) hoặc image container (`POST /api/assets/{id}/links`, ANALYST, tối đa 50 liên kết/asset; `image_ref` được chuẩn hoá, ví dụ `nginx:1.25` → `docker.io/library/nginx:1.25`; `match_all_tags` khớp mọi tag). Finding **có CVE** của lần scan hoàn tất mới nhất (SCA/container của project, web scan của domain, image trong lần scan container mới nhất) hiện thành vuln của asset với nguồn `vgp:<project>`, `vgd:<domain>`, `vgi:<hash>`, được chấm điểm theo ngữ cảnh asset; lần scan sau không còn finding thì report đó đóng (nguồn khác vẫn giữ dòng mở). Scan có công cụ lỗi/bỏ qua/chạy một phần hoặc web scan timeout thì không đóng gì. Finding FALSE_POSITIVE/ACCEPTED/FIXED/waived không được chiếu. SAST/secrets/IaC/pentest chỉ hiện dạng số đếm (`GET /api/assets/{id}/linked-findings`). Gỡ liên kết hoặc xoá asset/project/domain thì các report đã chiếu được đóng. Mỗi loại scan (SCA, container) được so với lần scan hoàn tất mới nhất của riêng loại đó; web scan có lỗi engine hoặc timeout không đóng gì; image không còn xuất hiện trong bất kỳ lần scan container mới nhất nào thì giữ nguyên (không chứng minh được). Việc chiếu và đóng report chạy sau khi phản hồi API trả về (nếu ứng dụng khởi động lại giữa lúc đó, kết quả chiếu chỉ xuất hiện ở lần scan kế tiếp; `external_id` của vuln được chiếu mang loại finding SCA/CONTAINER/WEB/IMAGE), commit theo lô; đánh dấu finding là FP/waived chỉ có hiệu lực ở lần scan kế tiếp. Hiện chưa có ACL theo project: ai có quyền ANALYST đều liên kết được mọi project.

### Reconcile và asset "stale"

- Sau một lần đồng bộ **thành công**, vuln mà connector này không còn báo cáo sẽ được đóng — chỉ với các host connector khai báo là đầy đủ: Qualys (danh sách detection không bị cắt), Tenable (export không chạm `max_records`), OpenVAS (danh sách kết quả dưới giới hạn 1000 dòng), Wazuh (agent gọi thành công và trả ít hơn một trang 500). Lỗi fetch, danh sách bị cắt hoặc lỗi ghi record → không đóng gì. Vuln còn được connector khác báo cáo vẫn **OPEN**. Trường workflow (owner/SLA…) không bị đụng.
- **Guard**: nếu một lần chạy sẽ đóng > 50 % số vuln đang mở của connector (và > 20 dòng) thì không đóng gì, tin nhắn sync ghi "reconcile skipped … (guard)". ADMIN chạy lại bằng `POST /api/connectors/{id}/sync?force_reconcile=true` (ghi audit `connector.sync.force_reconcile`).
- Alert EDR: cơ chế có sẵn (`alert_scope`, trạng thái `closed:not_reported`) nhưng **tắt** cho Trellix/Trend Micro cho tới khi xác minh API lọc alert mở.
- `last_seen` = lần cuối một connector/import báo cáo asset (PATCH và recompute không còn đổi nó); `source_last_seen` lưu theo từng nguồn. Asset có ít nhất một nguồn connector mà không connector nào báo cáo trong `STALE_DAYS` (mặc định 30) là **stale**: hiện badge, không tính vào số đếm theo band của `/api/assets/summary` (trả riêng `stale`). Asset nhập tay/import không bao giờ stale. Không có gì bị xoá tự động.

### Connector quét lỗ hổng (VM): Qualys, OpenVAS, Wazuh, Tenable

Các connector này ghi kết quả vào danh sách **Vulnerabilities** của asset (CVE, CVSS, trạng thái `OPEN`/`CLOSED`), **không** tạo alert EDR; alert chỉ đến từ connector EDR/XDR (Trellix, Trend Micro). Chỉ vuln `OPEN` được tính vào điểm risk.

- **Qualys**: trạng thái `Fixed` → `CLOSED`; `New`/`Active`/`Re-Opened` → `OPEN`; `TYPE=Info` bị bỏ qua, `Potential` được giữ (tiêu đề có "(potential)"). CVE/CVSS lấy từ Knowledge Base theo lô `kb_batch` (mặc định 300 QID/lần; tài khoản cần quyền KnowledgeBase API). QID không có CVE được lưu với id `QID-<n>`.
- **OpenVAS**: CVE lấy từ `nvt/refs/ref[@type="cve"]` (GMP mới) hoặc `nvt/cve` (cũ); kết quả severity ≤ 0 (gồm false positive) bị bỏ. GMP không có trạng thái "đã fix", nên mọi phát hiện đều `OPEN` (đóng tự động cần đối chiếu theo lần quét, chưa hỗ trợ).
- **Wazuh — gói phần mềm**: mỗi agent được lấy danh sách gói qua `GET /syscollector/{id}/packages` (+ `/os` để biết bản phân phối). Mỗi gói deb/rpm/apk có **PURL** chuẩn (`pkg:deb/debian/curl@7.88.1-10?arch=amd64&distro=debian-12`), hệ sinh thái OSV (`Debian:12`, `Ubuntu:22.04`, `Alpine:v3.19`, `Rocky Linux:9`, `AlmaLinux:9`) và tên gói chuẩn hoá; đây là đầu vào cho việc so khớp phần mềm → CVE. Cấu hình: `fetch_packages` (mặc định bật), `max_packages_per_agent` (mặc định 5000). Lỗi từng agent hiện ở thông báo sync (không âm thầm). Tối đa 20 000 gói/asset; CPE chỉ được lưu khi hợp lệ (vendor/product không được là wildcard).
- **Wazuh**: `OBSOLETE` → `CLOSED`. Wazuh ≥ 4.8 trả rỗng ở endpoint `/vulnerability/{agent}` (dữ liệu chuyển sang Indexer, chưa hỗ trợ).
- Một báo cáo "fixed" chỉ đóng vuln do cùng nguồn đã báo; nguồn khác vẫn thấy lỗ hổng thì giữ `OPEN`.
- **Sau khi nâng cấp**: dữ liệu VM cũ nằm sai trong bảng alert được chuyển sang `asset_alerts_vm_backup` (có thể xoá thủ công sau khi kiểm tra) và risk của mọi asset được tính lại một lần khi khởi động; **chạy lại sync cho từng connector VM** để tạo lại vuln đúng.

Đồng bộ có thể **thủ công** (mặc định) hoặc **theo lịch** theo từng connector: chọn "Tự động đồng bộ" (1 giờ, 4 giờ, 12 giờ, 1 ngày, 7 ngày) trong form connector hoặc `PATCH /api/connectors/{id}` với `sync_interval_minutes` (0 = thủ công; giá trị khác bị từ chối 422). Scheduler chạy mỗi 60 giây, mỗi lần một connector (SQLite chỉ có một writer), thêm độ trễ ngẫu nhiên 0–5 %; lỗi liên tiếp làm lần sau lùi dần (interval × 2^lỗi, tối đa 24 giờ hoặc một interval nếu dài hơn). Nếu scheduler tắt (`VULNGUARD_SCHEDULER=0`) lịch chỉ được lưu và form hiển thị cảnh báo. Mỗi lần đồng bộ được "claim" bằng một câu UPDATE nguyên tử: bấm Đồng bộ khi đang chạy trả 409; claim có token chủ sở hữu và lease; sync đang chạy gia hạn lease mỗi `SYNC_HEARTBEAT_SECONDS` (60 giây), lease cũ hơn `SYNC_LEASE_MINUTES` (mặc định 10) coi như tiến trình đã chết và được nhận lại. Mọi ghi nhận của một lần chạy (kết quả, bộ đếm lỗi, nhả claim) đều gắn với token nên lần chạy cũ không xoá/đánh lỗi claim mới. Mỗi lần chạy giới hạn `SYNC_TIMEOUT_MINUTES` (120) để vendor treo không giữ hàng đợi; tắt ứng dụng sẽ huỷ các sync đang chạy. Reset khi khởi động chỉ xoá claim hết lease (an toàn khi có nhiều tiến trình dùng chung DB); sau khi crash connector hiện `running` tối đa 10 phút rồi chuyển `error`. Giờ hệ thống lùi sẽ làm lần chạy kế tiếp trễ tương ứng. Pha ghi database chạy trong thread riêng nên API vẫn phản hồi khi import lớn. Code Trend Micro có hàm cô lập endpoint nhưng **không** có API hay tool nào gọi nó.

### Tenable.io (`TENABLE_IO`)

Xác thực bằng header `X-ApiKeys` (secret `access_key`, `secret_key`); `base_url` mặc định `https://cloud.tenable.com`. Asset lấy từ `GET /assets`, lỗ hổng lấy từ **bulk export** (`POST /vulns/export` → poll `/vulns/export/{uuid}/status` → tải các chunk), mỗi bản ghi gắn đúng asset kèm CVE, CVSS và trạng thái (`FIXED` → `CLOSED`, `OPEN`/`REOPENED` → `OPEN`). Kết quả là bản ghi vuln, không phải alert; finding không có CVE được lưu với id `TENABLE-<plugin id>`.

| Field cấu hình | Mặc định | Ý nghĩa |
|---|---|---|
| `assets_path` | `/assets` | Đường dẫn danh sách asset |
| `fixed_window_days` | 30 (1–365) | Chỉ lấy finding `FIXED` trong khoảng này (`since`) |
| `export_timeout_s` | 600 (1–3600) | Thời gian tối đa chờ export `FINISHED`; quá hạn, `ERROR` hoặc `CANCELLED` thì sync báo lỗi và không ghi vuln nào |
| `max_records` | 100000 | Dừng đọc sau số bản ghi này (ghi log cảnh báo khi bị cắt) |
| `vulns_path` | | Giữ để tương thích, **bị bỏ qua** (ghi log một lần) |

Giới hạn: HTTP 429/503 chờ theo `Retry-After` (tối đa 60 giây, thử lại tối đa 3 lần); chunk lớn hơn 100 MB bị từ chối; thông báo lỗi không chứa header hay khoá API. Danh sách asset vẫn bị giới hạn 5000 dòng và chưa dùng asset export (việc của giai đoạn sau). Kiểm tra trên tenant thật (phạm vi `since` với trạng thái OPEN/REOPENED) là việc của chủ hệ thống.

## Asset

Asset từ các connector được gộp theo hostname / IP / MAC, kèm software, vuln (CVE) và alert.

Quy tắc gộp (theo thứ tự): **MAC** (chuẩn hoá `aa:bb:cc:dd:ee:ff`) → **hostname** → **IP**.
- Hostname so khớp không phân biệt hoa/thường, bỏ dấu chấm cuối; tên ngắn (`web-01`) và FQDN (`web-01.corp.local`) là một asset nếu chỉ có một ứng viên; hai FQDN khác nhau không bao giờ gộp; nhiều ứng viên thì dùng IP để chọn, không chọn được thì tạo asset mới. Tên đầy đủ không bị thay bằng tên ngắn.
- IP chỉ gộp khi quan sát **không có hostname** hoặc asset đó chưa có hostname, và không khác MAC. Hai máy dùng chung một IP (DHCP) vẫn là hai asset; quan sát chỉ có IP mà IP đó thuộc nhiều asset có tên thì dùng/tạo asset `ip:<địa chỉ>`.
- Hostname thực chất là địa chỉ IP được coi là IP; hostname dài quá 253 ký tự bị coi là không hợp lệ (không bao giờ gộp theo IP vào máy đã có tên); `localhost`, MAC toàn số 0 và MAC broadcast không bao giờ là khoá định danh.
- Asset đã bị gộp sai hoặc tách đôi (FQDN + tên ngắn) bởi bản cũ **không** tự sửa; log khởi động ghi hai số để xử lý thủ công (xoá + sync lại): số nhóm có asset tên ngắn đứng cạnh asset FQDN, và số asset bị đổi tên bởi lỗi gộp IP cũ.
- Khớp theo hostname bỏ qua MAC khác: máy cài lại/thay NIC cùng tên vẫn là một asset và MAC được cập nhật.
- **Trường do người dùng sửa**: khi sửa `criticality`, `exposure`, `owner` hoặc `tags` (PATCH `/api/assets/{id}`), trường đó được khoá (`user_set_fields`) và connector không ghi đè nữa; các trường khác (hostname, vlan, os...) vẫn cập nhật. Gửi `release_fields: ["owner", ...]` (hoặc bấm "Dùng giá trị từ connector" trong drawer) để trả trường lại cho connector; giá trị hiện tại giữ nguyên đến lần đồng bộ sau. `owner: null` xoá giá trị nhưng không khoá trường (giá trị `null` không bao giờ khoá). Asset có sẵn trước khi nâng cấp không có trường nào bị khoá (không phân biệt được sửa tay với dữ liệu connector).
- Hạn chế: connector (do ADMIN cấu hình, được tin cậy) báo hostname giả vẫn gộp vào host đó.

| Method | Path | Mô tả |
|---|---|---|
| GET | `/api/assets?q=&tag=&owner=&asset_type=&criticality=&exposure=&band=&source=&min_risk=&sort=&order=&limit=&offset=` | Danh sách (lọc/sắp xếp/phân trang trong SQL); tổng số khớp ở header `X-Total-Count` |
| GET | `/api/assets/summary` | Thống kê |
| GET | `/api/assets/{id}` | Chi tiết (risk_factors, software, vulns, alerts) |
| PATCH | `/api/assets/{id}` | Sửa `criticality`, `exposure`, `owner`, `tags` (tự tính lại risk) |
| DELETE | `/api/assets/{id}` | Xoá |
| POST | `/api/assets` | Tạo 1 asset thủ công (ANALYST+; nguồn `manual`; trùng → 409 `existing_id`, `?merge=true` để gộp) |
| POST | `/api/assets/import?kind=assets\|software&dry_run=true` | Nhập CSV (ADMIN; multipart `file`) |
| POST | `/api/assets/import?kind=cyclonedx&asset_id=<id>&dry_run=true` | Nhập SBOM CycloneDX JSON cho 1 asset (ADMIN; ≤ 20 MB, `SBOM_MAX_BYTES`) |
| DELETE | `/api/assets/{id}/software?source=sbom:...` | Xoá phần mềm của một SBOM đã nhập (ADMIN) |
| POST | `/api/assets/recompute` | Tính lại risk toàn bộ |

Tìm kiếm và phân trang: `q` (tối đa 100 ký tự) khớp hostname/IP/MAC/owner/OS không phân biệt hoa/thường (`%`, `_`, `\` là ký tự thường); nếu `q` là mã CVE thì khớp asset có lỗ hổng OPEN đó. `tag` lặp tối đa 5 lần (asset phải có đủ các tag). `sort` ∈ `risk` (mặc định), `hostname`, `last_seen`, `first_seen`; `order` ∈ `asc`/`desc`; `limit` 1–1000 (mặc định **500**: instance có hơn 500 asset chỉ nhận trang đầu nếu không phân trang); `offset` ≥ 0. Giá trị không hợp lệ → 422; tham số lạ bị bỏ qua. `order` mặc định `asc` với `sort=hostname`, `desc` với các sort còn lại. So khớp văn bản (`q`, `tag`, `owner`) không phân biệt hoa/thường chỉ với ký tự ASCII (SQLite `lower()`): giá trị đã lưu viết hoa có dấu (vd `NGUYỄN`) không được tìm thấy bằng chữ thường. PATCH gửi giá trị bằng giá trị đang lưu (sau khi bỏ khoảng trắng; chọn rỗng ở criticality/exposure = không gửi) không khoá trường và không ghi audit; audit liệt kê tối đa 20 tag thêm/bớt kèm số lượng chính xác.

**Nhập CSV** (ADMIN): UTF-8 (cho phép BOM), phân tách `,` hoặc `;`, tối đa 5 MB (`ASSET_IMPORT_MAX_BYTES`), 10 000 dòng, 40 cột, 1 000 ký tự/ô, không có byte NUL; vượt giới hạn → 413/422 trước khi ghi bất cứ thứ gì. Cột (không phân biệt hoa/thường, cột lạ bị cảnh báo): assets = `hostname, ip, mac, asset_type, os, os_version, criticality, exposure, owner, tags` (tags cách nhau bằng `;`); software = `hostname, ip, mac, name, version, vendor, purl, cpe`. `dry_run=true` (mặc định) chỉ kiểm tra và đếm (`would_create`, `would_update`, lỗi theo dòng/trường — tối đa 100 dòng lỗi được liệt kê). `dry_run=false` ghi theo lô 200, nguồn `csv_import`; dòng lỗi (IP/MAC sai, ký tự điều khiển, ô quá dài) bị bỏ qua và báo cáo, các dòng khác vẫn được áp dụng. Giá trị lưu nguyên dạng văn bản, công thức (`=…`, `+…`) không bao giờ được thực thi và được vô hiệu hoá khi xuất CSV. Criticality/exposure/owner/tags trong file được coi là do người dùng đặt (khoá, connector không ghi đè; tag được cộng vào tag có sẵn). Trường đã được người dùng đặt tay với giá trị khác **được giữ nguyên** (đếm ở `locked_conflicts`) trừ khi truyền `override_locks=true`; dry run liệt kê các dòng đó. Dòng chỉ có IP khớp host đã có tên không bao giờ đổi các trường này (`ip_only_merges`). Audit ghi tối đa 20 thay đổi `trường cũ->mới`; lỗi khoá DB được thử lại, dòng thất bại báo kèm số dòng CSV. Nhập software thay toàn bộ danh sách `csv_import` của asset khớp; host không tồn tại chỉ được đếm (`unknown_assets`), không tạo asset. Mỗi lần nhập (cả dry run) ghi vào bảng `asset_imports` và audit `asset.import`.

**Nhập SBOM CycloneDX (JSON)** (ADMIN): `kind=cyclonedx` + `asset_id`. Chỉ JSON (specVersion 1.4/1.5/1.6; XML và SPDX chưa hỗ trợ), UTF-8, ≤ 20 MB; lồng JSON ≤ 64 cấp, `components` lồng ≤ 16 cấp, ≤ 50 000 component; `NaN`/`Infinity`/số nguyên > 30 chữ số bị từ chối; khoá JSON trùng: giá trị cuối thắng. Chỉ nhận type `library`, `framework`, `application`, `operating-system`, `container`, `firmware` (type khác được đếm ở `skipped_types`). Mỗi component lưu thành software với purl/ecosystem/cpe (purl deb/rpm/apk thiếu `distro` lấy từ component hệ điều hành trong `metadata.component`). Nguồn `sbom:<12 hex>` suy ra từ **component chính** của SBOM (`metadata.component`: type + name, bỏ version/tag/digest; `sbom:main` nếu không có), không dùng `serialNumber` (syft/cdxgen tạo serial mới mỗi lần chạy): chạy lại công cụ cho cùng ứng dụng/image sẽ **thay thế** lần nhập trước (hai SBOM có cùng component chính, kể cả khác version/file, **thay thế lẫn nhau**: chỉ bản nhập sau cùng được giữ); SBOM của đối tượng khác được giữ riêng, tối đa 10 SBOM/asset (cái thứ 11 → 409, kiểm tra nguyên tử kể cả khi nhập đồng thời). Xoá một SBOM: `DELETE /api/assets/{id}/software?source=sbom:...` (ADMIN, chỉ nguồn `sbom:`). Số `{`/`[` (1 triệu), `:` (2 triệu, tính cả dấu `:` trong chuỗi như CPE/purl), `,` (4 triệu) trong file bị giới hạn trước khi parse. Component chính của hệ điều hành trong SBOM (syft/cdxgen) cung cấp distro cho purl deb/rpm/apk thiếu `distro`. Quá 20 000 component/asset: phần dư không được lưu và báo ở `truncated`. Dry run trả số lượng theo type/ecosystem, component không có purl và các component bị loại.

`criticality`: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`. `exposure`: `INTERNET`, `INTERNAL`, `ISOLATED`, `UNKNOWN`.

## Công thức risk

Điểm 1 vuln trên 1 asset (0 đến 100):

```
score        = 100 × cvss_norm × threat_mult × context_mult
cvss_norm    = cvss / 10              (thiếu CVSS thì dùng 5.0)
threat       = 1.0 nếu CVE thuộc KEV, ngược lại EPSS (thiếu EPSS thì 0.05)
threat_mult  = 0.2 + 0.8 × threat
context_mult = (criticality_w + exposure_w) / 2
```

| criticality | trọng số | exposure | trọng số |
|---|---|---|---|
| CRITICAL | 1.0 | INTERNET | 1.0 |
| HIGH | 0.85 | INTERNAL | 0.7 |
| MEDIUM | 0.6 | ISOLATED | 0.4 |
| LOW | 0.4 | UNKNOWN | 0.7 |

Điểm asset = điểm vuln cao nhất, cộng `2.5` cho mỗi vuln ≥ 50 từ cái thứ hai (tối đa +10). Nếu có alert EDR đang hoạt động: điểm tối thiểu 70, cộng `5` mỗi alert (tối đa +20). Trần 100.

Band: `CRITICAL` ≥ 80, `HIGH` ≥ 60, `MEDIUM` ≥ 35, `LOW` > 0, còn lại `INFO`.

## Threat intel (EPSS / KEV)

- EPSS: `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`
- CISA KEV: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- Cache ở `storage/intel/epss.json` và `storage/intel/kev.json`. Không tải được thì dùng cache cũ; không có cache thì scoring vẫn chạy nhưng thiếu enrich.
- `GET /api/intel/status`: trạng thái feed. `POST /api/intel/refresh` (**ADMIN**): tải lại cả hai. Không có lịch tự refresh.

Dữ liệu này cũng có qua [[MCP Server|MCP-Server]].


## Khớp phần mềm → CVE (offline)

- Với mỗi gói có ecosystem (kèm release distro), tên chuẩn hoá và phiên bản, bộ so khớp đối chiếu các **khoảng bị ảnh hưởng** trong KB đã ký bằng bộ so sánh phiên bản của chính ecosystem đó (dpkg, rpm, apk, PEP 440, semver, Maven, RubyGems, NuGet). Kết quả là lỗ hổng của asset với nguồn `vg_match`, `match_method` (`purl_range` | `advisory_fixed`), `confidence` (`exact` | `probable`) và `evidence` (gói, phiên bản đã cài, phiên bản sửa). Drawer hiện nhãn "khớp chính xác" / "cần xác minh".
- KB v2 → `exact`. KB v1 (chỉ có `advisory`) → `probable`, chỉ cho ecosystem không có release (PyPI, npm, …). Gói không có phiên bản/ecosystem chỉ được đếm là "possible", không ghi gì. Phiên bản không phân tích được → bỏ qua (không đoán). Gói nhị phân Debian/Ubuntu/Alpine được tra theo *source package* trước. Tối đa 2000 khớp/asset.
- Chạy sau mỗi sync làm đổi danh sách gói, sau khi import CSV phần mềm, và qua `POST /api/assets/rematch` (ADMIN, ghi audit; trả 202 và chạy nền, một lần tại một thời điểm; xem kết quả bằng `GET /api/assets/rematch`). **Inventory có sẵn chỉ được khớp khi danh sách gói của nó đổi, khi KB đổi phiên bản, hoặc khi bạn chạy rematch một lần** sau khi nâng cấp. Khi gói được nâng cấp/gỡ hoặc advisory biến mất, bộ so khớp chỉ đóng báo cáo của **chính nó**; lỗ hổng vẫn mở nếu connector khác còn báo cáo. Không có KB → không đóng gì.
- CVE lấy từ `aliases` và `upstream` của bản ghi OSV (distro chỉ có `upstream`); một advisory nhiều CVE (DSA, ALSA) cho một finding mỗi CVE. Epoch ghi trong qualifier PURL (`?epoch=1`) được tính khi so sánh phiên bản rpm/deb.
- Bộ so khớp chỉ **đóng** báo cáo của mình khi đánh giá đầy đủ (không bị cắt ở 2000 khớp, không bị cắt truy vấn KB, không có range không phân tích được) và, với gói còn cài, chỉ khi KB có ecosystem đó (KB build không có Debian không đóng finding Debian). Không xử lý backport/VEX.

- Chạy sau mỗi sync làm đổi danh sách gói, sau khi import CSV phần mềm, và qua `POST /api/assets/rematch` (ADMIN, ghi audit). Khi gói được nâng cấp/gỡ hoặc advisory biến mất, bộ so khớp chỉ đóng báo cáo của **chính nó**; lỗ hổng vẫn mở nếu connector khác còn báo cáo. Không có KB → không đóng gì.
- Giới hạn đã biết: advisory đa-CVE của distro (vd. một DSA nhiều CVE) chỉ mang CVE đầu tiên trong bảng range; các bản ghi theo từng CVE (`DEBIAN-CVE-…`, `UBUNTU-CVE-…`) không bị ảnh hưởng. Không xử lý backport/VEX.


### Khớp CPE với NVD (tuỳ chọn, cần API key của bạn)

- Phần mềm có CPE nêu phiên bản (thiết bị mạng, firmware, ứng dụng không có PURL) chỉ được khớp CPE khi **ADMIN nhập NVD API key** tại *Cài đặt → NVD API key*. Không có key: CPE vẫn được lưu nhưng chỉ khớp theo PURL.
- Key được **mã hoá khi lưu**, chỉ ghi (không API nào trả lại key, kể cả gợi ý), không xuất hiện trong log/audit/thông báo lỗi và chỉ gửi trong header `apiKey`.
- Cách chạy: VulnGuard gọi NVD API 2.0 (`cpeName` + `isVulnerable`) cho từng CPE chưa có dữ liệu mới, lưu kết quả vào bảng cache `nvd_cpe_cache` (24 giờ); bộ so khớp chỉ đọc cache nên đồng bộ connector không bao giờ chờ mạng. Giới hạn: tối đa 100 request mỗi lượt, 40 request/30 giây, 1000 CVE/CPE; lỗi mạng/429/key sai → dừng lượt, giữ dữ liệu cũ, không đóng finding nào. Lịch 6 giờ/lần, hoặc bấm "Tải dữ liệu CPE" (trả 202, chạy nền). 429/503 được thử lại tối đa 2 lần với backoff (theo `Retry-After`); HTTP 403 có thể là sai key hoặc vượt giới hạn tốc độ. Kết quả có `match_method = cpe_range`, `confidence = probable` (so khớp phiên bản do NVD thực hiện; điều kiện nền tảng/AND không được kiểm tra). CPE ghi phiên bản `*` không bao giờ được khớp.
- Gỡ key → **các finding CPE tự đóng ở lần khớp kế tiếp** (khớp CPE bị tắt). Ngược lại, lỗi mạng/429/404 hay một CPE NVD không biết **không** đóng finding nào: chỉ một câu trả lời hợp lệ của NVD không còn liệt kê CVE đó (hoặc gói đã gỡ/đổi phiên bản) mới đóng.
- Quyền riêng tư: tên CPE của phần mềm đã cài được gửi tới NVD (`services.nvd.nist.gov`); biến proxy của môi trường bị bỏ qua (`trust_env=False`). Tải dữ liệu CPE và khớp lại chạy ở nền, một lượt tại một thời điểm; trạng thái ở `GET /api/settings/nvd/refresh`. Câu trả lời cho CPE không còn được cài sẽ được dọn.
