# VulnGuard — Giấy phép kép (Dual Licensing)

VulnGuard được phát hành theo **hai hình thức**:

## 1. Community — AGPL-3.0-only (mặc định)
Mã nguồn trong repo này cấp phép theo **GNU Affero General Public License v3.0**
(xem file [`LICENSE`](./LICENSE), SPDX: `AGPL-3.0-only`).

Điểm cần lưu ý của AGPL-3.0:
- Bạn được tự do dùng, sửa, phân phối.
- **Nếu bạn chạy bản đã sửa đổi như một dịch vụ qua mạng** (SaaS), bạn **phải công khai
  mã nguồn** của bản đó cho người dùng dịch vụ, theo đúng điều khoản AGPL §13.
- Mọi bản phái sinh phải giữ cùng giấy phép AGPL-3.0.

## 2. Pro — Giấy phép thương mại (Commercial)
Dành cho tổ chức **không muốn chịu ràng buộc copyleft của AGPL** (ví dụ: tích hợp vào
sản phẩm đóng, chạy SaaS nội bộ mà không công khai mã), VulnGuard cung cấp **giấy phép
thương mại riêng**: không ràng buộc AGPL, kèm hỗ trợ và điều khoản SLA theo thỏa thuận.

> Giấy phép thương mại và bảng giá do chủ sở hữu bản quyền cấp. Liên hệ để nhận hợp đồng.

## Đóng góp (Contributions)
Người đóng góp bên ngoài ký thoả thuận cấp quyền (CLA) trước khi đóng góp được merge:
[`CLA-INDIVIDUAL.md`](./CLA-INDIVIDUAL.md) (cá nhân) hoặc [`CLA-ENTITY.md`](./CLA-ENTITY.md)
(tổ chức). CLA là cấp phép, không phải chuyển nhượng bản quyền. Cách ký: xem
[`CONTRIBUTING.md`](./CONTRIBUTING.md).

## Mô hình open-core và plugin
Phần plugin dưới đây là định hướng đã công bố; hệ thống plugin **chưa** có trong bản hiện tại.

- **Core** (mã trong repo này) cấp phép theo **AGPL-3.0-only**.
- **Plugin first-party trả phí** (Pentest Agent, từ giai đoạn tách plugin P2) theo một
  **EULA riêng**.
- Giai đoạn 1 chỉ nạp plugin **do VulnGuard ký**.
- **Credit chỉ áp dụng cho dịch vụ cloud.** Quét self-hosted, BYOK (khoá AI của bạn) và
  Ollama không bao giờ dùng credit.
- Mã **đã phát hành theo AGPL vẫn là AGPL**.

---
_Bản tóm tắt này KHÔNG phải tư vấn pháp lý. Trước khi bán/phân phối, hãy để luật sư rà
soát (xem P2.7 trong kế hoạch nâng cấp)._
