# SentinelLite

Ứng dụng desktop Windows (WPF, .NET 10) giúp cá nhân và quản trị viên IT **kiểm tra một máy Windows của chính mình**:
theo dõi dịch vụ, tiến trình và cơ chế chạy ngầm (persistence); rà phần mềm có lỗ hổng (CVE) và cấu hình bảo mật;
giám sát cổng mạng; đồng bộ cảnh báo từ CISA KEV / NVD; vá lỗi có xác nhận, sao lưu và hoàn tác; xuất báo cáo JSON/HTML.

> **Trạng thái:** Giai đoạn 1/5 (khởi tạo kiến trúc). Các tính năng bên dưới là phạm vi v1 và sẽ được hiện thực ở Giai đoạn 2–5.

## Giới hạn (đọc trước khi dùng)
- **Không phải antivirus/EDR.** Không có kernel driver, không chặn tiến trình theo thời gian thực, không thay thế Windows Defender.
- Chỉ quét **máy cục bộ**. Không quét nhiều máy, không chạy nền khi đã đóng, không tự khởi động cùng Windows.
- Điểm rủi ro là **gợi ý ưu tiên kiểm tra**, không phải kết luận mã độc. Cache chữ ký không có nghĩa "an toàn vĩnh viễn".
- CVE chỉ được kết luận cho phần mềm khớp catalog đã kiểm chứng (mức Confirmed). Mức Probable cần bạn tự xác minh.
- Không telemetry, không tài khoản. App chỉ kết nối tới CISA KEV, NVD API, OSV.dev (khi catalog có ánh xạ), feed NCSC do bạn cấu hình và trang tải chính thức khi bạn bấm.
- Hỗ trợ Windows 11 x64 và Windows 10 22H2 x64. Không hỗ trợ Windows Server.

## Yêu cầu
- .NET 10 Desktop Runtime x64 (installer kiểm tra và hướng dẫn cài).
- Để build: .NET SDK 10.0.405+ (ghim trong `global.json`).

## Build & test
```powershell
dotnet build SentinelLite.slnx
dotnet test --solution SentinelLite.slnx
```

## Dữ liệu cục bộ
`%LocalAppData%\SentinelLite\` gồm DB SQLite, log (giữ 7 ngày), `Backups\`, `Reports\`. Báo cáo xuất ra chứa danh mục phần mềm/tiến trình của máy, nên hãy chia sẻ thận trọng.

## Nguồn dữ liệu
- CISA Known Exploited Vulnerabilities Catalog.
- NVD API 2.0. *This product uses the NVD API but is not endorsed or certified by the NVD.*
- NCSC Việt Nam: tắt mặc định, chỉ bật khi bạn nhập URL feed chính thức trong Cài đặt.

## Tài liệu
- [docs/architecture.md](docs/architecture.md): kiến trúc, quyết định kỹ thuật
- [docs/product-catalog.md](docs/product-catalog.md): cách thêm sản phẩm vào catalog
- [docs/catalog-verification-report.md](docs/catalog-verification-report.md): bằng chứng kiểm chứng catalog
- [CLAUDE.md](CLAUDE.md): ràng buộc cốt lõi khi phát triển
- [CHANGELOG.md](CHANGELOG.md)
