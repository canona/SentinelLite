# SentinelLite

Ứng dụng desktop Windows (WPF, .NET 10) giúp cá nhân và quản trị viên IT **kiểm tra một máy Windows của chính mình**:
theo dõi dịch vụ, tiến trình và cơ chế chạy ngầm (persistence); rà phần mềm có lỗ hổng (CVE) và cấu hình bảo mật;
giám sát cổng mạng; đồng bộ cảnh báo từ CISA KEV / NVD; vá lỗi có xác nhận, sao lưu và hoàn tác; xuất báo cáo JSON/HTML.

> **Trạng thái:** Giai đoạn 4/5 (đủ giao diện và báo cáo). Còn lại Giai đoạn 5: đóng gói, đo hiệu năng bản Release, nghiệm thu. Xem [CHANGELOG.md](CHANGELOG.md) cho các vấn đề còn mở.

## Giới hạn (đọc trước khi dùng)
- **Không phải antivirus/EDR.** Không có kernel driver, không chặn tiến trình theo thời gian thực, không thay thế Windows Defender.
- Chỉ quét **máy cục bộ**. Không quét nhiều máy, không chạy nền khi đã đóng, không tự khởi động cùng Windows.
- Điểm rủi ro là **gợi ý ưu tiên kiểm tra**, không phải kết luận mã độc. Cache chữ ký không có nghĩa "an toàn vĩnh viễn".
- CVE chỉ được kết luận cho phần mềm khớp catalog đã kiểm chứng (mức Confirmed). Mức Probable cần bạn tự xác minh.
- Không telemetry, không tài khoản. App chỉ kết nối tới CISA KEV, NVD API, feed NCSC do bạn cấu hình, nguồn winget/Windows Update khi bạn bấm cập nhật, và trang tải chính thức khi bạn bấm. (OSV.dev chỉ dùng cho sản phẩm có ecosystem OSV trong catalog – hiện chưa có, xem D6.)
- Hỗ trợ Windows 11 x64 và Windows 10 22H2 x64. Không hỗ trợ Windows Server.

## Yêu cầu
- .NET 10 Desktop Runtime x64 (installer kiểm tra và hướng dẫn cài).
- Để build: .NET SDK 10.0.405+ (ghim trong `global.json`).

## Build & test
```powershell
dotnet build SentinelLite.slnx
dotnet test --solution SentinelLite.slnx
```

## Sử dụng nhanh
- **Quét nhanh** (F5): tiến trình, dịch vụ, tác vụ lập lịch, mục khởi động, cấu hình bảo mật, cổng mạng; dùng cache chữ ký. **Quét sâu**: thêm kiểm tra lại toàn bộ chữ ký và đồng bộ dữ liệu CVE mới nhất.
- Bấm vào điểm ở Dashboard để xem từng khoản trừ. Mọi hành động (kết thúc tiến trình, vô hiệu hóa dịch vụ, khắc phục cấu hình, cập nhật phần mềm) đều hỏi xác nhận; thay đổi cấu hình có thể hoàn tác trong Cài đặt → Sao lưu.
- NVD API key (tùy chọn) nhập trong Cài đặt, lưu ở Windows Credential Manager.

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
