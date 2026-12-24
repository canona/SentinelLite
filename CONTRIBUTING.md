# Đóng góp cho SentinelLite

Cảm ơn bạn đã quan tâm! Bạn viết tiếng Việt hay tiếng Anh đều được. *Issues and pull requests in English are welcome.*

## Không cần lập trình

- **Báo lỗi hoặc góp ý:** [mở issue](https://github.com/canona/SentinelLite/issues/new/choose). Nhớ xem lại log và báo cáo trước khi dán, vì chúng chứa thông tin về máy bạn.
- **Thử trên máy của bạn:** ứng dụng mới được đo trên một máy Windows 10 22H2. Phản hồi từ Windows 11, màn hình DPI cao và các mạng khác rất có ích.
- **Đề xuất phần mềm cho danh mục:** cho biết tên và trang chủ chính thức.

## Sửa mã

Cần .NET SDK 10.0.405 trở lên trên Windows x64.

```powershell
dotnet build SentinelLite.slnx              # phải 0 cảnh báo
dotnet test --solution SentinelLite.slnx
```

Với thay đổi lớn, hãy mở issue trao đổi trước để tránh mất công. Đọc [docs/architecture.md](docs/architecture.md) để hiểu cách chia tầng.

Một số quy tắc không thương lượng, vì đây là công cụ bảo mật:

1. **Không chạy thử kill, disable, hardening hay vá trên máy thật.** Test dùng bản giả; muốn thử thật thì dùng máy ảo.
2. `SentinelLite.Core` và `SentinelLite.Data` không dùng API riêng của Windows. Test sẽ chặn nếu vi phạm.
3. Mọi hành động thay đổi hệ thống phải hỏi xác nhận, ghi nhật ký và không chứa thông tin bí mật.
4. Không kiểm tra được chữ ký số thì ghi "Không xác định", không ghi "Chưa ký".
5. Không thêm telemetry hay kết nối mạng mới mà chưa trao đổi.

## Thêm phần mềm vào danh mục

Danh mục nằm ở [catalog/product-catalog.json](catalog/product-catalog.json), cách viết ở [docs/product-catalog.md](docs/product-catalog.md). Không điền CPE, mã winget hay URL theo trí nhớ: chạy `dotnet run tools/VerifyCatalog.cs` để kiểm chứng, rồi commit cả báo cáo được tạo ra.

## Ảnh màn hình trong README

Ảnh được tạo từ dữ liệu hư cấu, không chụp máy thật:

```powershell
$env:SENTINELLITE_SCREENSHOTS = "$PWD\docs\images"
dotnet test --project tests/SentinelLite.Tests -- --filter-class SentinelLite.Tests.AppLayer.DemoScreenshots
```

Khi gửi pull request, bạn đồng ý phát hành phần đóng góp theo [giấy phép MIT](LICENSE). Mọi người tham gia cần tuân theo [quy tắc ứng xử](CODE_OF_CONDUCT.md).
