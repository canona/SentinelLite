<div align="center">

<img src="docs/images/icon.png" width="96" alt="">

# SentinelLite

**Kiểm tra bảo mật máy tính Windows của bạn, bằng tiếng Việt.**
Cái gì đang chạy ngầm, phần mềm nào có lỗ hổng, cấu hình nào còn yếu, cổng mạng nào đang mở.

[![CI](https://github.com/canona/SentinelLite/actions/workflows/ci.yml/badge.svg)](https://github.com/canona/SentinelLite/actions/workflows/ci.yml)
[![Bản mới nhất](https://img.shields.io/github/v/release/canona/SentinelLite?label=b%E1%BA%A3n%20m%E1%BB%9Bi%20nh%E1%BA%A5t)](https://github.com/canona/SentinelLite/releases/latest)
[![Giấy phép MIT](https://img.shields.io/badge/gi%E1%BA%A5y%20ph%C3%A9p-MIT-blue)](LICENSE)

[**Tải về**](https://github.com/canona/SentinelLite/releases/latest) · [Hướng dẫn sử dụng](docs/huong-dan-su-dung.md) · [Báo lỗi, góp ý](https://github.com/canona/SentinelLite/issues) · [English](README.en.md)

</div>

![Màn hình tổng quan với điểm bảo mật, cảnh báo khẩn cấp và bốn thẻ tóm tắt](docs/images/dashboard.png)

<sub>Ảnh trong trang này dùng dữ liệu mẫu, không phải kết quả quét máy thật.</sub>

## SentinelLite làm được gì?

- **Chấm điểm bảo mật 0–100** và giải thích từng khoản bị trừ.
- **Soi những gì chạy ngầm:** tiến trình, dịch vụ, tác vụ lập lịch, mục khởi động cùng máy. Mỗi mục được kiểm tra chữ ký số và ghi rõ vì sao bị coi là rủi ro.
- **Tìm phần mềm có lỗ hổng (CVE):** so chính xác phiên bản đang cài với cơ sở dữ liệu NVD cho [32 phần mềm phổ biến](docs/gioi-thieu-san-pham.md#33-lỗ-hổng--bảo-mật) như Chrome, Firefox, WinRAR, Zoom, UltraViewer, Zalo. Lỗ hổng đang bị khai thác thực tế (CISA KEV) được đưa lên đầu.
- **Vá ngay qua winget**, rồi đọc lại phiên bản để chắc chắn đã lên bản mới.
- **Kiểm tra 8 mục cấu hình Windows:** Windows Update, chống mã độc, tường lửa, UAC, SMBv1, Remote Desktop, BitLocker, Secure Boot. Có nút khắc phục nhanh và hoàn tác.
- **Xem cổng mạng và kết nối**, cảnh báo khi chương trình chưa ký số kết nối ra ngoài.
- **Xuất báo cáo** HTML hoặc JSON.

Mọi thao tác làm thay đổi máy đều hỏi bạn trước.

| Giải thích vì sao một tiến trình đáng ngờ | Lỗ hổng phần mềm và cấu hình Windows |
|---|---|
| ![Màn hình tiến trình với lý do chấm điểm](docs/images/tien-trinh.png) | ![Màn hình lỗ hổng và cấu hình bảo mật](docs/images/lo-hong.png) |

## Tải và cài đặt

Cần Windows 11 hoặc Windows 10 22H2, bản 64 bit, và **.NET 10 Desktop Runtime x64** của Microsoft ([trang tải](https://dotnet.microsoft.com/download/dotnet/10.0), hoặc `winget install Microsoft.DotNet.DesktopRuntime.10`).

Vào [trang tải về](https://github.com/canona/SentinelLite/releases/latest), chọn một trong hai:

- **Bộ cài** `…-setup.exe`: cài như phần mềm thông thường, tự báo nếu thiếu .NET.
- **Portable** `…-portable.zip`: giải nén rồi chạy `SentinelLite.App.exe`.

> [!IMPORTANT]
> Bản phát hành **chưa được ký số**, nên Windows SmartScreen sẽ cảnh báo "Unknown publisher". Hãy chỉ tải từ trang Releases của repo này.
> Bạn có thể tự kiểm tra file: so mã SHA-256 với `SHA256SUMS.txt`, hoặc xác minh file được dựng từ chính mã nguồn này bằng
> `gh attestation verify <file> --repo canona/SentinelLite`.

## Giới hạn cần biết

- **Không phải phần mềm diệt virus.** SentinelLite không chặn mã độc theo thời gian thực và không thay Microsoft Defender.
- Điểm rủi ro là gợi ý để bạn kiểm tra, không phải kết luận "có mã độc".
- Chỉ kết luận về lỗ hổng của phần mềm có trong danh mục đã kiểm chứng.
- Chỉ quét máy đang dùng, không chạy nền khi đã đóng, không tự khởi động cùng Windows. Không hỗ trợ Windows Server.

## Quyền riêng tư

Không tài khoản, không thu thập số liệu sử dụng. Tiến trình, mã băm, dòng lệnh và kết quả quét không rời khỏi máy.

Ứng dụng chỉ kết nối ra ngoài để: tải danh sách CISA KEV; tra NVD bằng tên chuẩn của phần mềm **trên máy có trong danh mục** (không kèm phiên bản); đọc nguồn tin NCSC nếu bạn tự cấu hình; và tới winget, Windows Update hay trang tải chính thức khi bạn bấm.

Báo cáo xuất ra có chứa danh sách phần mềm và tiến trình của máy. Hãy cân nhắc trước khi gửi cho người khác.

## Đóng góp

Bạn không cần biết lập trình để giúp: hãy [báo lỗi hoặc góp ý](https://github.com/canona/SentinelLite/issues/new/choose), nhất là nếu bạn dùng Windows 11. Muốn sửa mã hoặc thêm phần mềm vào danh mục, xem [CONTRIBUTING.md](CONTRIBUTING.md). Lỗ hổng bảo mật xin [báo riêng tư](SECURITY.md).

```powershell
dotnet build SentinelLite.slnx
dotnet test --solution SentinelLite.slnx
powershell -ExecutionPolicy Bypass -File build\package.ps1   # ZIP, và bộ cài nếu có Inno Setup 6
```

Viết bằng C#, WPF, .NET 10 và SQLite. Cần .NET SDK 10.0.405 trở lên.

## Tài liệu

| Cho người dùng | Cho người phát triển |
|---|---|
| [Giới thiệu các tính năng](docs/gioi-thieu-san-pham.md) ([Word](docs/SentinelLite-Gioi-thieu.docx)) | [Kiến trúc](docs/architecture.md) |
| [Hướng dẫn sử dụng](docs/huong-dan-su-dung.md) ([Word](docs/SentinelLite-Huong-dan-su-dung.docx)) | [Thêm sản phẩm vào danh mục](docs/product-catalog.md) · [Bằng chứng kiểm chứng](docs/catalog-verification-report.md) |
| [Lịch sử thay đổi](CHANGELOG.md) | [Báo cáo nghiệm thu, số đo hiệu năng](docs/acceptance-report.md) |

## Giấy phép

[MIT](LICENSE). Thành phần của bên thứ ba: [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

Dữ liệu lỗ hổng lấy từ CISA Known Exploited Vulnerabilities Catalog và NVD. *This product uses the NVD API but is not endorsed or certified by the NVD.*
