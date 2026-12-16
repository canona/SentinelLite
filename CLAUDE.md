# CLAUDE.md – Ràng buộc cốt lõi của SentinelLite

Đặc tả gốc: [docs/Prompt-SentinelLite-hoan-thien-san-pham-v3.md](docs/Prompt-SentinelLite-hoan-thien-san-pham-v3.md) (nguồn sự thật cho yêu cầu).
Mockup bố cục: [docs/SentinelLite-v2-Mockup-Flow.png](docs/SentinelLite-v2-Mockup-Flow.png). Khi mockup và đặc tả v3 lệch nhau (.NET 8, <60MB, <5s), **đặc tả v3 thắng**.
Kiến trúc: [docs/architecture.md](docs/architecture.md).

## Sản phẩm
- App desktop WPF tiếng Việt, quét **máy cục bộ** Windows 11 x64 (tương thích Windows 10 22H2 x64). Không hỗ trợ Windows Server.
- KHÔNG phải antivirus/EDR: không kernel driver, không chặn thời gian thực, không thay Defender.
- Không telemetry, không tài khoản. Chỉ kết nối ra: CISA KEV, NVD API 2.0, OSV.dev (chỉ sản phẩm có ecosystem trong catalog), feed NCSC do người dùng cấu hình, trang tải chính thức do người dùng bấm.
- Non-goals v1: quét nhiều máy, Windows Service thường trú, tự khởi động cùng Windows, Electron/WebView2, dump credential, bypass Defender/UAC, sửa/xóa file hệ thống, tự kill/disable/patch khi chưa xác nhận.

## Công nghệ
- .NET 10 LTS (SDK ghim trong global.json), WPF, CommunityToolkit.Mvvm, Microsoft.Extensions.DependencyInjection, Microsoft.Data.Sqlite, Serilog (rolling, 7 ngày), xUnit v3 (Microsoft.Testing.Platform).
- Không thư viện biểu đồ: vẽ bằng WPF Shapes.
- Phiên bản gói quản lý tập trung ở `Directory.Packages.props`; chỉ nguồn nuget.org (`nuget.config`).
- `Nullable` bật, **warnings as errors**, analyzers `latest-recommended`.

## Phân tầng (không được phá)

**Ràng buộc đa nền tảng (người dùng chốt 2026-12-16):** `SentinelLite.Core` và `SentinelLite.Data` **không được tham chiếu API riêng của Windows**
(registry, P/Invoke, COM/ProgID, WMI, `Microsoft.Win32.*`, `System.Management`, WPF…) và không mang khái niệm riêng Windows trong model/hợp đồng
(winget, UAC, SMBv1, catalog .cat…). Mọi thứ riêng hệ điều hành đi qua **interface trong Core**, hiện thực ở `SentinelLite.Infrastructure.Windows`,
để v2 thêm `SentinelLite.Infrastructure.Linux` mà **không sửa Core**. Được bảo vệ bởi: TFM `net10.0` (không `-windows`) + analyzer CA1416 (lỗi build)
+ `tests/.../Architecture/PlatformNeutralityTests.cs` (soi metadata: assembly ref, type ref, ImplMap P/Invoke, ProgID).
Dữ liệu catalog dùng `packageIds` theo trình quản lý gói (`"winget"`, sau này `"apt"`), Core không biết tên trình quản lý nào.

| Project | Vai trò | Được phụ thuộc |
|---|---|---|
| `SentinelLite.Core` (net10.0) | model, risk engine, catalog, version comparer, interface provider/nền tảng | không gì riêng hệ điều hành |
| `SentinelLite.Infrastructure.Windows` | Win32 P/Invoke, registry, Task Scheduler COM, WUA, IP Helper, winget, UAC elevator + hợp đồng elevated-action, luật rủi ro riêng Windows | Core |
| `SentinelLite.Data` (net10.0) | SQLite: migration, repository | Core – không gì riêng hệ điều hành |
| `SentinelLite.App` (WPF) | UI MVVM, DI, nhánh `--elevated-action` | tất cả |
| `SentinelLite.Tests` | xUnit, fake provider | tất cả |

## Quy tắc an toàn bắt buộc
1. App chạy `asInvoker`. Đọc thiếu quyền → "Không đủ quyền đọc", không phải rủi ro.
2. Nâng quyền chỉ qua `SentinelLite.App.exe --elevated-action <file.json>` (Verb=runas). Nhánh này rẽ trong `Program.Main` **trước** WPF/DI/mutex.
3. Elevator coi file lệnh là KHÔNG tin cậy: allowlist `ElevatedActionKind` cố định, schema chặt (trường lạ → từ chối), nonce dùng một lần + hạn 2 phút + xóa ngay sau khi đọc, kiểm chứng lại đối tượng (PID + start time + path), chặn tiến trình lõi (lsass, csrss, smss, wininit…), tự hiện hộp thoại xác nhận cuối, file kết quả tên ngẫu nhiên kèm nonce, **không ghi SQLite**.
4. Lệnh ngoài: `ProcessStartInfo.ArgumentList`, không nối chuỗi shell. Package ID chỉ lấy từ catalog đã kiểm chứng (`ResolveVerifiedPackageId("winget", …)`), không từ feed/registry. Winget chạy quyền user, không qua elevator.
5. Feed: chỉ HTTPS, giới hạn dung lượng, timeout, kiểm Content-Type; XML tắt DTD/XXE; dữ liệu feed không bao giờ được thực thi.
6. Mask password/token/secret/key trong command-line ở UI, log, DB, báo cáo. NVD API key lưu Windows Credential Manager, không log.
7. Mọi hành động thay đổi hệ thống: xác nhận + audit log (không secret). Hardening: backup trước, idempotent, rule firewall tiền tố `SentinelLite-`, hoàn tác + kiểm chứng lại; không sửa mục do Group Policy quản lý.
8. Chữ ký số: 5 trạng thái, lỗi kiểm tra → `Unknown`, **không bao giờ** gộp thành `Unsigned`.
9. CVE: chỉ `Confirmed` (catalog đã kiểm chứng CPE + so được phiên bản) mới kết luận và mới có "Vá ngay". KEV chỉ gắn khi CVE Confirmed trùng cveID.
10. Catalog: CPE/Winget ID/URL **không viết theo trí nhớ**. Thêm/sửa mục → chạy `dotnet run tools/VerifyCatalog.cs` và commit cả báo cáo `docs/catalog-verification-report.md`.

## Kiểm thử
- `dotnet build SentinelLite.slnx` phải sạch (0 warning).
- `dotnet test --solution SentinelLite.slnx` – báo số đạt/trượt thật.
- Test tích hợp chạm hệ thống thật chỉ chạy khi đặt biến môi trường `SENTINELLITE_INTEGRATION=1`.
- **Không bao giờ** chạy thử kill/disable/hardening/patch trên máy thật của người dùng – chỉ fake/mock hoặc máy ảo snapshot.

## Dữ liệu cục bộ
`%LocalAppData%\SentinelLite\` (DB `sentinellite.db`, `Logs\`, `Backups\`, `Elevation\`, `Reports\`). DB hỏng → đổi tên `.bak-yyyyMMddHHmmss`, tạo mới, báo người dùng.

## Quy trình
Giai đoạn 1 (khởi tạo) → dừng chờ xác nhận kiến trúc → Giai đoạn 2–5 chạy liên tục. Mỗi giai đoạn: build + test + commit. Không tuyên bố hoàn thành tính năng chưa chạy kiểm chứng; số đo hiệu năng chưa đo ghi "chưa đo".
