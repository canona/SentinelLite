# Changelog

## [Unreleased]

### Giai đoạn 2: Quét lõi + elevator (2026-12-16)
- **Ràng buộc đa nền tảng (D9)**: Core/Data `net10.0`, không API riêng Windows; luật bảo mật riêng Windows (đường dẫn, masquerade, mẫu command-line, tiến trình/dịch vụ lõi, PID dành riêng) nằm trong `WindowsSecurityProfile` sau `IPlatformSecurityProfile`.
- Module 1: provider tiến trình (Toolhelp + NtQueryInformationProcess), dịch vụ (SCM + ServiceDll), scheduled task (COM, gồm COM handler qua InprocServer32 hoặc AppID→LocalService), Run/RunOnce (64/32-bit), thư mục Startup (.lnk).
- Chữ ký số: WinVerifyTrust embedded → catalog hệ thống → catalog của gói MSIX; không truy cập mạng (cache-only, không kiểm tra thu hồi online); lỗi → `Unknown`.
- `RiskEngine` theo đặc tả + quyết định D10 (trần file Microsoft/thư mục hệ thống không che CMD_SUSPICIOUS); `SecretMasker`; whitelist (path + SHA-256 + signer, hết hạn).
- `ScanOrchestrator`: Quick (cache theo stat, không băm lại) / Deep (băm + kiểm lại toàn bộ), song song có giới hạn, timeout từng file, nguồn lỗi không làm hỏng cả lần quét.
- Module 2–3 (đọc): inventory 4 nguồn Uninstall, 8 mục hardening (Windows Update, Defender/AV, Firewall, UAC, SMBv1, RDP + rule firewall, BitLocker, Secure Boot), bảng TCP/UDP v4/v6 + cờ rủi ro mạng.
- Data: repository cache chữ ký, whitelist, audit (che secret), settings, lịch sử quét (giữ 30 lần).
- **Elevator** đầy đủ: parser JSON chặt, file system an toàn theo handle (chống junction/symlink/hard link), sổ nonce HKLM, kiểm chứng lại đối tượng, hộp thoại xác nhận cuối MessageBoxW, client `runas` + kiểm nonce kết quả, `WindowsPrivilegedActionService`. Hardening/WUA nối ở Giai đoạn 3.
- Sửa sau lần quét thật (chỉ đọc) trên máy dev: `rundll32 /d x.dll` lấy nhầm `/d` làm DLL; giá trị Run rỗng bị liệt kê; ngưỡng base64 của `-EncodedCommand` quá cao (16 → 8).
- Test: 366 đạt, 1 bỏ qua (integration, cần `SENTINELLITE_INTEGRATION=1`). Mọi test hành động thay đổi hệ thống dùng thao tác giả.
- Đo sơ bộ (Debug, máy dev Windows 10 22H2, chưa tối ưu): Quét nhanh lần đầu 15,1 s (444 file kiểm chữ ký), lần sau 5,3 s (442 trúng cache). Lần đầu **chưa đạt** mục tiêu ≤ 10 s; đo lại bản Release ở Giai đoạn 5.

### Giai đoạn 1: Khởi tạo (2026-12-16)
- Solution .NET 10: `SentinelLite.Core`, `SentinelLite.Infrastructure.Windows`, `SentinelLite.Data`, `SentinelLite.App` (WPF), `SentinelLite.Tests` (xUnit v3).
- Build chung: Nullable, warnings as errors, analyzers latest-recommended, Central Package Management, chỉ nguồn nuget.org.
- Core: model miền (chữ ký 5 trạng thái, risk, finding, inventory, hardening, network, CVE), interface provider, hợp đồng elevated-action (allowlist enum, nonce, hạn 2 phút), model + validator catalog.
- Data: schema SQLite v1 (17 bảng), migration theo `user_version`, WAL + foreign_keys, cách ly DB hỏng sang `.bak-timestamp`.
- App: `Program.Main` rẽ nhánh `--elevated-action` trước WPF/DI/mutex; manifest `asInvoker`, PerMonitorV2 DPI; single-instance; khung cửa sổ tối.
- `catalog/product-catalog.json`: 32 sản phẩm, kiểm chứng bằng `tools/VerifyCatalog.cs` (winget show, NVD CPE/CVE API, HTTPS).
- Tài liệu: README, CLAUDE.md, docs/architecture.md, docs/product-catalog.md.
