# Changelog

## [Unreleased]

### Giai đoạn 3: Threat intel, vá lỗi, hardening (2026-12-16)
- **Đối chiếu CVE (D4)**: `VersionComparer` (đoạn số/chữ, số lớn), `CpeName` (CPE 2.3 có escape), chuẩn hóa phiên bản theo `versionScheme` (Java 8 `8.0.4210.x` → `1.8.0` update 421; Office không so dải), `NvdConfigurationEvaluator` (AND/OR, negate, vulnerable, 4 loại cận, `target_sw`, nút nền tảng qua `IPlatformIdentity`), `SoftwareMatcher` (Confirmed/Probable kèm lý do), `VulnerabilityAssessor` (bỏ CVE Rejected; KEV chỉ khi Confirmed).
- **Nguồn dữ liệu**: `SafeHttpClient` (chỉ HTTPS kể cả sau chuyển hướng, giới hạn dung lượng sau giải nén, timeout, Content-Type), `NvdClient` (`virtualMatchString`, 1000/trang, đồng bộ tăng dần `lastMod`, thử lại 403/429/5xx, rate limit cửa sổ trượt, API key qua header), `KevClient`, `FeedParser` RSS/Atom (cấm DTD, không resolver, chỉ văn bản, liên kết http/https). `ThreatIntelService`: nguồn lỗi không chặn nguồn khác, ghi trạng thái từng nguồn, tự đồng bộ sau 12 giờ, đối chiếu offline từ cache.
- **NCSC (D11)**: không có feed RSS/Atom chính thức ổn định → mặc định trống/tắt, người dùng tự nhập URL.
- **Điểm bảo mật**: `SecurityScoreCalculator` đúng bảng §9 (KEV −15 thay cho mức CVSS; khử trùng theo file/CVE; `CriticalGap` −10 cho "không có AV" và "tắt cả 3 profile firewall").
- **Vá lỗi**: `PatchCoordinator` (chỉ Confirmed + Package ID catalog đã kiểm chứng; đọc lại phiên bản sau vá → `NotVerified` nếu không tăng; "vá tất cả" tuần tự), `WingetPackageUpdater` (`--source winget`, mã thoát đối chiếu bằng `winget error`), `WindowsUpdateClient` (tìm quyền user; cài trong elevator chỉ các UpdateID đã chọn).
- **Hardening**: `HardeningFixer` cho DisableSmbV1 / EnableUac / BlockRdpExternal; backup đáng tin cậy trong HKLM (D12) + bản sao trong `Backups\`; nối vào `ElevatedActionHost`.
- Windows: `WindowsPlatformIdentity`, `WindowsCredentialStore` (Credential Manager, `SentinelLite/NVD`).
- Data: `SqliteThreatIntelStore` (NVD/KEV/NCSC/trạng thái nguồn, xóa cache), `CveMatchRepository`, `PatchHistoryRepository` (che secret trong log), `BackupHistoryRepository`.
- Test: 516 đạt, 4 bỏ qua (integration) – 150 test mới (dữ liệu NVD giả lập `CVE-2099-*`, HTTP handler giả, runner winget giả, registry/firewall/kho backup giả – **không** vá/hardening thật). Kiểm chứng chỉ đọc trên máy dev (`SENTINELLITE_INTEGRATION=1`): WUA search 27 s (3 bản chưa cài), nhận diện Windows 10 22H2, đọc registry/firewall/Credential Manager.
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
