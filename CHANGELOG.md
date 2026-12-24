# Changelog

## [1.0.0] – 2026-12-24

### Phát hành công khai (2026-12-24)
- **Mã nguồn mở theo giấy phép MIT.** Thêm `LICENSE`, `THIRD-PARTY-NOTICES.txt` (đi kèm cả bản ZIP và bộ cài), `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, mẫu issue/pull request, README tiếng Anh, trang giới thiệu (`site/`).
- **Giao diện**: cột "Rủi ro" ở màn hình Tiến trình không còn bị cắt mất điểm ("Nghiêm trọng (105)"); cột Loại/PID rút gọn bằng dấu … và có chú giải; thanh cuộn tối thay cho thanh cuộn trắng; thêm biểu tượng ứng dụng.
- **Bộ cài**: cài và gỡ im lặng không còn chờ hộp thoại; hiện giấy phép khi cài.
- **Tự động hóa**: GitHub Actions build + test mỗi lần đẩy mã; đẩy tag `v*` thì dựng ZIP + bộ cài, thử cài/gỡ trên máy ảo, tính SHA-256, chứng thực nguồn gốc và tạo bản phát hành.
- **Ảnh màn hình** tạo từ dữ liệu hư cấu (`DemoScreenshots`, opt-in), không chụp máy thật.

### Tài liệu người dùng, sửa nút hủy vá (2026-12-24)
- **Tài liệu**: [giới thiệu phần mềm](docs/gioi-thieu-san-pham.md) và [hướng dẫn sử dụng](docs/huong-dan-su-dung.md), kèm bản Word `docs/SentinelLite-Gioi-thieu.docx`, `docs/SentinelLite-Huong-dan-su-dung.docx`. Bản Word được tạo từ bản Markdown.
- **Sửa "Hủy phần còn lại"**: trước đây nút này dừng luôn winget đang chạy, có thể để lại bản cài dở dang. Nay phần mềm đang cập nhật được cài xong, chỉ bỏ qua các mục chưa tới lượt. Thêm nút **"Dừng ngay"** (có cảnh báo và xác nhận) để ngắt winget bị treo.
- **Sửa mất kết quả vá khi hủy**: hủy đúng lúc đang đọc lại phiên bản không còn làm mất báo cáo và lịch sử vá; không dừng được trình cài đặt chạy quyền quản trị cũng không còn gây lỗi chưa xử lý.
- **Màn hình Giới thiệu**: nói rõ tên chuẩn (CPE) của phần mềm trên máy có trong catalog được gửi tới NVD, không kèm phiên bản. Câu cũ "Không gửi danh sách phần mềm" dễ gây hiểu nhầm.
- Test: **565 – 561 đạt, 0 trượt, 4 bỏ qua** (tích hợp, opt-in). Chưa chạy hủy với winget thật (theo quy tắc không vá thật trên máy người dùng).
- ZIP portable đóng gói lại: SHA-256 `69CA1134E95995B4881B1B04D82C07EEDD73A144B37BAA85B8A459FEB927DDD2`.

### Giai đoạn 5: Đóng gói, đo hiệu năng, nghiệm thu (2026-12-24)
- **Đóng gói**: `build/package.ps1` – publish Release win-x64 framework-dependent → `artifacts/publish` (27 file, 4,6 MB), ZIP portable `SentinelLite-1.0.0-win-x64-portable.zip` (2,2 MB, SHA-256 `88448EF47C8B507D220BD0A66BE5B1096479E6CE60CE5C413FDF4F29F15CE047`), gọi ISCC nếu có. `installer/SentinelLite.iss` (Inno Setup 6): x64, Windows 10 22H2+, kiểm tra .NET 10 Desktop Runtime và mở trang tải chính thức nếu thiếu, khi gỡ xóa rule `SentinelLite-BlockRDP-External` + khóa backup HKLM, giải thích các thay đổi SMBv1/UAC được giữ lại. **Installer chưa được build** (máy dev không có Inno Setup). Chưa ký số – bước phát hành riêng.
- **Bộ nhớ**: lần đo sạch đầu tiên idle 184,5 MB (**chưa đạt** ≤ 120 MB). Thêm `MemoryTrim`: 3 giây sau khi quét/đối chiếu xong chạy một GC nén (Aggressive, nén LOH). Đo lại (Release, Private WS): idle **49,2 MB**, đỉnh khi quét nhanh **181,8 MB**, chuỗi quét sâu + đồng bộ NVD đỉnh **186,7 MB**, sau đó 51,9 MB. Đã thử tắt concurrent GC: idle 94 MB nhưng đỉnh 251 MB → không dùng.
- **Thời gian quét** (Release, test tích hợp chỉ đọc): cache lạnh 17,1 s, cache ấm 5,3 s; trong app 5,5 s. Quét nhanh trùng lúc đồng bộ NVD: 12,5 s.
- **Tự đồng bộ**: không thử lại trong vòng 1 giờ sau lần thử gần nhất (trước đây một nguồn lỗi kéo dài – KEV 403 – làm mỗi lần mở app lại đồng bộ toàn bộ); điều kiện "quá 12 giờ" xét cả KEV và NVD.
- **UI**: nút "Hủy tìm" khi tìm bản cập nhật Windows; nút "Mở thư mục chứa file" ở màn hình Tiến trình (explorer.exe, `ArgumentList`).
- `build/measure-memory.ps1`: lấy mẫu Private WS mỗi giây qua `Win32_PerfRawData` (bộ đếm Formatted trả số cũ).
- [docs/acceptance-report.md](docs/acceptance-report.md): đối chiếu từng tiêu chí đặc tả với bằng chứng.
- Build: 0 warning. Test: **561 – 557 đạt, 0 trượt, 4 bỏ qua** (tích hợp, opt-in).
- **Vấn đề còn mở**: CISA KEV trả HTTP 403/timeout trên mạng máy dev (chưa có dữ liệu KEV thật); mọi số đo trên Windows 11 chưa đo; installer chưa build; chưa kiểm tra bằng mắt ở 1366×768/DPI cao; quét nhanh trùng lúc đồng bộ NVD > 10 s.
### Giai đoạn 4: Giao diện, báo cáo (2026-12-24)
- **Khởi động & độ bền**: composition root DI duy nhất (`AppServices`, `ValidateOnBuild`); Serilog file theo ngày giữ 7 file; bắt ngoại lệ toàn cục (log + thông báo tiếng Việt, không tắt im lặng); kiểm tra OS (Server/không x64 → thoát; Windows 10 cũ hơn 22H2 → cảnh báo, D13); DB hỏng → `.bak-…` + thông báo trên đầu cửa sổ; cảnh báo catalog lỗi hoặc quá 90 ngày; single-instance như cũ.
- **Màn hình** (MVVM, CommunityToolkit): Dashboard (đồng hồ điểm vẽ bằng WPF Shapes, bấm xem từng khoản trừ và công thức; thẻ dịch vụ chạy ngầm rủi ro cao / CVE đã xác nhận / cổng mở / RAM-CPU của chính app; dải cảnh báo KEV; Quét nhanh/sâu/Hủy; thời điểm quét và đồng bộ), Dịch vụ & Tiến trình (tìm kiếm, 5 chip lọc có đếm, DataGrid ảo hóa, gộp tiến trình cùng file, panel lý do chấm điểm, Kết thúc/Dừng/Vô hiệu hóa/Whitelist), Lỗ hổng & Bảo mật (trạng thái CISA KEV/NVD/NCSC + Đồng bộ ngay, CVE Confirmed với "Vá ngay (winget)" hoặc "Mở trang tải chính thức", "Vá tất cả khẩn cấp" có danh sách xác nhận một lần + nhật ký + hủy, Probable tách riêng, hardening Khắc phục nhanh/Hoàn tác/"Do chính sách tổ chức quản lý", Windows Update tìm/cài, tin NCSC, phần mềm đã cài có lọc thành phần hệ thống), Cổng mạng (TCP/UDP, LISTENING/ESTABLISHED, chỉ kết nối ra ngoài, tìm cổng/PID/IP, đóng kết nối TCP IPv4, xem tiến trình), Cài đặt (tự đồng bộ, NVD API key qua PasswordBox → Credential Manager, URL NCSC chỉ HTTPS, whitelist, sao lưu + hoàn tác, thư mục dữ liệu, xóa cache, nhật ký hành động, lịch sử vá), Giới thiệu (không phải antivirus/EDR, nguồn dữ liệu = endpoint thật trong mã, câu NVD nguyên văn, quyền riêng tư).
- **Báo cáo**: JSON `schemaVersion` 1 và HTML một file (CSP chặn script, không tài nguyên ngoài, mọi giá trị được encode, in được); cảnh báo dữ liệu nhạy cảm trước khi lưu; ghi audit (D14).
- **Sửa phát hiện khi chạy thật**: đối chiếu lại sau đồng bộ trước đây không lưu `CveMatches`/điểm → nay ghi đè kết quả của lần quét hiện tại; log tóm tắt mỗi lần đồng bộ/đối chiếu.
- Test: 553 đạt, 4 bỏ qua (integration) – 37 test mới cho App (báo cáo chống XSS + mask secret, hiển thị chữ ký, gộp/lọc tiến trình, lọc mạng, điều kiện Vá ngay/khẩn cấp, URL an toàn, kiểm tra OS, cảnh báo catalog, ViewModel, nạp XAML mọi màn hình ở 1366×768).
- **Chạy thử thật trên máy dev** (chỉ đọc, không bấm hành động nào): quét nhanh lần đầu 17,7 s (441 file kiểm chữ ký), lần sau 12,5 s (406 trúng cache, Debug); đồng bộ NVD 16 sản phẩm / 14.778 CVE ~3 phút không API key (gặp 429 và tự thử lại thành công); đối chiếu ra 85 CVE đã xác nhận, 9 cần xác minh, điểm 65; đóng app sạch.
- **Vấn đề còn mở**:
  - CISA KEV trả **HTTP 403** cho yêu cầu của app trên mạng của máy dev; chưa xác định nguyên nhân. App báo lỗi nguồn này, các nguồn khác vẫn chạy, nhưng hiện **chưa có dữ liệu KEV** nên chưa kiểm chứng được cảnh báo KEV trên máy thật (đã có test với dữ liệu giả).
  - RAM (working set, bản Debug) sau quét + đồng bộ là 300–390 MB, **vượt xa** mục tiêu ≤ 120 MB idle (D2). Đo và tối ưu bản Release ở Giai đoạn 5.
  - Quét nhanh khi cache ấm 12,5 s (Debug) vẫn **chưa đạt** ≤ 10 s; đo lại bản Release ở Giai đoạn 5.
  - Chưa kiểm tra bằng mắt bố cục ở 1366×768/125–150% DPI (test chỉ kiểm tra nạp và dàn trang); kill/disable/hardening/vá **không** được chạy thật theo quy tắc an toàn.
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
