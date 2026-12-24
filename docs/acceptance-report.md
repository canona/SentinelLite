# Báo cáo nghiệm thu SentinelLite 1.0.0

Đối chiếu từng tiêu chí trong [Prompt-SentinelLite-hoan-thien-san-pham-v3.md](Prompt-SentinelLite-hoan-thien-san-pham-v3.md).
Trạng thái: **Đạt** (đã chạy kiểm chứng) · **Đạt (fake)** (kiểm chứng bằng test với thao tác giả, theo quy tắc không chạy thật trên máy người dùng) · **Chưa đạt** · **Chưa đo** · **Một phần**.

## 1. Môi trường kiểm chứng

| | |
|---|---|
| Máy | Windows 10 Home Single Language 22H2 (build 19045) x64, Intel Core i7-6700 (4 nhân/8 luồng), RAM 15,9 GB |
| Lệch so với đặc tả | Đặc tả yêu cầu đo trên **Windows 11**, RAM 16 GB. Chưa có máy Windows 11 → mọi số đo dưới đây là trên Windows 10 22H2. Trên Windows 11: **chưa đo**. |
| SDK | .NET SDK 10.0.405 (`global.json`) |
| Ngày | 2026-12-24 |

## 2. Build & test

| Tiêu chí | Kết quả | Bằng chứng |
|---|---|---|
| Build sạch không warning | **Đạt** | `dotnet build SentinelLite.slnx` → 0 Warning(s), 0 Error(s) (warnings as errors, analyzers latest-recommended) |
| Chạy toàn bộ test, báo số thật | **Đạt** | `dotnet test --solution SentinelLite.slnx` → 566 test: 561 đạt, 0 trượt, 5 bỏ qua (4 tích hợp, 1 bộ tạo ảnh màn hình) – §9. Cùng kết quả trên máy ảo GitHub Actions (Windows Server 2025) |
| Test tích hợp chỉ chạy khi opt-in | **Đạt** | 4 test `Integration/*` bỏ qua trừ khi `SENTINELLITE_INTEGRATION=1`; cả 4 chỉ đọc |
| Không chạy kill/disable/hardening/patch trên máy thật | **Đạt** | Các hành động này chỉ được test bằng runner/registry/firewall/elevator giả (`Hardening/`, `Patching/`, `Elevation/`). Khi chạy thử app không bấm hành động nào. |
| Unit test: risk scoring, catalog/CPE + mức tin cậy, parse KEV/NVD bằng dữ liệu mẫu, mask secret, điểm bảo mật, whitelist mất hiệu lực khi đổi hash | **Đạt** | `Core/RiskEngineTests`, `Vulnerabilities/*`, `ThreatIntel/*` (`TestData/nvd-page-synthetic.json`, KEV mẫu), `Core/SecretMaskerTests`, `Core/SecurityScoreTests`, `Core/WhitelistMatcherTests` |

## 3. Hiệu năng (đo thật)

Cách đo:
- **Thời gian quét**: test tích hợp chỉ đọc `RealMachineScanTests` chạy bản **Release** với CSDL tạm mới (cache lạnh rồi ấm), cùng mã `ScanOrchestrator` của app:
  `SENTINELLITE_INTEGRATION=1 dotnet test --project tests/SentinelLite.Tests -c Release -- --filter-class SentinelLite.Tests.Integration.RealMachineScanTests`.
  Thêm số đo trong log của app (`%LocalAppData%\SentinelLite\Logs`, dòng `Quét "Quick" xong … ms`).
- **RAM**: Private Working Set = `Win32_PerfRawData_PerfProc_Process.WorkingSetPrivate` (bộ đếm "Working Set - Private" của Task Manager) của bản publish Release,
  lấy mẫu mỗi giây bằng `build/measure-memory.ps1` từ lúc khởi động (app mở Dashboard và tự quét nhanh). Đo quét sâu: cùng cách, bấm nút "Quét sâu" qua UI Automation ở giây 26.

| Mục tiêu | Số đo | Kết quả |
|---|---|---|
| Quick Scan cache lạnh ≤ 30 s | 17,1 s (Release, 433 file kiểm chữ ký); 17,7 s trong app bản Debug | **Đạt** |
| Quick Scan cache ấm ≤ 10 s | 5,3 s (Release, test); 6,0 s trong app Release lúc mở. Lặp lại trong app khi đồng bộ NVD đang chạy song song: 12,5 s | **Đạt** khi chạy riêng; **chưa đạt** khi trùng lúc đồng bộ NVD (tranh CPU/đĩa) |
| Idle sau khi mở Dashboard ≤ 120 MB (Private WS) | **49,2 MB** (trung bình 10 giây cuối của chuỗi 150 giây sau quét nhanh, ổn định 42–49 MB); **51,9 MB** sau quét sâu + đồng bộ NVD 16 CPE | **Đạt** (sau sửa ở §3.1; trước sửa: 184,5 MB – chưa đạt) |
| Khi quét ≤ 250 MB | Đỉnh **181,8 MB** (quét nhanh + đối chiếu CVE); đỉnh **186,7 MB** trong chuỗi quét sâu + đồng bộ NVD (330 giây) | **Đạt** |
| UI không đơ khi quét | Quét chạy ngoài UI thread (`ScanOrchestrator` async + `Parallel.ForEachAsync`), bảng dùng virtualization; người dùng thao tác được trong lúc quét sâu khi chạy thử | Đạt (quan sát, không có số đo độ trễ) |

### 3.1 Ghi chú đo RAM
- **Lần đo sạch đầu tiên (trước sửa) không đạt**: đỉnh 194 MB lúc đối chiếu CVE, sau đó đứng yên ~184,5 MB khi nghỉ – GC giữ lại heap đã cấp cho đỉnh tải.
  Số 101,6 MB ghi trong bản nháp trước đó lấy sau một phiên dài (Windows đã trim working set) nên không phải số idle sạch – đã bỏ.
- **Sửa**: `MemoryTrim` (`src/SentinelLite.App/Services/MemoryTrim.cs`) – 3 giây sau khi quét/đối chiếu lại xong, chạy một lần GC nén
  (`GCCollectionMode.Aggressive`, nén cả LOH) để trả bộ nhớ về hệ điều hành. Không đổi dữ liệu, chỉ ảnh hưởng bộ nhớ.
- Đã thử thêm `ConcurrentGarbageCollection=false`: idle 94,2 MB nhưng đỉnh lên 251,3 MB (vượt 250) → **không dùng**, giữ GC mặc định.
- Chuỗi số liệu: `artifacts/memory-idle-3.csv` (quét nhanh), `artifacts/memory-deep.csv` (quét sâu) – không commit (thư mục `artifacts/` bị bỏ qua). Thời gian trong các lần đo này: quét nhanh 5,5 s (ấm), quét sâu 9,6 s + đồng bộ 1,5 phút.
- `Win32_PerfFormattedData` cho giá trị cũ không đổi → chỉ dùng `Win32_PerfRawData`.
- Bản Debug đo bằng Working Set tổng (không phải Private WS) cho 300–390 MB khi đang đồng bộ NVD; Private WS bản Release trong lúc đồng bộ ở mức 63–74 MB.
- Đo idle trong lúc người dùng mở các màn hình khác (Tiến trình ~800 dòng): chưa đo riêng.

## 4. Bối cảnh, non-goals, quyền

| Tiêu chí | Kết quả | Bằng chứng |
|---|---|---|
| Giao diện tiếng Việt, chỉ quét máy cục bộ | Đạt | Toàn bộ chuỗi UI tiếng Việt; không có chức năng quét từ xa |
| Không telemetry/tài khoản; chỉ kết nối CISA KEV, NVD, NCSC (nếu cấu hình), trang tải khi bấm | Đạt | Endpoint duy nhất trong mã: `NvdClient.BaseUrl`, `KevClient.FeedUri`; NCSC lấy từ Cài đặt (HTTPS); `Browser.Open` chỉ mở URL HTTPS do người dùng bấm. Chỉ chuỗi CPE công khai được gửi đi. OSV: không dùng (D6) |
| Không phải AV/EDR – ghi trong README và Giới thiệu | Đạt | README "Giới hạn", màn hình Giới thiệu, chân trang báo cáo HTML |
| Không Windows Service, không tự khởi động cùng Windows | Đạt | Không có service/Run key; installer không tạo mục khởi động |
| Không Electron/WebView2 | Đạt | Chỉ WPF |
| `asInvoker`; thiếu quyền → "Không đủ quyền đọc", không tính rủi ro | Đạt | `app.manifest`; `SignatureInfo.Inaccessible` → `Display.Signature` = "Không đủ quyền đọc"; lần quét thật: 158 tiến trình không đủ quyền đọc đều ở `Unknown`, không bị coi là Unsigned |
| Nâng quyền qua `--elevated-action` + runas, rẽ trong `Main` trước WPF/DI/mutex; từ chối UAC → hủy êm | Đạt (fake + code) | `Program.Main`; `ElevatedActionClient` (UAC bị từ chối → `Cancelled`, `ActionService` chỉ ghi "Đã hủy.") |
| Chống lợi dụng elevator (6 điểm) | Đạt (fake) | `Elevation/*Tests`: allowlist enum, trường lạ, nonce một lần + 2 phút + xóa file, kiểm chứng lại PID + start time + path, chặn tiến trình lõi, hộp thoại xác nhận cuối, tên kết quả ngẫu nhiên + nonce, elevator không mở SQLite |
| Winget chạy quyền user, ArgumentList, Package ID chỉ từ catalog đã kiểm chứng | Đạt (fake) | `WingetPackageUpdater` + `PatchingTests` (ID ngoài catalog → `Refused`, regex ID) |
| Feed: HTTPS, giới hạn dung lượng, timeout, Content-Type, tắt DTD/XXE | Đạt | `SafeHttpClient`, `FeedParser` + `ThreatIntelTests` |
| Mask secret trong UI, log, DB, báo cáo | Đạt | `SecretMasker` dùng ở provider, audit, patch history, báo cáo (test: báo cáo không chứa `hunter2`/`abc123`) |
| Audit log mọi hành động thay đổi hệ thống | Đạt | `ActionService.RunAsync`, whitelist, NCSC URL, key NVD, xuất báo cáo, xóa cache |
| Dữ liệu ở `%LocalAppData%\SentinelLite\` | Đạt | `AppPaths`; đã tạo khi chạy thử |

## 5. Module 1–3

| Tiêu chí | Kết quả | Bằng chứng |
|---|---|---|
| Quét services / tasks / Run (32/64) / Startup / processes | Đạt | Lần quét thật: 286 tiến trình, 303 dịch vụ, 183 tác vụ, 17 mục khởi động |
| Chữ ký 5 trạng thái, lỗi → Unknown, có signer | Đạt | Quét thật: ValidEmbedded/ValidCatalog/Unsigned/Unknown; `Windows/AuthenticodeVerifierTests` (file hệ thống ký catalog thật + file unsigned tự tạo) |
| Cache chữ ký theo path + size + mtime + SHA-256 | Đạt | Quét ấm: 431/433 trúng cache |
| Risk scoring đúng trọng số, hiển thị lý do | Đạt | `RiskEngineTests`; panel "Lý do chấm điểm" |
| Whitelist bộ ba + hết hạn + mất hiệu lực khi đổi hash | Đạt | `WhitelistMatcherTests` |
| Hành động: xem chi tiết, mở thư mục, kill (chặn lõi), dừng/vô hiệu hóa service (lưu start type cũ), whitelist | Đạt (fake) | `ProcessesView`; `ActionGuard` + elevator tests; kill/disable không chạy thật |
| svchost ServiceDll, NtQueryInformationProcess, Task Scheduler COM, CryptCATAdmin | Đạt | Provider tương ứng + test tích hợp chỉ đọc |
| Inventory Uninstall HKLM/HKCU 32/64, khử trùng, bộ lọc thành phần hệ thống | Đạt | `UninstallInventoryProvider`; checkbox "Hiện thành phần hệ thống" |
| Hardening 8 mục, Đạt/Chưa đạt/Không xác định + bằng chứng + cách sửa; Group Policy → "Do chính sách tổ chức quản lý" | Đạt | Quét thật đủ 8 mục; `ManagedByPolicy` tắt nút sửa |
| Phân biệt "Defender tắt vì có AV khác" | Đạt | `WindowsHardeningProvider` đọc Security Center; `CriticalGap` chỉ khi không có AV |
| Mạng: IP Helper TCP/UDP v4/v6, bộ lọc, cờ, đóng TCP có xác nhận, UDP không có nút đóng | Đạt (đóng: fake) | `IpHelperNetworkProvider`; `NetworkRowTests` |

## 6. Module 4

| Tiêu chí | Kết quả | Bằng chứng |
|---|---|---|
| Catalog ≥ 30 sản phẩm, kiểm chứng (không viết theo trí nhớ) | Đạt | 32 sản phẩm: 30 `verified`, 2 `partial`; CPE kiểm chứng 28, winget 29, URL 30 – [catalog-verification-report.md](catalog-verification-report.md) |
| Confirmed/Probable/Unknown; chỉ Confirmed có "Vá ngay" và tính điểm | Đạt | `SoftwareMatcher`, `CveRow.CanPatch`, `SecurityScoreCalculator`; máy thật: 85 Confirmed, 9 Probable |
| So sánh phiên bản theo đoạn; đánh giá cấu hình NVD (D4); phân trang | Đạt | `VersionComparer`, `NvdConfigurationEvaluator` + test dữ liệu mẫu |
| Dòng NVD bắt buộc ở Giới thiệu và báo cáo | Đạt | `ReportBuilder.NvdNotice`; test HTML/JSON |
| NVD: key trong Credential Manager, rate limit 5/50, retry, cache theo CPE, đồng bộ tăng dần, nhãn "dữ liệu lúc …" | Đạt | Đồng bộ thật 16 CPE / 14.778 CVE ~3 phút, gặp HTTP 429 và tự thử lại thành công; trạng thái nguồn hiển thị trên màn hình Lỗ hổng |
| CISA KEV: tải JSON chính thức, gắn nhãn chỉ khi Confirmed trùng cveID | **Một phần** | Logic đạt (test). Trên mạng máy dev, URL chính thức trả **HTTP 403**, lần sau quá thời gian chờ 60 s → **chưa có dữ liệu KEV thật**. App báo lỗi nguồn, các nguồn khác vẫn chạy. Nguyên nhân chưa xác định (không đổi User-Agent giả trình duyệt để lách) |
| OSV chỉ cho sản phẩm có ecosystem | Đạt (không dùng) | D6: chưa có ánh xạ rõ ràng nên OSV tắt |
| NCSC không bịa URL | Đạt | D11: mặc định trống/tắt, người dùng nhập URL HTTPS |
| Đồng bộ thủ công + tự động khi mở app nếu > 12 giờ (bật/tắt) | Đạt | `IntelCoordinator.IsAutoSyncDue` (thêm: không thử lại trong vòng 1 giờ sau lần thử gần nhất, tránh đồng bộ lại mỗi lần mở khi một nguồn lỗi kéo dài) |
| Winget: allowlist, cờ đúng, stream log, timeout, hủy, mã thoát đặc biệt, kiểm chứng lại phiên bản | Đạt (fake) | `PatchingTests` (gồm "Hủy phần còn lại" và "Dừng ngay"); cờ đối chiếu `winget upgrade --help`, mã thoát đối chiếu `winget error` |
| "Vá tất cả khẩn cấp": danh sách trước, xác nhận một lần, tuần tự, lỗi không dừng gói khác, tổng kết | Đạt (fake) | `PatchCoordinator.PatchAllAsync` + `CveRow.UrgentTargets` |
| WUA: late binding, interface + fake, tiến độ + hủy ở UI, EULA sau xác nhận, không tự restart | Đạt (tìm: thật, chỉ đọc; cài: fake) | Tìm thật 27 s (3 bản chưa cài); nút "Hủy tìm"; cài trong elevator chỉ UpdateID đã chọn |
| One-Click Hardening: backup trước, hoàn tác + kiểm chứng, idempotent, rule tiền tố `SentinelLite-`, không sửa mục GPO | Đạt (fake) | `HardeningFixerTests` (registry/firewall/vault giả); không chạy thật |

## 7. Module 5 & độ bền

| Tiêu chí | Kết quả | Bằng chứng |
|---|---|---|
| Dark mode, sidebar 6 mục | Đạt | `MainWindow.xaml` |
| DPI scaling, điều hướng bàn phím cơ bản | Đạt (một phần) | PerMonitorV2; viền focus, Tab/mũi tên, F5/Esc, phím Alt. Chưa kiểm tra bằng trình đọc màn hình |
| Không cắt chữ ở 1366×768 | **Một phần** | `XamlLoadTests` nạp và dàn trang mọi màn hình ở 1366×768 (không tràn ngang). Chưa kiểm tra bằng mắt ở 1366×768 và DPI 125–150% |
| Dashboard: điểm + công thức + chi tiết khoản trừ, 4 thẻ, KEV, nút quét, trạng thái | Đạt | Đồng hồ vẽ bằng WPF Shapes; máy thật: điểm 65 |
| Màn hình Tiến trình / Lỗ hổng / Mạng / Cài đặt / Giới thiệu đủ thành phần | Đạt | Xem [architecture.md §13](architecture.md) |
| Báo cáo JSON (schemaVersion…) + HTML một file, cảnh báo nhạy cảm | Đạt | `ReportBuilderTests` (CSP, encode XSS, không tài nguyên ngoài, mask secret) |
| Single-instance; elevated không bị chặn | Đạt | Mutex sau nhánh elevated |
| Bắt ngoại lệ toàn cục, thông báo tiếng Việt | Đạt | `App.OnDispatcherUnhandledException` & co. |
| DB hỏng → `.bak-timestamp`, tạo mới, báo người dùng | Đạt | `SqliteDatabase` + test; dải thông báo đầu cửa sổ |
| Cảnh báo catalog > 90 ngày | Đạt | `App.CatalogWarning` + test |

## 8. Đóng gói

| Tiêu chí | Kết quả | Bằng chứng |
|---|---|---|
| Framework-dependent win-x64 | Đạt | `dotnet publish … -c Release -r win-x64 --self-contained false` → `artifacts/publish` (27 file, 4,6 MB) |
| Portable ZIP | Đạt | `build/package.ps1` → `SentinelLite-1.0.0-win-x64-portable.zip` (2,3 MB). Bản phát hành do GitHub Actions dựng; SHA-256 trong `SHA256SUMS.txt` ở trang Releases |
| Installer Inno Setup | **Đạt** (trên máy ảo) | `.github/workflows/release.yml` dựng bằng Inno Setup 6.7.1 (3,7 MB), rồi `build/test-installer.ps1` cài im lặng, kiểm tra file/lối tắt/mục gỡ, gỡ im lặng và kiểm tra đã sạch. **Chưa kiểm tra**: các hộp thoại khi cài bằng tay, nhánh thiếu .NET Runtime, việc xóa rule tường lửa khi gỡ, cài trên Windows 10/11 |
| Ký số | Chưa ký (đúng yêu cầu) | Bản build chưa ký nên SmartScreen sẽ cảnh báo. Ký số bằng chứng thư code-signing hợp lệ là bước phát hành riêng; không tự ký bằng chứng thư tự tạo |

## 9. Kết quả test cuối

- `dotnet build SentinelLite.slnx`: 0 Warning(s), 0 Error(s).
- `dotnet test --solution SentinelLite.slnx`: **566 test – 561 đạt, 0 trượt, 5 bỏ qua** (4 test tích hợp chỉ chạy khi `SENTINELLITE_INTEGRATION=1`; `DemoScreenshots` chỉ chạy khi `SENTINELLITE_SCREENSHOTS` được đặt).
- Test tích hợp chỉ đọc (Release, opt-in): quét lạnh 17.077 ms (433 file kiểm chữ ký), quét ấm 5.278 ms (431 trúng cache).

Chi tiết thay đổi: [CHANGELOG](../CHANGELOG.md), mục Giai đoạn 5.

## 10. Vấn đề còn mở
1. CISA KEV không tải được trên mạng máy dev (HTTP 403 / timeout) – cần kiểm tra trên mạng khác. Đến khi đó, cảnh báo KEV chỉ được kiểm chứng bằng test.
2. Mọi số đo trên Windows 11: chưa đo (chỉ đo trên Windows 10 22H2).
3. Quét nhanh trùng lúc đồng bộ NVD chậm hơn 10 s.
4. Bộ cài mới được thử im lặng trên Windows Server 2025 (máy ảo GitHub Actions), chưa thử cài bằng tay trên Windows 10/11.
5. Kiểm tra bằng mắt ở 1366×768 / DPI cao: chưa làm.
