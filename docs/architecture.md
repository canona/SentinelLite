# Kiến trúc SentinelLite v1

Tài liệu này chốt kiến trúc ở cuối **Giai đoạn 1**, theo đặc tả [Prompt-SentinelLite-hoan-thien-san-pham-v3.md](Prompt-SentinelLite-hoan-thien-san-pham-v3.md) và bố cục mockup [SentinelLite-v2-Mockup-Flow.png](SentinelLite-v2-Mockup-Flow.png).

## 0. Quyết định đã chốt ở Giai đoạn 1 (lệch so với văn bản gốc)

| # | Văn bản gốc | Quyết định | Lý do |
|---|---|---|---|
| D1 | Thư mục `D:\ThucHanhAI\sentinel-lite` | Dùng `G:\SentinelLite` | Người dùng đặt tài liệu và mở workspace tại đây. |
| D2 | Mockup: .NET 8, RAM < 60MB, quét < 5s | Theo đặc tả v3: .NET 10 LTS, ≤ 120MB idle, ≤ 10s quét nhanh khi cache ấm | Đặc tả v3 là bản "khóa cứng", mới hơn mockup. Mockup chỉ dùng cho bố cục giao diện. |
| D3 | Windows 10 22H2+ | TFM `net10.0-windows` (không gắn phiên bản Windows SDK); kiểm tra build ≥ 19045 và không phải Server lúc khởi động | Không kéo thêm WinRT projection (~25MB), giữ RAM thấp. |
| D4 | Đối chiếu CVE: "chọn một cách" | **Tự đánh giá cấu hình NVD tại máy** (xem §6) | Phiên bản đọc từ registry thường không trùng tên CPE trong từ điển NVD (Java `8u421`, Chrome 4 đoạn), nên tra `cpeName` sẽ bỏ sót. |
| D5 | Teams | Chỉ Teams classic (khóa Uninstall) | Teams mới là gói MSIX, không có trong khóa Uninstall. Ghi vào roadmap. |
| D6 | OSV.dev | Chưa có sản phẩm nào trong catalog có ecosystem OSV rõ ràng → OSV tắt (trường `osvEcosystem` để sẵn) | Đặc tả cấm dùng OSV tra tên ứng dụng Windows tùy ý. |
| D7 | Test runner | xUnit v3 + Microsoft.Testing.Platform (`dotnet test --solution SentinelLite.slnx`) | .NET 10 SDK không còn hỗ trợ VSTest cho xUnit v3. |
| D9 | (Bổ sung khi duyệt kiến trúc) | **Core và Data trung lập hệ điều hành.** Mọi thứ riêng OS qua interface trong Core, hiện thực ở Infrastructure.Windows; v2 thêm Infrastructure.Linux không sửa Core | Yêu cầu của người dùng khi duyệt Giai đoạn 1. Xem §1.1. |
| D8 | Nguồn NuGet | `nuget.config` chỉ nuget.org + package source mapping | Máy build có thêm nguồn bên thứ ba, cần chặn trộn nguồn (an toàn chuỗi cung ứng). |
| D11 | (Giai đoạn 3) Feed NCSC | Mặc định trống + tắt; người dùng tự nhập URL HTTPS RSS/Atom | Không tìm thấy feed RSS/Atom chính thức ổn định; đặc tả cấm bịa URL. |
| D12 | (Giai đoạn 3) Nơi lưu backup hardening | Bản đáng tin cậy ở HKLM (admin-only); file trong `Backups\` chỉ là bản sao | Thư mục Backups user ghi được: nếu elevator đọc file đó để khôi phục thì mã độc quyền user có thể sửa file → admin ghi giá trị tùy ý. |
| D10 | (Giai đoạn 2) Trần điểm cho file Microsoft trong thư mục hệ thống | Trần 10 chỉ áp lên **điểm về file**; CMD_SUSPICIOUS (+30) cộng sau trần (xem §3) | Cả 4 mẫu command-line đáng ngờ của đặc tả đều là binary Microsoft trong System32; nếu trần áp toàn bộ thì luật vô hiệu |
| D13 | (Giai đoạn 4) Windows 10 cũ hơn 22H2 | Server / không x64 → báo và thoát; build < 19045 → **cảnh báo rồi vẫn chạy** ("ngoài phạm vi đã kiểm thử") | Chặn hẳn máy Windows 10 cũ làm mất công cụ đúng lúc máy cần kiểm tra nhất; kết quả vẫn đọc được, chỉ chưa kiểm thử. |
| D14 | (Giai đoạn 4) Nội dung báo cáo HTML | HTML (để đọc/in) chỉ liệt kê tiến trình/khởi động mức **Trung bình trở lên** + cờ mạng; JSON chứa **toàn bộ** kết quả | Máy thật có ~800 mục, đa số an toàn; HTML đầy đủ hàng nghìn dòng không in/đọc được. Có dòng ghi rõ số mục không liệt kê. |

## 1. Phân tầng

```
SentinelLite.App (WPF, net10.0-windows)  ── Program.Main ──┬─ --elevated-action → ElevatedActionHost (không WPF App/DI/mutex)
   │ MVVM (CommunityToolkit), DI, Serilog                   └─ UI bình thường (single-instance mutex)
   ├──► SentinelLite.Infrastructure.Windows (net10.0-windows): P/Invoke, registry, Task Scheduler COM, WUA COM late-binding, IP Helper, winget
   ├──► SentinelLite.Data (net10.0): SQLite migration + repository
   └──► SentinelLite.Core (net10.0): model, risk engine, security score, catalog, version comparer, NVD matcher, interface
SentinelLite.Tests (xUnit v3) ──► tất cả; fake provider cho Core
```

- **Core** không tham chiếu bất cứ API riêng hệ điều hành nào (§1.1). Mọi nguồn dữ liệu hệ thống đi qua interface (`IAutorunProvider`, `ISignatureVerifier`, `IFileIdentityProvider`, `IPlatformSecurityProfile`, `ISoftwareInventoryProvider`, `IHardeningProvider`, `INetworkProvider`, `IPrivilegedActionService`, `IPatchChannel`, `IClock`…), nên risk engine, matcher và score test được hoàn toàn bằng fake.
- **Data** chỉ phụ thuộc Core, cũng trung lập nền tảng. App chính là tiến trình duy nhất ghi SQLite.
- **Infrastructure.Windows** hiện thực interface của Core. Mỗi provider tự bắt lỗi theo từng mục: một mục đọc lỗi không làm hỏng cả lần quét, mà trả `AccessNote`/`Unknown`.

### 1.1 Ràng buộc trung lập nền tảng (D9)

| Thuộc Core (trung lập) | Thuộc Infrastructure.Windows (riêng OS) |
|---|---|
| `AutorunKind` chung: Process / Service / ScheduledTask / StartupEntry; cơ chế cụ thể là chuỗi `Mechanism` | Run/RunOnce, Startup folder, SCM, Task Scheduler COM |
| `RiskEngine`: trọng số điểm (+60/+30/+10/+25/+50/+40/+30, trần 10) | `WindowsSecurityProfile : IPlatformSecurityProfile`: thư mục hệ thống/user-writable, tên tiến trình hệ thống và vị trí hợp lệ, mẫu command-line đáng ngờ (powershell -enc, mshta, certutil, rundll32), tài khoản đặc quyền (SYSTEM), tiến trình lõi cấm kill, chuẩn hóa đường dẫn (không phân biệt hoa thường) |
| `SignatureInfo` 5 trạng thái, `IsOsVendorSigner` | Authenticode/WinVerifyTrust, CryptCATAdmin; "OS vendor" = Microsoft |
| Catalog: `packageIds{manager→id}`, `ResolveVerifiedPackageId(manager, version)` | Kênh vá `"winget"` + kiểm định dạng ID winget, WUA |
| `IPrivilegedActionService` (kill, dừng/tắt/khôi phục service, áp dụng/hoàn tác hardening theo **mã chuỗi do nền tảng cấp**, đóng TCP, cài bản cập nhật OS) | UAC elevator + hợp đồng JSON với **enum allowlist cố định** (`ElevatedActionKind`, `HardeningCode`) |
| `HardeningCheckResult` (mã chuỗi, trạng thái, bằng chứng) | Các kiểm tra Defender/Firewall/UAC/SMBv1/RDP/BitLocker/Secure Boot |
| Đối chiếu CVE/NVD/KEV, điểm bảo mật, mask secret, whitelist | — |

Cơ chế bảo vệ: Core/Data build với TFM `net10.0` + CA1416 là lỗi build; `PlatformNeutralityTests` soi metadata (assembly ref, type ref trong `Microsoft.Win32`/`System.Management`/`System.Windows`…, bảng ImplMap của P/Invoke, ProgID). Đã thử cài vi phạm (`Registry.GetValue` trong Core): build lỗi CA1416; khi tắt analyzer bằng pragma, test vẫn trượt và chỉ đúng tham chiếu.

## 2. Luồng xử lý (theo sơ đồ mockup)

```
Khởi chạy → Dashboard (Quét nhanh / Quét sâu)
  → ScanOrchestrator: Parallel.ForEachAsync, MaxDOP = max(2, ProcessorCount/2), CancellationToken + IProgress<ScanProgress>
      ├ M1 Persistence & Process → SignatureService (cache) → RiskEngine
      ├ M2 SoftwareInventory + Hardening
      ├ M3 Network (IP Helper) → gắn cờ dựa trên kết quả M1
      └ M4 (chỉ Quét sâu / Đồng bộ) ThreatFeedService → CveMatcher
  → SQLite (ScanRuns, Findings, SoftwareInventory, CveMatches) → SecurityScore → Dashboard & cảnh báo KEV
  → Hành động: xác nhận → (Backup) → elevator/winget → audit log → quét lại để kiểm chứng → Hoàn tác
  → Xuất báo cáo JSON/HTML (đã mask, cảnh báo dữ liệu nhạy cảm)
```

| | Quét nhanh | Quét sâu |
|---|---|---|
| Tiến trình + persistence | ✔ | ✔ |
| Hardening + cổng mạng | ✔ | ✔ |
| Chữ ký số | dùng cache | kiểm tra lại toàn bộ, bỏ qua cache |
| Đối chiếu CVE | từ cache NVD/KEV sẵn có | đồng bộ NVD/KEV mới nhất rồi đối chiếu |

## 3. Module 1: Persistence, tiến trình, chữ ký

| Nguồn | Cách đọc |
|---|---|
| Services | SCM (`EnumServicesStatusEx`, `QueryServiceConfig`) + registry `Parameters\ServiceDll` cho dịch vụ svchost |
| Scheduled Tasks | Task Scheduler COM (`Schedule.Service`), đệ quy thư mục; không parse `schtasks` |
| Run/RunOnce | HKLM + HKCU, cả `RegistryView.Registry64` và `Registry32` |
| Startup folders | `CSIDL_STARTUP` (user) + `CSIDL_COMMON_STARTUP` |
| Processes | Toolhelp32 (PID/PPID) + `QueryFullProcessImageName` + `NtQueryInformationProcess(ProcessCommandLineInformation)` + `GetProcessTimes` + token owner |

- Đường dẫn binary: mở rộng biến môi trường, tách tham số theo quy tắc `CommandLineToArgvW`, xử lý đường dẫn không có ngoặc kép chứa khoảng trắng (thử dần từng tiền tố tồn tại).
- Command-line không đọc được (tiến trình protected, thiếu quyền) → `CommandLineUnavailableReason`, **không** cộng điểm rủi ro.
- **Chữ ký số**: `WinVerifyTrust` (embedded) → nếu không có chữ ký nhúng thì `CryptCATAdminAcquireContext2` / `CryptCATAdminCalcHashFromFileHandle2` / `CryptCATAdminEnumCatalogFromHash` → `WinVerifyTrust` với `WINTRUST_CATALOG_INFO`. Tên signer đọc từ `WTHelperProvDataFromStateData` → chứng thư lá. Timeout riêng cho từng file. Lỗi hoặc timeout trả `Unknown`, không bao giờ trả `Unsigned`.
- **Cache chữ ký**: khóa (đường dẫn chuẩn hóa, kích thước, LastWriteUtc, SHA-256). SHA-256 chỉ tính lại khi kích thước hoặc thời gian sửa đổi khác với lần trước. Cache chỉ tránh việc kiểm tra lại, không phải kết luận "an toàn vĩnh viễn".

### Risk scoring (cộng dồn, hiển thị từng lý do)
| Mã | Điều kiện | Điểm |
|---|---|---|
| SIG_INVALID | Chữ ký Invalid | +60 |
| SIG_UNSIGNED | Unsigned | +30 |
| SIG_UNKNOWN | Unknown/Error | +10 |
| PATH_USER_WRITABLE | %TEMP%, %APPDATA%, C:\Users\Public, Downloads | +25 |
| NAME_MASQUERADE | Tên tiến trình hệ thống (svchost, lsass, csrss, smss, winlogon, explorer, dllhost, rundll32, services, wininit, spoolsv, taskhostw…) nằm ngoài đường dẫn hệ thống hợp lệ | +50 |
| SYSTEM_USER_PATH | Service/task chạy SYSTEM, binary ở thư mục user ghi được | +40 |
| CMD_SUSPICIOUS | `powershell -enc`, `mshta http`, `rundll32` + DLL thư mục user, `certutil -urlcache` | +30 |
| TRUSTED_MS_CAP | Chữ ký hợp lệ của Microsoft + đường dẫn hệ thống chuẩn | trần tối đa 10 |

Phân loại: 0–9 Safe, 10–29 Low, 30–59 Medium, 60–89 High, ≥ 90 Critical.
Whitelist khớp theo bộ ba (đường dẫn, SHA-256, signer). Hash đổi thì whitelist mất hiệu lực và cảnh báo lại. Mục whitelist có thể có ngày hết hạn.

## 4. Module 2: Inventory & Hardening

- Uninstall keys: HKLM (64 + 32) và HKCU (64 + 32). Khử trùng lặp theo (DisplayName, DisplayVersion, Publisher). Bỏ `SystemComponent=1`, `ParentKeyName`, `ReleaseType` (Update/Hotfix/Security Update), mục có tên dạng `KB\d+`. Có bộ lọc "hiển thị tất cả".
- Hardening (Đạt / Chưa đạt / Không xác định + bằng chứng + cách khắc phục + cờ GPO):

| Mục | Nguồn đọc | Tự sửa? |
|---|---|---|
| Windows build + Windows Update | registry `CurrentVersion` + WUA `IUpdateSearcher` ("IsInstalled=0 and Type='Software'", lọc phân loại Security) | Cài qua elevator |
| Defender / AV khác | WMI `root\SecurityCenter2\AntiVirusProduct` + `root\Microsoft\Windows\Defender\MSFT_MpComputerStatus` | Không |
| Firewall 3 profile | `HNetCfg.FwPolicy2` COM | Không |
| UAC | `HKLM\...\Policies\System\EnableLUA`, `ConsentPromptBehaviorAdmin` | `EnableUac` |
| SMBv1 | `MSFT_SmbServerConfiguration` (WMI) hoặc `LanmanServer\Parameters\SMB1` + trạng thái optional feature | `DisableSmbV1` |
| RDP | `fDenyTSConnections` + rule firewall cổng 3389 (RemoteAddresses có `Any`/Internet hay chỉ `LocalSubnet`) | `BlockRdpExternal` |
| BitLocker, Secure Boot | `Win32_EncryptableVolume`, `HKLM\...\SecureBoot\State\UEFISecureBootEnabled` | Không (chỉ báo cáo) |

- Phát hiện GPO: giá trị nằm dưới `HKLM\SOFTWARE\Policies\...` (hoặc khóa chính sách tương ứng) → "Do chính sách tổ chức quản lý", tắt nút sửa.
- Defender tắt nhưng SecurityCenter2 có AV khác đang bật và cập nhật → "Defender tắt vì có AV khác bảo vệ", không tính là Chưa đạt.

## 5. Module 3: Mạng
`GetExtendedTcpTable`/`GetExtendedUdpTable` (AF_INET + AF_INET6, `*_OWNER_PID_ALL`) → ánh xạ PID sang tiến trình/Finding của M1. Gắn cờ: tiến trình Unsigned/High đang ESTABLISHED tới IP công cộng (loại trừ RFC1918, loopback, link-local, CGNAT, ULA); cổng LISTENING của tiến trình không rõ nguồn gốc. Đóng kết nối: `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)`, chỉ IPv4 TCP (API không hỗ trợ IPv6), cần quyền admin, nên đi qua elevator (`CloseTcpConnection`). UDP không có nút đóng.

## 6. Module 4: Threat Intelligence

### 6.1 Catalog
`catalog/product-catalog.json` (xem [product-catalog.md](product-catalog.md)). Ở mỗi mục, các trường CPE, Winget, URL được kiểm chứng riêng bằng `tools/VerifyCatalog.cs`. Bằng chứng nằm trong [catalog-verification-report.md](catalog-verification-report.md).

Mức tin cậy:
- **Confirmed**: DisplayName khớp regex, Publisher khớp (nếu catalog có), CPE đã kiểm chứng, `versionMatchingSupported`, đọc được DisplayVersion. Chỉ mức này mới kết luận CVE, tính điểm và có nút "Vá ngay" (khi Winget ID cũng đã kiểm chứng).
- **Probable**: khớp tên nhưng thiếu một trong các điều kiện trên → "Cần xác minh thủ công", không tính điểm.
- **Unknown**: không khớp catalog.

### 6.2 Đối chiếu NVD: quyết định D4
- Mỗi CPE sản phẩm (cấp `vendor:product`) được đồng bộ bằng `GET /rest/json/cves/2.0?virtualMatchString=<cpe>`, phân trang theo `totalResults`/`resultsPerPage` (yêu cầu 1000/trang), lưu `NvdCves` (kèm `configurations` JSON) và `NvdCpeCves`.
- Đồng bộ tăng dần: lần sau dùng `lastModStartDate`/`lastModEndDate` từ lần đồng bộ trước (lùi 1 giờ để chồng mép). Nếu lần trước đã quá ~119 ngày (giới hạn 120 ngày của NVD) thì tải lại toàn bộ CPE đó. Mỗi trang được ghi xuống SQLite ngay (không giữ cả tập trong RAM).
- **Đánh giá tại máy** đúng tiêu chí NVD: duyệt `configurations[]` → `nodes[]` (operator AND/OR, `negate`) → `cpeMatch[]` (`vulnerable`, `criteria`, `versionStartIncluding/Excluding`, `versionEndIncluding/Excluding`). Một CVE ảnh hưởng máy khi có ít nhất một configuration đánh giá đúng. Với node AND (vd. ứng dụng chạy trên `o:microsoft:windows`), điều kiện nền tảng do `IPlatformIdentity` trả lời (Windows: `WindowsPlatformIdentity` nhận `windows`, `windows_10`/`windows_11` theo đời đang chạy và `windows_<đời>_<bản>` khi trùng bản phát hành, vd `windows_10_22h2`; không nhận Windows Server, `o:apple`, `o:linux`). `target_sw` cụ thể khác `windows*` (vd `android`) thì không áp dụng. CVE `Rejected` bị bỏ qua. Một CVE chỉ ảnh hưởng khi configuration có ít nhất một `cpeMatch vulnerable=true` khớp đúng sản phẩm + phiên bản (nút nền tảng một mình không đủ).
- `criteria` có version cụ thể (không phải `*`) thì so bằng; `-`/`NA` thì bỏ qua.
- **VersionComparer**: tách theo đoạn số/chữ (`8u421` → [8, "u", 421]), so số theo giá trị, so chữ theo thứ tự ordinal ignore-case; đoạn thiếu được coi là 0. Có bước chuẩn hóa theo `versionScheme`: `java` (DisplayVersion `8.0.4210.x` → `1.8.0` + `update_421`), `office` (không so dải, tối đa Probable). Java 8 cũng chỉ tối đa Probable khi phải so **dải** (NVD ghi dải Java 8 không thống nhất), nhưng Confirmed được khi CPE ghi đúng `1.8.0:update_N`.
- Rate limit: cửa sổ trượt `SlidingWindowRateLimiter` (không key: 5/30s; có key: 50/30s), thử lại tối đa 4 lần với backoff 6·2ⁿ giây retry backoff khi gặp 403/429/503, cache theo CPE + thời điểm đồng bộ. Lỗi mạng thì dùng cache và hiển thị "dữ liệu lúc HH:mm dd/MM".
- API key lưu trong Windows Credential Manager (`CredWrite`, target `SentinelLite/NVD`), không ghi log.

### 6.3 Nguồn khác
- **CISA KEV**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, cache `KevEntries`. Nhãn [KHẨN CẤP - CISA KEV] chỉ gắn khi CVE **Confirmed** trùng `cveID`.
- **NCSC VN** (quyết định D11): đã tìm kiếm ở Giai đoạn 3 nhưng **không tìm thấy feed RSS/Atom chính thức ổn định** của NCSC/ncsc.gov.vn (các cảnh báo được đăng dạng trang tin, vd khonggianmang.vn). Vì vậy nguồn này mặc định **trống và tắt**; người dùng có thể tự nhập một URL HTTPS RSS/Atom trong Cài đặt. Không bịa URL. RSS/Atom được parse bằng `XmlReader` với `DtdProcessing.Prohibit` và `XmlResolver = null`.
- **HTTP chung**: chỉ HTTPS, giới hạn dung lượng (KEV ≤ 10MB, mỗi trang NVD ≤ 64MB, NCSC ≤ 2MB), timeout, kiểm tra Content-Type, đọc stream (`Utf8JsonReader`/`JsonDocument` theo trang) để giữ RAM ≤ 250MB.
- **Tự đồng bộ** khi mở app nếu lần trước cách > 12 giờ (cài đặt, mặc định bật). Không chạy nền khi app đã đóng.

### 6.4 Vá lỗi
- **winget** (quyền user, không qua elevator): `winget upgrade --id <id> --exact --source winget --silent --accept-source-agreements --accept-package-agreements --disable-interactivity`, truyền bằng `ArgumentList`; ID lấy từ `CatalogProduct.ResolveVerifiedPackageId("winget", …)` và còn được kiểm định dạng (`^[A-Za-z0-9][A-Za-z0-9.\-_+]{0,127}$`) để không thể thành tham số khác. Ghim `--source winget` để nguồn bên thứ ba người dùng tự thêm không thể chen gói cùng ID. Log được stream ra UI (đã lọc thanh tiến trình), timeout 30 phút, hủy được. Mã thoát (đối chiếu bằng `winget error <mã>`): `0x8A15002B` không có bản cập nhật áp dụng được; `0x8A150014` không tìm thấy gói; `0x8A150101`/`0x8A150111` ứng dụng đang chạy; `0x8A150102` đang có cài đặt khác; `0x8A150109`/`0x8A15010B`/3010 cần khởi động lại để hoàn tất; `0x8A15010A` cần khởi động lại trước khi cài; `0x8A15010C` người dùng hủy. Sau khi vá, đọc lại DisplayVersion: báo thành công mà phiên bản không tăng thì kết quả là **NotVerified**.
- **Vá tất cả khẩn cấp**: hiện danh sách, xác nhận một lần, vá tuần tự; gói lỗi không dừng các gói sau; tổng kết từng gói.
- **WUA**: `Microsoft.Update.Session` late-bound (`dynamic`) sau `IOsUpdateClient` (Core) – `WindowsUpdateClient`; tìm kiếm `IsInstalled=0 and IsHidden=0 and Type='Software'` trên luồng STA riêng. Search chạy trên luồng nền với tiến độ; UI cho hủy (tác vụ COM được bỏ, kết quả bị loại). EULA chỉ chấp nhận sau khi người dùng xác nhận. Download/Install qua elevator (`InstallWindowsUpdates` + danh sách UpdateID đã xác nhận; elevator tự search lại và chỉ cài các ID khớp). Tôn trọng WSUS (`ServerSelection` mặc định). Không tự restart.
- **Hardening** (`HardeningFixer`, chạy trong elevator; registry/firewall/kho backup sau interface nên test hoàn toàn bằng bản giả):
  - `DisableSmbV1`: `LanmanServer\Parameters\SMB1=0` (khi có driver `srv`), bỏ `MRxSmb10` khỏi `LanmanWorkstation\DependOnService` **trước**, rồi `mrxsmb10 Start=4` (tương đương hướng dẫn `sc.exe config` của Microsoft). Cần khởi động lại.
  - `EnableUac`: `EnableLUA=1`; `ConsentPromptBehaviorAdmin` 0 → 5. Máy thuộc domain → từ chối (GPO).
  - `BlockRdpExternal`: rule `SentinelLite-BlockRDP-External` (COM `HNetCfg.FwPolicy2`), inbound, TCP cổng RDP đang cấu hình, chặn mọi IPv4 công cộng (phần bù của 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, ≥ 224 – khớp `IpClassifier`) và `2000::/3`. Rule chặn của Windows Firewall thắng rule cho phép nên LAN vẫn dùng RDP. RDP/firewall do GPO quản lý → từ chối.
  - **Backup đáng tin cậy nằm trong HKLM** (`HKLM\SOFTWARE\SentinelLite\HardeningBackups`, chỉ admin ghi được) – quyết định D12. Bản sao JSON `Backups\hardening-<code>-<id>.json` do app (quyền user) ghi để người dùng xem và để chỉ định khi hoàn tác; elevator **không đọc** file này (thư mục user ghi được), chỉ đối chiếu `<code>` + `<id>` trong tên file với bản HKLM. Bản HKLM chỉ được chứa đúng các giá trị cố định của mục đó, đúng kiểu và miền giá trị (`Start` 0–4, tên dịch vụ phụ thuộc theo regex…), sai → từ chối hoàn tác.
  - Đã đạt → không làm gì (idempotent). Áp dụng lại giữ bản backup gốc. Kiểu registry lạ → không đụng. Kiểm chứng lại sau khi đổi; lỗi giữa chừng → tự khôi phục từ backup. Hoàn tác khôi phục đúng giá trị cũ (kể cả xóa giá trị trước đó không tồn tại), kiểm chứng lại, rồi xóa bản HKLM.

## 7. Mô hình quyền & elevator (bề mặt leo thang đặc quyền)

```
App (asInvoker)                                    SentinelLite.App.exe --elevated-action <req.json>  (runas)
 1. Tạo ElevatedActionRequest {schemaVersion, nonce(32B), createdUtc, action ∈ enum, tham số}
 2. Ghi %LocalAppData%\SentinelLite\Elevation\req-<random>.json
 3. ProcessStartInfo(Verb="runas", UseShellExecute=true)  ──UAC──►  Main: rẽ nhánh trước WPF App/DI/mutex
    (người dùng từ chối UAC: Win32Exception 1223 → hủy êm)          a. Đọc file → XÓA NGAY
                                                                    b. Schema chặt (trường lạ → từ chối), action ∈ allowlist,
                                                                       tham số đúng kiểu cho action, hạn 2 phút, nonce chưa dùng
                                                                       (sổ nonce đã dùng nằm trong thư mục chỉ admin ghi được)
                                                                    c. Kiểm chứng lại đối tượng: PID + start time + image path;
                                                                       chặn lsass/csrss/smss/wininit/services/winlogon/System;
                                                                       hardening chỉ nhận HardeningCode; backup path phải nằm trong Backups\
                                                                    d. Hộp thoại xác nhận cuối (Win32 MessageBoxW, không WPF) mô tả đúng hành động
                                                                    e. Thực thi → ghi res-<random>-<nonce>.json → mã thoát
 4. Đọc kết quả, kiểm tra nonce khớp → ghi AuditLog/BackupHistory (chỉ app chính ghi SQLite)
```
Không có action "chạy lệnh tùy ý". Elevator không nhận đường dẫn exe, lệnh shell hay Package ID từ JSON.

### 7.1 Hiện thực (Giai đoạn 2)
| Thành phần | Vai trò |
|---|---|
| `ElevatedRequestParser` | JSON chặt: `UnmappedMemberHandling.Disallow`, `AllowDuplicateProperties=false`, không comment/dấu phẩy thừa, số không ở dạng chuỗi; enum chỉ nhận **đúng tên** (không số, không sai hoa thường, không tổ hợp `A, B`); `schemaVersion = 1`; nonce 43 ký tự base64url; **bộ tham số phải khớp chính xác** hành động (thiếu hoặc thừa đều từ chối); kiểm giá trị (đường dẫn ổ cục bộ tuyệt đối, không UNC/`\\?\`/`..`; tên dịch vụ; IPv4 dạng chuẩn; cổng 1–65535; UpdateID là GUID, 1–100, không trùng; file backup `.json` trong thư mục `Backups`); hạn 2 phút, lệch đồng hồ tối đa 30 giây. |
| `SecureElevationFileSystem` | Tiến trình admin thao tác trong thư mục user ghi được nên mọi thứ đi qua handle: mở thư mục `...\SentinelLite\Elevation` với `FILE_FLAG_OPEN_REPARSE_POINT`, từ chối reparse point, so `GetFinalPathNameByHandle` với đường dẫn mong đợi (phát hiện junction ở thư mục cha), giữ handle không chia sẻ quyền xóa. File lệnh phải đúng mẫu `req-<32 hex>.json`, không reparse, **không hard link**, ≤ 64 KB, và bị xóa qua chính handle ngay sau khi đọc. File kết quả tạo bằng `CREATE_NEW` và kiểm tra lại đường dẫn thật. |
| `RegistryNonceLedger` | `HKLM\SOFTWARE\SentinelLite\Elevation\UsedNonces`, lưu SHA-256 của nonce, dọn sau 7 ngày. Người dùng thường không ghi được khóa này. |
| `ElevatedActionExecutor` | Trình tự: đọc + xóa → parse → tiêu nonce → kiểm chứng lại đối tượng → xác nhận → thực thi → ghi kết quả. Kill: PID dành riêng, start time và đường dẫn phải khớp, `ActionGuard` chặn tiến trình lõi; tiến trình Windows khác thì hộp thoại có cảnh báo mạnh. Dịch vụ lõi (`IsCriticalService`) bị chặn Stop/Disable. Đóng TCP: PID sở hữu kết nối phải trùng PID lúc yêu cầu. |
| `WindowsElevatedOperations` | Kill kiểm chứng lại trên chính handle sẽ `TerminateProcess` (khi handle còn mở thì PID không thể bị tái sử dụng). Disable trả start type cũ (`PreviousState`) để hoàn tác. Hardening (`HardeningFixer`) và WUA (`WindowsUpdateClient.InstallElevated`: tìm lại, chỉ cài các UpdateID đã xác nhận còn thiếu, chấp nhận EULA, tải, cài, không tự restart) được nối qua delegate trong `ElevatedActionHost` (Giai đoạn 3). |
| `ElevatedActionClient` | Phía app: nonce 32 byte ngẫu nhiên, `req-<random>.json` (`CreateNew`), `runas` + `ArgumentList`; Win32 1223 = hủy êm. Chỉ tin `res-<nonce>.json` khi nonce **và** hành động khớp; dọn file cũ quá 10 phút. |
| `WindowsPrivilegedActionService` | Chặn tiến trình lõi trước khi hiện UAC. Kill tiến trình cùng user thì làm trực tiếp, không UAC; chỉ nâng quyền khi Windows từ chối. |

Test (chỉ dùng thao tác giả, không UAC, không kill/disable thật): parser (schema/allowlist/hạn), executor (PID reuse, đổi đường dẫn, tiến trình/dịch vụ lõi, replay nonce, hủy ở hộp thoại, lỗi thao tác), file system thật trong thư mục tạm (junction thư mục, junction ở thư mục cha, hard link, quá cỡ, không ghi đè kết quả), và vòng đầy đủ client → executor qua launcher giả (gồm kết quả giả mạo có nonce sai).

## 8. SQLite
File `%LocalAppData%\SentinelLite\sentinellite.db`, bật WAL + `foreign_keys`. Version schema lưu ở `PRAGMA user_version`; migration nhúng (`Migrations/NNNN_*.sql`) chạy tuần tự trong transaction. DB mới hơn bản app thì từ chối mở và yêu cầu cập nhật app. DB hỏng (`quick_check` ≠ ok, SQLITE_CORRUPT/NOTADB) thì đổi tên thành `.bak-yyyyMMddHHmmss`, tạo DB mới và báo người dùng.

Bảng (v1): `FileSignatureCache`, `ScanRuns`, `Findings`, `Whitelist`, `SoftwareInventory`, `ProductCatalogMeta`, `NvdCves`, `NvdCpeCves`, `NvdCpeSync`, `CveMatches`, `KevEntries`, `FeedSyncState`, `NcscFeedItems`, `PatchHistory`, `BackupHistory`, `AuditLog`, `Settings`. Retention: giữ 30 `ScanRuns` gần nhất (cascade sang Findings/SoftwareInventory/CveMatches); có lệnh xóa cache.

## 9. Điểm bảo mật (Dashboard)
Bắt đầu từ 100 và trừ theo từng nhóm. Mỗi nhóm có trần trừ riêng để một nhóm không kéo điểm về 0. Bấm vào điểm để xem từng khoản trừ.

| Nhóm | Mức trừ | Trần nhóm |
|---|---|---|
| Persistence/tiến trình | Critical −10, High −5 (mỗi mục, không tính mục whitelist) | −30 |
| CVE Confirmed | CVSS ≥ 9.0: −8; 7.0–8.9: −5; 4.0–6.9: −2; < 4.0: −1 | −30 |
| CVE Confirmed ∈ CISA KEV | −15 mỗi CVE (thay cho mức CVSS của CVE đó) | −30 |
| Hardening Chưa đạt | −5 mỗi mục; "không có bảo vệ AV nào" hoặc "cả 3 profile firewall tắt": −10 | −20 |

Probable và "Không xác định" không bị trừ điểm. Nhãn: 90–100 An toàn, 75–89 Khá an toàn, 50–74 Cần chú ý, < 50 Nguy hiểm.

## 10. Hiệu năng
- Mọi tác vụ quét chạy ngoài UI thread, `Parallel.ForEachAsync` với MaxDOP = max(2, ProcessorCount/2); mỗi file kiểm tra chữ ký có timeout riêng (mặc định 5s).
- DataGrid dùng `VirtualizingPanel.IsVirtualizing=True`, `VirtualizationMode=Recycling`.
- Không giữ toàn bộ dữ liệu NVD trong RAM: xử lý theo trang và ghi xuống SQLite.
- `MemoryTrim`: 3 giây sau mỗi lần quét/đối chiếu lại, chạy một GC nén (Aggressive, nén LOH) để trả heap đã cấp cho đỉnh tải về hệ điều hành (idle 184,5 MB → 49,2 MB). Giữ GC concurrent mặc định (tắt đi làm đỉnh lúc quét vượt 250 MB).
- Đo Private Working Set = `Win32_PerfRawData_PerfProc_Process.WorkingSetPrivate` (bộ đếm "Working Set - Private"), lấy mẫu mỗi giây bằng `build/measure-memory.ps1`; số đo ở [acceptance-report.md](acceptance-report.md) §3.

## 11. Đóng gói
Framework-dependent `win-x64` (`dotnet publish -c Release -r win-x64 --self-contained false`). Có installer Inno Setup (`installer/SentinelLite.iss`, kiểm tra .NET 10 Desktop Runtime và gỡ rule firewall `SentinelLite-*` khi gỡ cài đặt) và bản portable ZIP. Ký số (code signing) là bước phát hành riêng, không tự ký bằng chứng thư tự tạo.

## 12. Ngoài phạm vi v1 (roadmap)
WMI event subscription, COM hijack, IFEO, AppInit_DLLs, browser extension; Teams MSIX/Appx inventory; quét nhiều máy; dịch vụ nền; OSV khi có sản phẩm có ecosystem rõ ràng.

## 13. Giao diện (Giai đoạn 4)

- **MVVM**: `AppState` (kết quả quét, CVE, điểm, trạng thái nguồn, cờ bận) dùng chung; `ScanCoordinator` (quét → đối chiếu catalog/CVE → điểm → lưu), `IntelCoordinator` (đồng bộ, API key đọc từ Credential Manager, NCSC chỉ HTTPS), `ActionService` (mọi hành động thay đổi hệ thống: xác nhận mặc định "Không" → elevator/winget → audit → lịch sử backup/vá), `ReportExporter`. ViewModel không gọi API Windows trực tiếp, trừ: mở liên kết HTTPS do người dùng bấm (`Browser`, chặn `file:`/`javascript:`/userinfo) và mở thư mục dữ liệu bằng `explorer.exe` (ArgumentList).
- **Composition root** duy nhất: `Composition/AppServices.Build` (DI `ValidateOnBuild`). Serilog file cuộn theo ngày, giữ 7 file, tối đa 10MB/file.
- **Khởi động**: thư mục dữ liệu → Serilog → bắt ngoại lệ toàn cục (Dispatcher: log + hộp thoại tiếng Việt + gỡ cờ bận; AppDomain: log + báo trước khi đóng; Task: log) → kiểm tra OS (D13) → khởi tạo DB (hỏng → `.bak-…` + thông báo trên đầu cửa sổ) → nạp catalog (lỗi/quá 90 ngày → dải cảnh báo) → cửa sổ → trạng thái nguồn → quét nhanh → tự đồng bộ nếu bật và dữ liệu KEV cũ hơn 12 giờ.
- **Đối chiếu lại sau đồng bộ** ghi đè `CveMatches` và điểm của lần quét hiện tại (`ScanRunRepository.UpdateScoreAsync`).
- **Màn hình**: Dashboard (đồng hồ điểm vẽ bằng `Path`/`ArcSegment`; bấm để xem từng khoản trừ + công thức; 4 thẻ; dải KEV), Dịch vụ & Tiến trình (chip lọc, DataGrid ảo hóa, gộp tiến trình nhiều phiên bản theo file, panel lý do chấm điểm), Lỗ hổng & Bảo mật (trạng thái từng nguồn, CVE Confirmed có "Vá ngay"/"Mở trang tải chính thức", "Vá tất cả khẩn cấp" = Confirmed ∧ (KEV ∨ CVSS ≥ 7) ∧ có Package ID, Probable tách riêng, hardening Khắc phục/Hoàn tác/"Do chính sách tổ chức quản lý", Windows Update, tin NCSC, phần mềm đã cài), Cổng mạng (lọc TCP/UDP, LISTENING/ESTABLISHED, chỉ kết nối ra ngoài, tìm cổng/PID/IP; đóng chỉ TCP IPv4 ESTABLISHED), Cài đặt, Giới thiệu.
- **Bàn phím/DPI**: PerMonitorV2; viền focus cho nút/chip/menu; F5 quét nhanh, Esc hủy, phím tắt Alt (_Quét nhanh, Quét _sâu, _Xuất báo cáo). Test `XamlLoadTests` nạp mọi màn hình với tài nguyên thật và dàn trang ở 1366×768.
- **Báo cáo**: JSON `schemaVersion` 1 (mask lại command-line); HTML một file, `HtmlEncoder` (chỉ escape ký tự nhạy cảm, giữ tiếng Việt), CSP `default-src 'none'`, không script/ảnh/liên kết ngoài, CSS in ấn; hộp thoại cảnh báo dữ liệu nhạy cảm trước khi lưu.
