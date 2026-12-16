# PROMPT TRIỂN KHAI HOÀN THIỆN SẢN PHẨM SENTINELLITE

## ROLE & OBJECTIVE
Bạn là chuyên gia An ninh mạng (Cybersecurity), phân tích persistence/malware trên Windows và kỹ sư C#/.NET WPF hiệu năng cao. Hãy thiết kế và triển khai hoàn thiện sản phẩm Desktop Windows tên **SentinelLite**: theo dõi dịch vụ/tiến trình chạy ngầm, rà quét lỗ hổng và cấu hình bảo mật, giám sát cổng mạng, đồng bộ cảnh báo từ nguồn uy tín, hỗ trợ vá lỗi an toàn có sao lưu/hoàn tác, xuất báo cáo.

Làm việc liên tục đến khi sản phẩm hoàn thiện, build được, test đạt và đóng gói được (chỉ dừng xác nhận 1 lần duy nhất sau Giai đoạn 1, từ Giai đoạn 2–5 chạy liên tục). Chỉ dừng hỏi tôi thêm khi gặp quyết định không thể tự suy ra từ prompt này, hoặc hành động nguy hiểm trên máy thật. Không dừng ở bản demo, mockup hay code khung.

## BỐI CẢNH SẢN PHẨM (KHÓA CỨNG)
- Người dùng đích: cá nhân và quản trị viên IT kiểm tra một máy Windows của chính mình. Ngôn ngữ giao diện: tiếng Việt. Chỉ quét máy cục bộ.
- Hệ điều hành đích: Windows 11 x64; tương thích Windows 10 22H2 x64 nếu không tốn thêm kiến trúc. Không hỗ trợ Windows Server trong v1.
- Thư mục dự án: `D:\ThucHanhAI\sentinel-lite`. Chỉ làm việc trong thư mục này. Git là nguồn sự thật; commit sau mỗi giai đoạn đạt kiểm chứng.
- Không telemetry, không tài khoản, không gửi inventory/hash/command-line lên bất kỳ server nào. Chỉ kết nối ra ngoài tới đúng các feed/API được liệt kê ở Module 4 và trang tải chính thức do người dùng bấm mở.
- Không phải antivirus/EDR: không kernel driver, không chặn tiến trình theo thời gian thực, không thay thế Windows Defender. Ghi rõ giới hạn này trong README và màn hình Giới thiệu.

## NON-GOALS (KHÔNG LÀM TRONG V1)
- Không quét nhiều máy, không dashboard tập trung, không Windows Service thường trú, không tự khởi động cùng Windows mặc định.
- Không dump credential, không bypass Defender/UAC, không sửa file hệ thống, không tự xóa file, không tự kill/disable/patch khi chưa xác nhận.
- Không dùng Electron, WebView2, trình duyệt nhúng.

## CÔNG NGHỆ & RÀNG BUỘC HIỆU NĂNG
- C# **.NET 10 LTS**, WPF, MVVM bằng CommunityToolkit.Mvvm, DI bằng Microsoft.Extensions.DependencyInjection, SQLite bằng Microsoft.Data.Sqlite, log bằng Serilog (file rolling, tối đa 7 ngày). Không thêm thư viện biểu đồ nặng; biểu đồ tròn vẽ bằng WPF Shapes.
- Kiến trúc: `SentinelLite.Core` (model, risk engine, interface), `SentinelLite.Infrastructure.Windows` (Win32 P/Invoke, registry, WUA, winget), `SentinelLite.Data` (SQLite), `SentinelLite.App` (WPF), `SentinelLite.Tests` (xUnit). Core không phụ thuộc WPF/registry để test được bằng fake provider.
- Nullable enable, warnings as errors, async/await đúng chuẩn, mọi thao tác quét/vá đều hủy được bằng CancellationToken và báo tiến độ bằng IProgress.
- Mục tiêu hiệu năng đo được trên máy Windows 11, RAM 16GB (đo Private Working Set, ghi rõ cách đo trong báo cáo nghiệm thu):
  - Idle sau khi mở Dashboard: mục tiêu ≤ 120MB.
  - Khi quét: mục tiêu ≤ 250MB, UI không đơ (quét ngoài UI thread, bảng dùng virtualization).
  - Quick Scan khi cache ấm: mục tiêu ≤ 10 giây; lần đầu cache lạnh: ≤ 30 giây. Nếu không đạt, báo số đo thật và nguyên nhân, không tuyên bố đạt khi chưa đo.
- Quét song song có giới hạn: `Parallel.ForEachAsync`, MaxDegreeOfParallelism = max(2, ProcessorCount/2), có timeout riêng cho kiểm tra chữ ký từng file.

## MÔ HÌNH QUYỀN & AN TOÀN CỦA CHÍNH ỨNG DỤNG
- App chính chạy `asInvoker` (không bắt UAC mỗi lần mở). Việc đọc nào không đủ quyền thì hiển thị "Không đủ quyền đọc" cho mục đó, không coi là lỗi/rủi ro.
- Hành động cần quyền cao (kill tiến trình của user khác/hệ thống, disable service, hardening, vá Windows) phải xin nâng quyền tại thời điểm thực hiện, qua hộp thoại xác nhận nêu rõ: sẽ làm gì, ảnh hưởng gì, cách hoàn tác. Cơ chế kỹ thuật: dùng chính SentinelLite.App.exe chạy chế độ `--elevated-action <đường-dẫn-file-lệnh-json>` qua ProcessStartInfo với Verb="runas", UseShellExecute=true; nhánh elevated phải rẽ ngay trong Main trước khi khởi tạo WPF/DI/single-instance mutex, thực thi xong ghi file kết quả JSON và trả mã thoát. Nếu người dùng từ chối UAC, hủy hành động êm, không báo lỗi đỏ.
- CHỐNG LỢI DỤNG ELEVATOR (bắt buộc, đây là bề mặt leo thang đặc quyền): file lệnh JSON nằm ở thư mục user ghi được nên không được tin cậy. Tiến trình elevated phải tự kiểm chứng lại toàn bộ chính sách, không tin app chính: (1) chỉ chấp nhận action thuộc enum allowlist cố định (KillProcess, StopService, DisableService, RestoreService, ApplyHardening, RollbackHardening, CloseTcpConnection, InstallWindowsUpdates), tuyệt đối không nhận lệnh shell/đường dẫn exe/Package ID tùy ý từ JSON; (2) schema chặt, trường lạ bị từ chối, file lệnh có nonce dùng một lần + thời hạn 2 phút, xóa ngay sau khi đọc; (3) kiểm chứng lại đối tượng tại thời điểm thực thi: kill phải khớp PID + thời điểm khởi động tiến trình + đường dẫn file (chống PID reuse), vẫn chặn tiến trình hệ thống cốt lõi; hardening chỉ nhận mã mục cố định (DisableSmbV1, BlockRdpExternal, EnableUac); (4) tiến trình elevated tự hiển thị hộp thoại xác nhận cuối cùng mô tả đúng hành động sắp làm trước khi thực thi, để hành động bị sửa lén vẫn lộ diện trước mắt người dùng; (5) file kết quả dùng tên ngẫu nhiên kèm nonce, app chính kiểm tra nonce trước khi tin kết quả; (6) elevator không ghi trực tiếp SQLite (tránh khóa DB hai tiến trình), chỉ trả kết quả, app chính ghi audit log.
- Winget chạy bằng quyền user hiện tại, không chạy qua elevator: gói per-user cài dưới profile admin sẽ sai phạm vi; installer của gói tự xin UAC khi cần.
- Mọi lệnh ngoài (winget, PowerShell nếu buộc dùng) chạy bằng ProcessStartInfo với ArgumentList từng tham số, tuyệt đối không nối chuỗi shell; Package ID chỉ lấy từ bảng ánh xạ allowlist nội bộ, không lấy từ dữ liệu feed/registry đưa thẳng vào lệnh.
- Feed tải về: chỉ HTTPS, giới hạn dung lượng, timeout, kiểm tra Content-Type; parse XML/RSS phải tắt DTD/XXE; dữ liệu feed không bao giờ được thực thi hay đưa vào lệnh.
- Command-line của tiến trình có thể chứa mật khẩu/token: che (mask) các tham số dạng password/token/secret/key trong UI, log và báo cáo.
- Audit log cục bộ cho mọi hành động thay đổi hệ thống: thời gian, hành động, đối tượng, kết quả, mã thoát, đường dẫn backup. Không ghi secret.
- Dữ liệu cục bộ: DB và log ở `%LocalAppData%\SentinelLite\`, backup ở `%LocalAppData%\SentinelLite\Backups\`. Báo cáo xuất ra chứa inventory nhạy cảm: hiển thị cảnh báo trước khi xuất.

## MODULE 1: DỊCH VỤ, TIẾN TRÌNH & PERSISTENCE
Quét: Windows Services (tên, display name, trạng thái, start type, tài khoản chạy, đường dẫn binary + tham số), Scheduled Tasks (trigger, action, principal), Registry Run/RunOnce HKLM+HKCU (cả view 32/64-bit), Startup Folders (user + all users), Running Processes (PID, PPID, executable path, command-line đã mask, thời điểm khởi động, user sở hữu nếu đọc được).
- Ngoài phạm vi v1 (ghi vào roadmap, không làm): WMI event subscription, COM hijack, IFEO, AppInit_DLLs, browser extension.
- Kiểm tra chữ ký số phân biệt 5 trạng thái, không gộp lỗi thành "không chữ ký": ValidEmbedded, ValidCatalog (file Windows ký bằng catalog), Unsigned, Invalid, Unknown/Error. Lấy thêm tên nhà phát hành từ chứng thư (signer subject) khi có.
- Cache SQLite theo khóa (đường dẫn chuẩn hóa + kích thước + thời gian sửa + SHA-256): file không đổi thì dùng lại kết quả chữ ký; file đổi thì kiểm tra lại. Ghi rõ cache không dùng để kết luận "an toàn vĩnh viễn".
- Risk Scoring (điểm cộng dồn, hiển thị từng lý do cho người dùng, không chỉ hiện nhãn):
  - Chữ ký Invalid: +60. Unsigned: +30. Unknown/Error: +10.
  - Chạy từ %TEMP%, %APPDATA%, C:\Users\Public, thư mục Downloads: +25.
  - Tên giả mạo tiến trình hệ thống (svchost, lsass, csrss, smss, winlogon, explorer, dllhost, rundll32...) nhưng đường dẫn ngoài thư mục hệ thống hợp lệ: +50.
  - Service/task chạy bằng SYSTEM nhưng binary nằm ở thư mục user ghi được: +40.
  - Command-line chứa mẫu đáng ngờ (powershell -enc, mshta http, rundll32 với DLL ở thư mục user, certutil -urlcache): +30.
  - Có chữ ký hợp lệ của Microsoft và đường dẫn hệ thống chuẩn: điểm trần tối đa 10.
  - Phân loại: 0–9 Safe, 10–29 Low, 30–59 Medium, 60–89 High, ≥90 Critical.
- Whitelist: người dùng đưa vào danh sách bỏ qua theo bộ ba (đường dẫn + SHA-256 + signer), kèm lý do và ngày hết hạn tùy chọn; file thay đổi hash thì whitelist tự mất hiệu lực và cảnh báo lại.
- Hành động (đều có xác nhận + audit log): xem chi tiết, mở thư mục chứa file, kill process (chặn kill tiến trình hệ thống cốt lõi như lsass/csrss/smss/wininit; cảnh báo mạnh với tiến trình hệ thống khác), dừng/vô hiệu hóa service (ghi lại start type cũ để khôi phục), whitelist.
- Chi tiết triển khai phải xử lý đúng, không bỏ qua: service chạy qua svchost phải đọc thêm ServiceDll trong registry để biết DLL thật; đường dẫn binary mở rộng biến môi trường và tách tham số đúng chuẩn Windows; Scheduled Tasks đọc qua Task Scheduler COM API, không parse output schtasks; command-line tiến trình đọc qua NtQueryInformationProcess, tiến trình 32-bit/protected/không đủ quyền thì trả Unknown kèm lý do, không suy diễn rủi ro; kiểm chứng chữ ký catalog dùng CryptCATAdmin API, không làm được thì trả Unknown chứ không trả Unsigned, và có test với một file hệ thống ký catalog thật + một file unsigned mẫu tự tạo trong test.

## MODULE 2: LỖ HỔNG & CẤU HÌNH BẢO MẬT
- Software Inventory: đọc Uninstall keys HKLM/HKCU, cả view 32/64-bit; lấy tên, nhà phát hành, phiên bản, ngày cài, thư mục cài; khử trùng lặp; bỏ qua bản cập nhật KB và component hệ thống không phải ứng dụng độc lập (có bộ lọc hiển thị tất cả khi người dùng muốn).
- Hardening Check, mỗi mục trả về trạng thái Đạt / Chưa đạt / Không xác định được + bằng chứng đọc được + cách khắc phục:
  - Phiên bản/build Windows và trạng thái Windows Update (bản vá bảo mật còn thiếu, lần kiểm tra cuối).
  - Windows Defender: bật/tắt, real-time protection, tuổi định nghĩa virus.
  - Windows Firewall: trạng thái 3 profile (Domain/Private/Public).
  - UAC: bật/tắt và mức độ.
  - SMBv1: đang bật hay tắt.
  - RDP: đang bật hay không, cổng 3389 có rule firewall cho phép từ mạng ngoài hay không (phân biệt "RDP bật trong LAN" với "mở ra Internet"; không kết luận mở Internet chỉ từ việc cổng đang LISTENING).
  - BitLocker ổ hệ thống, Secure Boot (chỉ báo cáo, không tự sửa).
- Nếu cấu hình bị Group Policy quản lý, hiển thị "Do chính sách tổ chức quản lý" và vô hiệu hóa nút sửa tại chỗ.

## MODULE 3: CỔNG MẠNG & KẾT NỐI
- Dùng IP Helper API (GetExtendedTcpTable/GetExtendedUdpTable) liệt kê TCP/UDP, IPv4 + IPv6: giao thức, địa chỉ/cổng cục bộ, địa chỉ/cổng từ xa, trạng thái, PID, tên tiến trình, đường dẫn file.
- Bộ lọc: TCP/UDP, LISTENING/ESTABLISHED, chỉ kết nối ra ngoài, tìm kiếm theo cổng/tiến trình/IP.
- Gắn cờ: tiến trình Unsigned/High-risk đang có kết nối ESTABLISHED ra IP công cộng; cổng LISTENING thuộc tiến trình không rõ nguồn gốc.
- Hành động: xem tiến trình liên quan; đóng kết nối TCP (SetTcpEntry) chỉ khi có xác nhận và đủ quyền, ghi audit log; UDP không có nút đóng. Không tự chặn IP.

## MODULE 4: THREAT INTELLIGENCE & VÁ LỖI
### 4.1 Nguyên tắc đối chiếu CVE (phần khó nhất — làm đúng, không báo khống)
- Bảng ánh xạ sản phẩm nội bộ `product-catalog.json` (đóng gói kèm app, có version): mỗi mục gồm mẫu tên hiển thị (regex), nhà phát hành, CPE 2.3, Winget Package ID (nếu có), URL tải chính thức, ghi chú. Khởi tạo tối thiểu 30 sản phẩm phổ biến: Chrome, Edge, Firefox, 7-Zip, WinRAR, VLC, Zoom, Teams, Office, Adobe Acrobat/Reader, Java, Python, Node.js, Git, VS Code, Notepad++, PuTTY, WinSCP, FileZilla, AnyDesk, TeamViewer, UltraViewer, K-Lite, OBS, Telegram, Zalo PC, Foxit, LibreOffice, OpenVPN, Wireshark.
- Mức tin cậy đối chiếu: Confirmed (khớp catalog + phiên bản đọc được), Probable (khớp tên gần đúng), Unknown. Chỉ Confirmed mới hiển thị CVE như kết luận và mới có nút "Vá ngay". Probable hiển thị "Cần xác minh thủ công", không tính vào điểm bảo mật.
- CHỐNG BỊA CATALOG (bắt buộc): CPE, Winget Package ID và URL trong product-catalog.json không được viết theo trí nhớ. Mỗi mục phải có trường verifiedDate + nguồn kiểm chứng; Winget ID kiểm chứng bằng `winget show --id <id> --exact` trên máy build, CPE kiểm chứng tồn tại trong NVD CPE dictionary. Mục chưa kiểm chứng được thì đánh dấu unverified và chỉ cho mức Probable, không có nút Vá ngay. Có test validate schema catalog, trùng regex, trùng Package ID. Catalog có ngày phát hành; quá 90 ngày app cảnh báo catalog có thể đã cũ.
- So sánh phiên bản: không so chuỗi, không giả định semver. Phải cài bộ so sánh theo đoạn số/chữ có test cho các dạng thật (Chrome 4 đoạn, Java 8u421, Office build, Firefox ESR, Teams). Đánh giá dải bị ảnh hưởng theo đúng tiêu chí NVD (versionStartIncluding/Excluding, versionEndIncluding/Excluding, cờ vulnerable, cấu trúc configurations AND/OR) hoặc truy vấn NVD bằng cpeName chính xác để NVD tự lọc; chọn một cách, ghi vào tài liệu kiến trúc và test bằng dữ liệu mẫu. Phân trang NVD theo totalResults/resultsPerPage, không chỉ lấy trang đầu.
- Ghi nguồn dữ liệu trong màn hình Giới thiệu và báo cáo, gồm dòng bắt buộc của NVD: "This product uses the NVD API but is not endorsed or certified by the NVD."
- NVD API 2.0: tra theo CPE, lấy CVE, CVSS, dải phiên bản bị ảnh hưởng, bản vá tham chiếu. API key tùy chọn do người dùng nhập trong Cài đặt, lưu ở Windows Credential Manager, không lưu plaintext, không ghi log. Tôn trọng rate limit (không key: 5 request/30 giây; có key: 50/30 giây), có hàng đợi, retry backoff, cache SQLite theo CPE + thời gian; đồng bộ tăng dần theo lastMod khi phù hợp. Lỗi mạng/rate-limit phải hiển thị trạng thái nguồn dữ liệu, dùng cache cũ kèm nhãn "dữ liệu lúc HH:mm dd/MM".
- CISA KEV: tải JSON chính thức https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json , cache SQLite. Gắn nhãn [KHẨN CẤP - CISA KEV] chỉ khi CVE đã đối chiếu Confirmed trùng cveID trong KEV. Không kết luận máy bị ảnh hưởng chỉ vì tên vendor/product trong KEV giống tên phần mềm đã cài (KEV không có dải phiên bản).
- OSV.dev: chỉ dùng cho sản phẩm trong catalog có ánh xạ ecosystem rõ ràng; không dùng OSV để tra tên ứng dụng Windows tùy ý.
- NCSC Việt Nam: kiểm chứng URL RSS/Atom chính thức còn hoạt động tại thời điểm triển khai; nếu không có feed chính thức ổn định, để ô cấu hình URL feed trong Cài đặt (mặc định trống, tính năng tắt) và ghi rõ trong README — tuyệt đối không bịa URL.
- Đồng bộ: thủ công bằng nút "Đồng bộ ngay"; tự động khi mở app nếu lần đồng bộ cuối cách hơn 12 giờ (cài đặt bật/tắt, mặc định bật). Không chạy nền khi app đã đóng trong v1.

### 4.2 Vá lỗi
- Phần mềm bên thứ ba qua winget: chỉ với Package ID trong allowlist catalog; chạy `winget upgrade --id <id> --exact --silent --accept-source-agreements --accept-package-agreements` bằng ArgumentList, stream log ra UI, timeout, nút hủy; xử lý mã thoát đặc biệt (đã mới nhất, cần khởi động lại 3010, ứng dụng đang chạy). Sau khi vá, quét lại phiên bản để xác minh, không chỉ tin mã thoát. Không có gói winget: nút "Mở trang tải chính thức" dùng URL trong catalog.
- "Vá tất cả lỗ hổng khẩn cấp": liệt kê trước danh sách sẽ vá, người dùng xác nhận một lần cho cả danh sách đã hiển thị; vá tuần tự từng gói, một gói lỗi không dừng các gói còn lại, báo cáo tổng kết từng gói.
- Windows Update qua WUA API (COM): ưu tiên Late Binding (Type.GetTypeFromProgID("Microsoft.Update.Session")) để tránh phụ thuộc COM Interop khi build CLI, nhưng phải bọc sau interface có fake cho test, xử lý HRESULT/thời gian chờ (search có thể mất vài phút, phải báo tiến độ và cho hủy ở mức UI), chấp nhận EULA của bản vá chỉ sau khi người dùng xác nhận. Liệt kê bản vá bảo mật còn thiếu (KB, tiêu đề, mức độ), cho phép tải/cài đặt khi người dùng xác nhận; tôn trọng WSUS/chính sách tổ chức; không tự khởi động lại máy, chỉ thông báo cần restart.
- One-Click Hardening (Tắt SMBv1, tạo rule Firewall chặn RDP 3389 từ mạng ngoài, bật UAC): trước khi sửa bắt buộc sao lưu trạng thái hiện tại (JSON mô tả + .reg/.wfw khi áp dụng được) vào thư mục Backups kèm timestamp; nút Hoàn tác khôi phục đúng trạng thái cũ và kiểm chứng lại sau hoàn tác; mục nào cần restart thì ghi rõ. Không sửa mục đang bị Group Policy quản lý. Mọi thao tác hardening phải idempotent (chạy hai lần không tạo rule trùng, không ghi đè backup gốc); rule firewall do app tạo đặt tên tiền tố "SentinelLite-" để nhận diện và gỡ sạch khi hoàn tác/gỡ cài đặt.

## MODULE 5: GIAO DIỆN & BÁO CÁO
- WPF Dark Mode, sidebar trái: Dashboard, Dịch vụ & Tiến trình, Lỗ hổng & Bảo mật, Cổng mạng, Cài đặt, Giới thiệu. Hỗ trợ DPI scaling, điều hướng bàn phím cơ bản, không cắt chữ ở độ phân giải 1366×768.
- Dashboard: điểm bảo mật 0–100 kèm công thức minh bạch (bắt đầu 100; trừ điểm theo số mục Critical/High, CVE Confirmed theo CVSS, KEV trừ nặng nhất, hardening chưa đạt; có trần trừ cho từng nhóm để một nhóm không kéo điểm về 0 vô lý; bấm vào điểm xem chi tiết từng khoản trừ), thẻ thống kê (dịch vụ ngầm rủi ro cao, CVE đã xác nhận, cổng đang mở, RAM/CPU của chính app), cảnh báo ưu tiên KEV, nút Quét nhanh/Quét sâu, trạng thái lần quét/đồng bộ cuối.
  - Định nghĩa: Quét nhanh = tiến trình + persistence + hardening + cổng mạng, dùng cache chữ ký. Quét sâu = Quét nhanh + kiểm tra lại chữ ký toàn bộ không dùng cache + đối chiếu CVE mới nhất.
- Màn hình Dịch vụ & Tiến trình: tìm kiếm, lọc (Tất cả/Chạy ngầm/Chưa xác minh/Rủi ro cao/Whitelist), bảng virtualization, panel chi tiết phải hiển thị lý do chấm điểm.
- Màn hình Lỗ hổng & Bảo mật: thanh trạng thái từng nguồn dữ liệu (CISA KEV/NVD/NCSC + thời điểm đồng bộ + nút Đồng bộ), bảng CVE (sản phẩm, phiên bản hiện tại, CVE, CVSS, KEV, phiên bản vá, nút Vá ngay), bảng Hardening (trạng thái, bằng chứng, nút Khắc phục/Hoàn tác), bảng tin NCSC nếu có feed.
- Màn hình Cổng mạng: bộ lọc như Module 3, bảng ánh xạ PID, nút xem tiến trình/đóng kết nối TCP.
- Cài đặt: tự đồng bộ khi mở app, nhập/xóa NVD API key, URL feed NCSC, quản lý whitelist, thư mục backup, xóa cache.
- Xuất báo cáo JSON (có schemaVersion, thời điểm quét, phiên bản app, toàn bộ kết quả đã mask secret) và HTML độc lập một file (không tài nguyên ngoài, encode mọi dữ liệu, in được). Cảnh báo dữ liệu nhạy cảm trước khi xuất.

## ĐỘ BỀN ỨNG DỤNG
- Single-instance cho app chính (mở lần hai thì đưa cửa sổ cũ lên trước); nhánh --elevated-action không bị single-instance chặn.
- Bắt ngoại lệ toàn cục: ghi log, hiển thị thông báo tiếng Việt dễ hiểu, không sập im lặng; DB/settings hỏng thì sao lưu file hỏng sang tên .bak-timestamp và khởi tạo lại, báo cho người dùng, không xóa thẳng.
- Defender có thể bị thay bởi antivirus bên thứ ba: Module 2 phải phân biệt "Defender tắt vì có AV khác đang bảo vệ" với "không có bảo vệ nào", đọc qua Security Center/WMI khi có thể, không kết luận máy mất an toàn chỉ vì Defender tắt.

## DỮ LIỆU SQLITE
Schema có migration theo version, bật WAL + foreign_keys. Tối thiểu các bảng: FileSignatureCache, ScanRuns, Findings (kết quả từng lần quét), Whitelist, SoftwareInventory, ProductCatalogMeta, CveMatches, KevEntries, FeedSyncState, PatchHistory, BackupHistory, AuditLog, Settings. Có chức năng xóa cache và giới hạn dung lượng/retention cho lịch sử quét (mặc định giữ 30 lần quét gần nhất).

## KIỂM THỬ & NGHIỆM THU (BẮT BUỘC)
- Unit test: risk scoring (đủ các ca biên), đối chiếu catalog/CPE và mức tin cậy, parse KEV/NVD bằng dữ liệu mẫu đóng gói trong test, mask secret trong command-line, công thức điểm bảo mật, whitelist mất hiệu lực khi hash đổi.
- Test tích hợp chỉ chạy khi bật cờ opt-in; test hành động thay đổi hệ thống (kill, disable, hardening, patch) chỉ dùng fake/mock hoặc máy ảo snapshot — tuyệt đối không chạy thử các hành động này trên máy thật của tôi.
- Build sạch không warning; chạy toàn bộ test và báo kết quả thật (số test đạt/trượt).
- Đo hiệu năng thật theo mục tiêu ở trên và ghi vào báo cáo nghiệm thu; chưa đo thì ghi "chưa đo".
- Đóng gói: bản framework-dependent win-x64 + installer Inno Setup + bản portable ZIP; ghi rõ máy đích cần .NET 10 Desktop Runtime (installer kiểm tra và hướng dẫn). Nếu máy không có ISCC.exe trong PATH thì vẫn sinh đầy đủ script .iss + hướng dẫn lệnh build sau, không dừng quy trình. Ghi chú việc ký số ứng dụng (code signing) để tránh SmartScreen là bước phát hành riêng, không tự ký bằng chứng thư tự tạo rồi tuyên bố an toàn.
- Tài liệu: README (cài đặt, sử dụng, giới hạn), CLAUDE.md (ràng buộc cốt lõi), docs/architecture.md, docs/product-catalog.md (cách thêm sản phẩm vào catalog), CHANGELOG.

## QUY TRÌNH THỰC HIỆN
1. Giai đoạn 1: Khởi tạo solution, CLAUDE.md, schema SQLite, product-catalog.json ban đầu, tài liệu kiến trúc. Build kiểm tra + Commit. DỪNG LẠI 1 LẦN DUY NHẤT ĐỢI TÔI XÁC NHẬN KIẾN TRÚC.
2. Giai đoạn 2: Core + Infrastructure cho Module 1, 2, 3 kèm unit test risk scoring. Build + test. Commit.
3. Giai đoạn 3: ThreatFeedService + PatchExecutionService (Module 4) kèm backup/rollback và test parse/đối chiếu. Build + test. Commit.
4. Giai đoạn 4: Giao diện WPF Module 5, xuất báo cáo, cài đặt. Build + test. Commit.
5. Giai đoạn 5: Đóng gói installer + portable, đo hiệu năng, viết báo cáo nghiệm thu đối chiếu từng tiêu chí trong prompt này: đạt/chưa đạt/chưa đo, kèm bằng chứng (lệnh đã chạy, kết quả test, số đo). Commit cuối.

Mỗi giai đoạn xong phải build và chạy test trước khi sang giai đoạn sau; lỗi thì sửa ngay, không để dồn. Không tuyên bố hoàn thành tính năng chưa chạy kiểm chứng. Sau khi tôi xác nhận xong Giai đoạn 1, chạy liên tục từ Giai đoạn 2 đến hết Giai đoạn 5. Hãy bắt đầu từ Giai đoạn 1 ngay bây giờ.
