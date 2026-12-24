# Giới thiệu SentinelLite 1.0

SentinelLite là phần mềm chạy trên máy tính Windows cá nhân, giúp bạn **tự kiểm tra mức độ an toàn của máy**:
những gì đang chạy ngầm, phần mềm nào đang có lỗ hổng bảo mật đã công bố, cấu hình Windows nào còn yếu, và cổng mạng nào đang mở.
Sau mỗi lần quét, SentinelLite cho bạn một **điểm bảo mật từ 0 đến 100**, kèm giải thích từng khoản bị trừ và cách khắc phục.

Toàn bộ giao diện bằng tiếng Việt, giao diện tối, dùng được bằng chuột hoặc bàn phím.

---

## 1. SentinelLite dành cho ai?

- Người dùng cá nhân, văn phòng muốn biết máy mình có "vấn đề" gì về bảo mật mà không cần kiến thức chuyên sâu.
- Người làm IT hỗ trợ cần một công cụ nhẹ để rà nhanh một máy và xuất báo cáo.
- Người muốn kiểm tra xem phần mềm đang cài (Chrome, Zoom, WinRAR, AnyDesk, Zalo…) đã cập nhật bản vá lỗ hổng chưa.

## 2. SentinelLite là gì – và KHÔNG là gì

| SentinelLite **làm** | SentinelLite **không làm** |
|---|---|
| Quét và **đánh giá rủi ro** máy tại thời điểm bạn bấm quét | Không phải phần mềm diệt virus (antivirus) hay EDR, **không thay thế** Microsoft Defender |
| Giải thích vì sao một mục bị coi là rủi ro | Không chặn mã độc theo thời gian thực, không cài driver vào nhân hệ điều hành |
| Đề xuất cách khắc phục, chỉ thực hiện **khi bạn xác nhận** | Không tự ý kết thúc tiến trình, tắt dịch vụ, vá hay sửa cấu hình |
| Chỉ quét **máy đang dùng** | Không quét máy khác trong mạng |
| Chạy khi bạn mở ứng dụng | Không chạy nền khi đã đóng, không tự khởi động cùng Windows |
| Cho phép hoàn tác các thay đổi cấu hình | Không sửa hay xóa file hệ thống |

> Hãy coi SentinelLite như một **"bác sĩ khám tổng quát"** cho máy tính: nó chỉ ra chỗ đáng lo và gợi ý cách xử lý.
> Việc bảo vệ liên tục vẫn là nhiệm vụ của Microsoft Defender (hoặc phần mềm diệt virus bạn đang dùng).

## 3. Năm nhóm tính năng chính

### 3.1. Tổng quan bảo mật (Dashboard)

Màn hình đầu tiên khi mở ứng dụng.

- **Điểm bảo mật 0–100** dạng đồng hồ màu:
  - 90–100: **An toàn** (xanh lá);
  - 75–89: **Khá an toàn**;
  - 50–74: **Cần chú ý** (vàng cam);
  - dưới 50: **Nguy hiểm** (đỏ).
- **Bấm vào điểm** để xem công thức và danh sách từng khoản bị trừ (ví dụ: "CVE-… (chrome) CVSS 8.8: −5").
- **Bốn thẻ tóm tắt**, bấm vào thẻ nào thì chuyển tới màn hình chi tiết tương ứng:
  - **Dịch vụ/tiến trình chạy ngầm rủi ro cao:** mức Cao hoặc Nghiêm trọng, chưa được bạn đánh dấu tin cậy.
  - **Lỗ hổng CVE đã xác nhận:** số lỗ hổng chắc chắn ảnh hưởng tới phần mềm trên máy, kèm số lỗ hổng đang bị khai thác thực tế và số mục cần bạn tự xác minh.
  - **Cổng đang mở (lắng nghe):** số cổng mạng đang mở và số mục mạng có cảnh báo.
  - **SentinelLite đang dùng:** RAM và CPU của chính ứng dụng, để bạn thấy nó nhẹ thế nào.
- **Dải cảnh báo KHẨN CẤP** màu đỏ, chỉ hiện khi máy có lỗ hổng nằm trong danh sách "đang bị khai thác thực tế" của CISA (Mỹ). Có nút **Xem & vá**.
- **Các nút chính:** Quét nhanh, Quét sâu, Hủy, Xuất báo cáo; kèm thời điểm quét gần nhất và trạng thái dữ liệu cảnh báo.

### 3.2. Dịch vụ & Tiến trình (những gì chạy ngầm trên máy)

SentinelLite liệt kê mọi thứ có thể tự chạy trên máy:

| Loại | Ý nghĩa |
|---|---|
| **Tiến trình** | Chương trình đang chạy ngay lúc này |
| **Dịch vụ** | Windows Service, thường chạy ngầm từ lúc bật máy |
| **Tác vụ lập lịch** | Task Scheduler: chương trình được hẹn giờ chạy |
| **Khởi động cùng máy** | Mục trong Run/RunOnce của registry (cả 32 và 64 bit) và thư mục Startup |

Với mỗi mục, SentinelLite:

1. **Kiểm tra chữ ký số** của file chương trình. Kết quả là một trong các trạng thái sau:
   - "Hợp lệ (tên nhà phát hành)": file có chữ ký riêng;
   - "Hợp lệ – catalog": chữ ký nằm trong danh mục của Windows;
   - "Chưa ký";
   - "Chữ ký KHÔNG hợp lệ": file có thể đã bị sửa;
   - "Không xác định": không kiểm tra được.

   Nếu Windows không cho phép đọc file, SentinelLite ghi **"Không đủ quyền đọc"** và **không** coi đó là rủi ro.
2. **Chấm điểm rủi ro** bằng cách cộng điểm theo các dấu hiệu bên dưới. Mọi lý do đều hiện rõ trong mục "Lý do chấm điểm".

   | Dấu hiệu | Điểm |
   |---|---|
   | Chữ ký số không hợp lệ | +60 |
   | Mang tên tiến trình hệ thống (svchost, lsass, explorer…) nhưng nằm sai thư mục: dấu hiệu giả mạo | +50 |
   | Chạy bằng tài khoản đặc quyền cao nhất (SYSTEM) nhưng file nằm trong thư mục người dùng ghi được | +40 |
   | File không có chữ ký số | +30 |
   | Dòng lệnh chứa mẫu thường gặp ở mã độc (xem dưới bảng) | +30 |
   | Chạy từ thư mục người dùng ghi được: Temp, AppData, Public, Downloads | +25 |
   | Không kiểm tra được chữ ký | +10 |

   Các mẫu dòng lệnh đáng ngờ gồm:
   - PowerShell chạy lệnh mã hóa base64;
   - mshta chạy script từ xa;
   - certutil -urlcache;
   - rundll32 nạp DLL từ thư mục người dùng.

   Từ tổng điểm ra mức rủi ro:

   | Tổng điểm | Mức rủi ro |
   |---|---|
   | dưới 10 | **An toàn** |
   | 10–29 | **Thấp** |
   | 30–59 | **Trung bình** |
   | 60–89 | **Cao** |
   | từ 90 | **Nghiêm trọng** |

   File của Microsoft có chữ ký hợp lệ và nằm đúng thư mục hệ thống thì phần điểm về file bị giới hạn tối đa 10, để tránh báo động nhầm.
3. **Hiển thị chi tiết:**
   - đường dẫn file, dòng lệnh, tiến trình cha, tài khoản chạy, kiểu khởi động, người ký, mã SHA-256;
   - mọi mật khẩu, token hay key xuất hiện trong dòng lệnh đều được **che** trước khi hiển thị.

**Các thao tác** (đều hỏi xác nhận):

| Thao tác | Cách hoạt động |
|---|---|
| **Mở thư mục chứa file** | Mở thư mục chứa file trong File Explorer |
| **Kết thúc tiến trình** | Trước khi kết thúc, SentinelLite kiểm tra lại đúng tiến trình (PID, thời điểm khởi động, đường dẫn). Tiến trình lõi của Windows (lsass, csrss, smss, wininit…) bị **cấm** kết thúc. |
| **Dừng dịch vụ** | Dừng một dịch vụ đang chạy |
| **Vô hiệu hóa dịch vụ** | Lưu lại kiểu khởi động cũ để **hoàn tác** được. Dịch vụ lõi bị cấm. |
| **Thêm whitelist** | Đánh dấu một file là tin cậy. Whitelist gắn với **đúng nội dung file** (đường dẫn + SHA-256 + người ký): nếu file bị thay đổi, cảnh báo sẽ quay lại. |

**Bộ lọc nhanh** (có đếm số lượng): Tất cả · Chạy ngầm · Chưa xác minh · Rủi ro cao · Whitelist; kèm ô tìm theo tên, PID, đường dẫn, người ký.

### 3.3. Lỗ hổng & Bảo mật

#### a) Lỗ hổng phần mềm đã cài (CVE)

SentinelLite đọc danh sách phần mềm đã cài, rồi đối chiếu với một **danh mục 32 phần mềm phổ biến đã được kiểm chứng**:

> Google Chrome, Microsoft Edge, Mozilla Firefox, Firefox ESR, 7-Zip, WinRAR, VLC, Zoom Workplace, Microsoft Teams (classic),
> Microsoft 365/Office, Adobe Acrobat Reader, Adobe Acrobat, Java (Oracle JRE), Python, Node.js, Git for Windows, Visual Studio Code,
> Notepad++, PuTTY, WinSCP, FileZilla Client, AnyDesk, TeamViewer, UltraViewer, K-Lite Codec Pack, OBS Studio, Telegram Desktop,
> Zalo PC, Foxit PDF Reader, LibreOffice, OpenVPN Community, Wireshark.

Với các phần mềm này, SentinelLite tra **cơ sở dữ liệu lỗ hổng quốc gia Mỹ (NVD)** và so **chính xác phiên bản** đang cài với dải phiên bản bị ảnh hưởng. Kết quả chia thành hai nhóm:

- **Đã xác nhận:** chắc chắn phiên bản trên máy bị ảnh hưởng. Chỉ nhóm này mới được tính vào điểm và mới có nút vá. Mỗi lỗ hổng hiển thị:
  - mã CVE (bấm để mở trang NVD);
  - điểm nghiêm trọng CVSS;
  - nhãn **KEV** nếu đang bị khai thác thực tế;
  - phiên bản có bản sửa.
- **Cần xác minh thủ công:** SentinelLite chưa đủ căn cứ để kết luận, ví dụ không so được phiên bản. Nhóm này **không** bị coi là lỗ hổng và không bị trừ điểm; bạn nên tự kiểm tra trên trang của nhà phát hành.

**Vá lỗi:**

- **Vá ngay (winget):** cập nhật phần mềm qua winget, trình quản lý gói chính thức của Microsoft.
  - Chỉ dùng mã gói đã kiểm chứng trong danh mục.
  - Sau khi cài, SentinelLite đọc lại phiên bản để chắc chắn đã lên bản mới.
- **Mở trang tải chính thức:** dùng cho phần mềm không cập nhật được qua winget.
- **Vá tất cả khẩn cấp:** gom mọi lỗ hổng đã xác nhận thuộc CISA KEV hoặc có CVSS ≥ 7 mà vá được qua winget.
  - Hiện danh sách để bạn xác nhận **một lần**, rồi cập nhật lần lượt từng phần mềm.
  - Một phần mềm lỗi không làm dừng các phần mềm khác.
  - Có thể hủy phần còn lại giữa chừng; phần mềm đang cập nhật vẫn được cài xong.
  - Cuối cùng hiện bảng tổng kết.

#### b) Cấu hình bảo mật Windows (8 mục kiểm tra)

| Mục | SentinelLite kiểm tra gì |
|---|---|
| Phiên bản Windows & Windows Update | Windows Update có tìm bản cập nhật trong 14 ngày gần đây không; nếu bạn đã bấm tìm, còn thiếu bản vá bảo mật nào không |
| Chống mã độc | Microsoft Defender đang bật bảo vệ thời gian thực, **hoặc** một phần mềm diệt virus khác đang bật; dữ liệu nhận diện virus có còn mới không |
| Windows Firewall | Tường lửa bật ở cả 3 hồ sơ Domain / Private / Public |
| UAC | Kiểm soát tài khoản người dùng đang bật |
| SMBv1 | Giao thức chia sẻ file cũ (từng bị mã độc WannaCry lợi dụng) đã tắt |
| Remote Desktop (RDP) | Nếu RDP đang bật, tường lửa có cho phép kết nối từ mọi địa chỉ (kể cả Internet) không |
| BitLocker | Ổ hệ thống có được mã hóa |
| Secure Boot | Khởi động an toàn đang bật |

- Mỗi mục có trạng thái **Đạt / Chưa đạt / Không xác định**, kèm **bằng chứng** (SentinelLite đã đọc thấy gì) và **khuyến nghị**.
- Mục do Group Policy của công ty quản lý được ghi **"Do chính sách tổ chức quản lý"**; SentinelLite không sửa các mục này.
- **Khắc phục nhanh** có cho 3 mục. Mỗi lần khắc phục đều **sao lưu trước** và có thể **Hoàn tác**:
  - **Tắt SMBv1.**
  - **Bật UAC** ở mức mặc định.
  - **Chặn Remote Desktop từ Internet:** tạo một quy tắc tường lửa tên `SentinelLite-BlockRDP-External`; mạng nội bộ vẫn dùng RDP được.

#### c) Windows Update

Tìm các bản cập nhật Windows còn thiếu, chọn bản muốn cài rồi bấm **Cài bản đã chọn**. SentinelLite **không tự khởi động lại máy**.

#### d) Tin cảnh báo NCSC

Nếu bạn nhập địa chỉ feed tin của Trung tâm Giám sát an toàn không gian mạng quốc gia (NCSC) trong Cài đặt, các tin cảnh báo mới nhất sẽ hiện ở đây. Mặc định tính năng này **tắt**.

#### e) Phần mềm đã cài

Danh sách đầy đủ gồm tên, nhà phát hành, phiên bản, ngày cài, và cho biết phần mềm có nằm trong danh mục kiểm chứng không. Có ô tìm kiếm và tùy chọn **Hiện thành phần hệ thống**.

### 3.4. Cổng mạng & kết nối

- Liệt kê kết nối **TCP và UDP** (IPv4 và IPv6) **tại thời điểm quét**, với các cột:
  - địa chỉ cục bộ và địa chỉ từ xa;
  - trạng thái (LISTENING = đang mở chờ kết nối, ESTABLISHED = đang kết nối);
  - tiến trình sở hữu (tên + PID).
- **Cảnh báo tự động:**
  - Tiến trình chưa ký số, chữ ký không hợp lệ hoặc rủi ro cao **đang kết nối ra IP Internet**: mức Cao.
  - Cổng đang mở bởi tiến trình **không rõ nguồn gốc**: mức Trung bình.
- **Bộ lọc:**
  - TCP / UDP;
  - LISTENING / ESTABLISHED;
  - "Chỉ kết nối ra ngoài";
  - tìm theo cổng, PID, tên tiến trình, IP.
- **Thao tác:**
  - **Chi tiết tiến trình:** chuyển sang màn hình Tiến trình.
  - **Đóng kết nối:** chỉ với kết nối TCP IPv4 đang ESTABLISHED, có xác nhận.

  SentinelLite không chặn IP; ứng dụng có thể tự kết nối lại.

### 3.5. Báo cáo

- Xuất **báo cáo HTML** (một file, mở bằng trình duyệt, in được) hoặc **dữ liệu JSON** (cho người làm IT xử lý tiếp).
- Báo cáo gồm: thông tin máy, điểm bảo mật cùng các khoản trừ, lỗ hổng, cấu hình bảo mật, tiến trình/dịch vụ/mục khởi động, cổng mạng và phần mềm đã cài.
  - Bản **HTML** chỉ liệt kê tiến trình từ mức rủi ro Trung bình trở lên và các cổng mạng có cảnh báo, để dễ đọc.
  - Bản **JSON** có đầy đủ mọi mục.
- Báo cáo **che** mật khẩu/token trong dòng lệnh. Báo cáo HTML không chứa script hay tài nguyên tải từ Internet.
- Trước khi lưu, SentinelLite nhắc rằng báo cáo chứa danh sách phần mềm và tiến trình của máy, nên chỉ chia sẻ cho người tin cậy.

## 4. Cài đặt và quản lý

- **Tự đồng bộ dữ liệu cảnh báo** khi mở ứng dụng, nếu dữ liệu đã cũ hơn 12 giờ. Có thể bật hoặc tắt.
- **NVD API key** (không bắt buộc): giúp đồng bộ dữ liệu lỗ hổng nhanh hơn. Key được lưu trong Windows Credential Manager, không lưu dạng văn bản và không ghi vào log.
- **Whitelist:** xem và bỏ các file đã đánh dấu tin cậy.
- **Sao lưu & hoàn tác:** mọi thay đổi cấu hình và dịch vụ do SentinelLite thực hiện đều được ghi lại để hoàn tác.
- **Nhật ký hành động** (100 mục gần nhất) và **Lịch sử cập nhật phần mềm**.
- Mở nhanh các thư mục: dữ liệu, log, báo cáo, sao lưu; **Xóa cache**.

## 5. Quyền riêng tư và an toàn

- **Không thu thập số liệu sử dụng, không cần tài khoản.** Tiến trình, mã băm, dòng lệnh, phiên bản phần mềm và kết quả quét đều ở lại trên máy.
- **Dữ liệu được gửi đi khi tra lỗ hổng:** với mỗi phần mềm trên máy có trong danh mục 32 sản phẩm, SentinelLite gửi **tên sản phẩm chuẩn (CPE)** tới NVD, ví dụ "google chrome", không kèm phiên bản.
  - Nghĩa là máy chủ NVD có thể biết địa chỉ IP của bạn đang hỏi về những sản phẩm nào.
  - Phần mềm ngoài danh mục không được gửi đi.
- **Ứng dụng chỉ kết nối tới:**
  - danh sách CISA Known Exploited Vulnerabilities (KEV);
  - NVD API 2.0;
  - feed NCSC (chỉ khi bạn tự cấu hình);
  - trang web mở trong trình duyệt, như trang tải chính thức hay trang CVE (chỉ khi bạn bấm).
- Khi bạn chọn cập nhật phần mềm hoặc tìm/cài Windows Update, **winget** và **Windows Update** của Microsoft tự kết nối tới máy chủ của chúng.
- **Chạy với quyền người dùng thường.** Chỉ khi bạn chọn một hành động cần quyền quản trị (dừng dịch vụ, sửa cấu hình, cài Windows Update…), Windows mới hiện hộp thoại UAC để bạn đồng ý.
  - Thành phần nâng quyền tự kiểm tra lại yêu cầu và hiện thêm một hộp thoại xác nhận cuối.
  - Mỗi yêu cầu chỉ dùng được một lần, trong 2 phút.
- **Mọi hành động thay đổi hệ thống đều được hỏi xác nhận** và ghi vào nhật ký. Nhật ký không chứa mật khẩu hay secret.
- **Dữ liệu cục bộ** nằm trong `%LocalAppData%\SentinelLite\`. Log tự xoay vòng, giữ 7 ngày.

## 6. Yêu cầu hệ thống

| | |
|---|---|
| Hệ điều hành | Windows 11 x64 hoặc Windows 10 22H2 x64 (không hỗ trợ Windows Server, không hỗ trợ máy 32 bit/ARM) |
| Phần mềm cần có | .NET 10 Desktop Runtime x64 (bộ cài tự kiểm tra và hướng dẫn tải) |
| Dung lượng | khoảng 5 MB cho chương trình, cộng dữ liệu lỗ hổng tải về (khoảng 75 MB trên máy thử nghiệm) |
| Kết nối Internet | Cần khi đồng bộ dữ liệu lỗ hổng và cập nhật phần mềm; Quét nhanh không cần Internet |

**Hiệu năng đã đo** trên máy Windows 10 22H2, Core i7-6700, RAM 16 GB, bản 1.0.0 (trên Windows 11: chưa đo):

| Chỉ số | Kết quả |
|---|---|
| Quét nhanh, lần đầu | ~17 giây |
| Quét nhanh, các lần sau | ~5–6 giây |
| RAM khi nghỉ | ~50 MB |
| RAM cao nhất khi quét | dưới 190 MB |

## 7. Nguồn dữ liệu

- **CISA Known Exploited Vulnerabilities Catalog:** danh sách lỗ hổng đang bị khai thác thực tế, do Cơ quan An ninh mạng và Hạ tầng Hoa Kỳ công bố.
- **NVD API 2.0:** cơ sở dữ liệu lỗ hổng quốc gia Hoa Kỳ. *This product uses the NVD API but is not endorsed or certified by the NVD.*
- **NCSC Việt Nam:** tùy chọn, do bạn cấu hình.

## 8. Giới hạn cần biết

- Điểm bảo mật cao **không** có nghĩa máy chắc chắn sạch mã độc. SentinelLite chỉ đánh giá các dấu hiệu rủi ro phổ biến tại thời điểm quét.
- Chỉ đối chiếu lỗ hổng chính xác cho **32 phần mềm** trong danh mục đã kiểm chứng. Các phần mềm khác vẫn được liệt kê nhưng không được kết luận về lỗ hổng.
- Nếu một nguồn dữ liệu không truy cập được (mạng chặn, máy chủ lỗi), SentinelLite báo rõ nguồn nào lỗi và tiếp tục dùng dữ liệu đã lưu lần trước.
- Bản 1.0.0 **chưa được ký số**, nên khi chạy lần đầu Windows SmartScreen có thể cảnh báo "Unknown publisher".

Xem cách sử dụng từng bước trong [Hướng dẫn sử dụng](huong-dan-su-dung.md).
