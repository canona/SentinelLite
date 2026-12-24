# Hướng dẫn sử dụng SentinelLite 1.0

Tài liệu này hướng dẫn từng bước: cài đặt, quét máy, đọc kết quả, xử lý các vấn đề và hoàn tác khi cần.
Muốn biết tổng quan SentinelLite làm được gì, xem [Giới thiệu sản phẩm](gioi-thieu-san-pham.md).

**Mục lục**

1. [Cài đặt](#1-cài-đặt)
2. [Mở ứng dụng lần đầu](#2-mở-ứng-dụng-lần-đầu)
3. [Làm quen giao diện](#3-làm-quen-giao-diện)
4. [Quét máy](#4-quét-máy)
5. [Đọc màn hình Dashboard](#5-đọc-màn-hình-dashboard)
6. [Xử lý tiến trình, dịch vụ đáng ngờ](#6-xử-lý-tiến-trình-dịch-vụ-đáng-ngờ)
7. [Lỗ hổng phần mềm và cập nhật](#7-lỗ-hổng-phần-mềm-và-cập-nhật)
8. [Cấu hình bảo mật Windows](#8-cấu-hình-bảo-mật-windows)
9. [Windows Update](#9-windows-update)
10. [Cổng mạng & kết nối](#10-cổng-mạng--kết-nối)
11. [Xuất báo cáo](#11-xuất-báo-cáo)
12. [Cài đặt ứng dụng](#12-cài-đặt-ứng-dụng)
13. [Hoàn tác thay đổi](#13-hoàn-tác-thay-đổi)
14. [Xử lý sự cố thường gặp](#14-xử-lý-sự-cố-thường-gặp)
15. [Gỡ cài đặt](#15-gỡ-cài-đặt)
16. [Câu hỏi thường gặp](#16-câu-hỏi-thường-gặp)

---

## 1. Cài đặt

### 1.1. Chuẩn bị

- Máy chạy **Windows 11 x64** hoặc **Windows 10 22H2 x64**. Không chạy trên Windows Server hay máy 32 bit.
- **.NET 10 Desktop Runtime (x64)** của Microsoft. Nếu chưa có, bộ cài sẽ báo và mở trang tải chính thức của Microsoft cho bạn.

### 1.2. Cách A – Dùng bộ cài

Dùng cách này nếu bạn nhận được file `…-setup.exe`. Nếu chỉ có file ZIP, xem [cách B](#13-cách-b--bản-portable-không-cần-cài).

1. Chạy `SentinelLite-1.0.0-win-x64-setup.exe`.
2. Nếu Windows SmartScreen hiện **"Windows protected your PC"**: bấm **More info → Run anyway**.
   Cảnh báo này xuất hiện vì bản 1.0.0 chưa được ký số; chỉ làm vậy nếu bạn lấy file từ nguồn tin cậy.
3. Bấm **Yes** ở hộp thoại UAC. Bộ cài cần quyền quản trị để cài vào thư mục Program Files.
4. Làm theo các bước của bộ cài. Nếu thiếu .NET 10 Desktop Runtime, bộ cài hỏi có mở trang tải không: cài runtime xong rồi chạy lại bộ cài.
5. Mở SentinelLite từ menu Start.

### 1.3. Cách B – Bản portable (không cần cài)

1. Cài **.NET 10 Desktop Runtime x64** từ trang chính thức của Microsoft (dotnet.microsoft.com → Download → .NET 10.0 → Desktop Runtime, bản x64).
2. Giải nén `SentinelLite-1.0.0-win-x64-portable.zip` vào một thư mục, ví dụ `D:\Tools\SentinelLite`.
3. Chạy `SentinelLite.App.exe`. Nếu SmartScreen cảnh báo, xử lý như bước 2 của cách A.

> Dù cài theo cách nào, SentinelLite luôn chạy với **quyền người dùng thường**. Ứng dụng chỉ xin quyền quản trị (UAC) khi bạn chọn một hành động cần đến quyền đó.

## 2. Mở ứng dụng lần đầu

Khi mở, SentinelLite tự động làm 3 việc:

1. Tạo thư mục dữ liệu `%LocalAppData%\SentinelLite\`.
2. **Quét nhanh** máy. Lần đầu mất khoảng 15–30 giây vì phải kiểm tra chữ ký số của mọi file; các lần sau chỉ còn vài giây.
3. Nếu bật "Tự đồng bộ" (mặc định bật) và dữ liệu lỗ hổng chưa có hoặc đã cũ hơn 12 giờ: **tải dữ liệu cảnh báo** từ CISA KEV và NVD.
   - Lần đầu có thể mất vài phút, vì NVD giới hạn số lượt truy cập.
   - Trong lúc đó bạn vẫn dùng ứng dụng bình thường; thanh trạng thái ở cuối cửa sổ cho biết tiến độ.

Sau lần đồng bộ đầu tiên, phần **Lỗ hổng** mới có đầy đủ kết quả.

> Chỉ chạy được **một** cửa sổ SentinelLite cùng lúc. Nếu ứng dụng đã mở, bấm lại biểu tượng chỉ đưa cửa sổ cũ lên trước.

## 3. Làm quen giao diện

```
┌───────────────┬──────────────────────────────────────────────┐
│ SentinelLite  │  (dải thông báo – nếu có)                   │
│               │                                              │
│ ▸ Dashboard   │                                              │
│   Dịch vụ &   │            Nội dung màn hình đang chọn       │
│   Tiến trình  │                                              │
│   Lỗ hổng &   │                                              │
│   Bảo mật     │                                              │
│   Cổng mạng   │                                              │
│   Cài đặt     │                                              │
│   Giới thiệu  │                                              │
├───────────────┴──────────────────────────────────────────────┤
│ Thanh trạng thái: đang làm gì · thanh tiến độ · nút Hủy      │
└──────────────────────────────────────────────────────────────┘
```

- **Thanh bên trái:** chuyển giữa 6 màn hình.
- **Dải thông báo phía trên** (nếu có), ví dụ cơ sở dữ liệu vừa được tạo lại, phiên bản Windows chưa được kiểm thử, danh mục sản phẩm đã cũ. Bấm **Đã hiểu** để ẩn.
- **Thanh trạng thái phía dưới:** cho biết ứng dụng đang làm gì; có thanh tiến độ và nút **Hủy** khi đang quét hoặc đồng bộ.

**Phím tắt**

| Phím | Tác dụng |
|---|---|
| `F5` | Quét nhanh |
| `Esc` | Hủy việc đang chạy (quét/đồng bộ) |
| `Alt` + chữ gạch chân | Bấm nút tương ứng trên màn hình đang mở. Dashboard: `Alt+Q` Quét nhanh, `Alt+S` Quét sâu, `Alt+X` Xuất báo cáo. Lỗ hổng & Bảo mật: `Alt+N` Đồng bộ ngay |
| `Tab` / mũi tên | Di chuyển giữa các nút và dòng trong bảng |

## 4. Quét máy

### 4.1. Quét nhanh hay quét sâu?

| | **Quét nhanh** (`F5`) | **Quét sâu** |
|---|---|---|
| Nội dung | Tiến trình, dịch vụ, tác vụ lập lịch, mục khởi động, cấu hình bảo mật, cổng mạng | Như quét nhanh, **cộng** kiểm tra lại toàn bộ chữ ký số (bỏ qua bộ nhớ đệm) và đồng bộ dữ liệu lỗ hổng mới nhất |
| Thời gian | vài giây (sau lần đầu) | vài chục giây đến vài phút (tùy tốc độ mạng) |
| Khi nào dùng | Hằng ngày, sau khi cài/gỡ phần mềm | Mỗi tuần một lần, hoặc khi nghi ngờ máy có vấn đề |

### 4.2. Cách quét

1. Vào **Dashboard**.
2. Bấm **Quét nhanh** hoặc **Quét sâu**.
3. Theo dõi tiến độ ở thanh trạng thái. Muốn dừng, bấm **Hủy** hoặc nhấn `Esc`.
4. Khi xong, thanh trạng thái hiện "Quét nhanh xong trong … giây". Nếu một nguồn dữ liệu bị lỗi, thông báo có thêm "(… nguồn lỗi – xem chi tiết trong log)"; các nguồn khác vẫn có kết quả.

> Mọi bảng trong ứng dụng là **ảnh chụp tại thời điểm quét**, không tự cập nhật. Muốn xem tình trạng mới nhất, ví dụ sau khi kết thúc một tiến trình hay đóng một kết nối, nhấn `F5` để quét lại.

## 5. Đọc màn hình Dashboard

### 5.1. Điểm bảo mật

Điểm bắt đầu từ **100** và bị trừ theo 4 nhóm. Mỗi nhóm có mức trừ tối đa, nên một nhóm không thể kéo điểm về 0.

| Nhóm | Cách trừ | Trừ tối đa |
|---|---|---|
| Tiến trình & khởi động | Mỗi mục rủi ro Nghiêm trọng −10, Cao −5 (mục đã whitelist không tính) | −30 |
| Lỗ hổng phần mềm | Mỗi CVE đã xác nhận: CVSS ≥ 9 −8; 7–8,9 −5; 4–6,9 −2; còn lại −1 | −30 |
| Đang bị khai thác (CISA KEV) | Mỗi CVE đã xác nhận nằm trong KEV: −15 (thay cho mức theo CVSS) | −30 |
| Cấu hình bảo mật | Mỗi mục "Chưa đạt" −5; không có phần mềm diệt virus hoặc tắt cả 3 hồ sơ tường lửa −10 | −20 |

**Bấm vào đồng hồ điểm** để xem chính xác từng khoản đã trừ. Đây là cách nhanh nhất để biết nên sửa gì trước.

Ý nghĩa nhãn:

| Điểm | Nhãn |
|---|---|
| ≥ 90 | **An toàn** |
| 75–89 | **Khá an toàn** |
| 50–74 | **Cần chú ý** |
| < 50 | **Nguy hiểm** |

### 5.2. Bốn thẻ tóm tắt

Bấm vào thẻ để chuyển tới màn hình chi tiết:

- **Dịch vụ/tiến trình chạy ngầm rủi ro cao**: chuyển tới *Dịch vụ & Tiến trình*.
- **Lỗ hổng CVE đã xác nhận**: chuyển tới *Lỗ hổng & Bảo mật*.
- **Cổng đang mở (lắng nghe)**: chuyển tới *Cổng mạng*.
- **SentinelLite đang dùng**: RAM và CPU của chính ứng dụng.

### 5.3. Dải cảnh báo "KHẨN CẤP"

Dải này hiện khi máy có phần mềm mắc lỗ hổng **đang bị tin tặc khai thác thực tế** (theo CISA KEV). Bấm **Xem & vá** và cập nhật phần mềm đó càng sớm càng tốt (xem [mục 7](#7-lỗ-hổng-phần-mềm-và-cập-nhật)).

### 5.4. Thứ tự xử lý gợi ý

1. Lỗ hổng **KEV** (dải đỏ khẩn cấp).
2. Mục **Nghiêm trọng / Cao** ở Dịch vụ & Tiến trình.
3. Cấu hình bảo mật **Chưa đạt**, nhất là chống mã độc và tường lửa.
4. Lỗ hổng có CVSS cao.

## 6. Xử lý tiến trình, dịch vụ đáng ngờ

### 6.1. Tìm mục cần xem

1. Mở **Dịch vụ & Tiến trình**.
2. Chọn bộ lọc ở hàng trên (số trong ngoặc là số mục):
   - **Tất cả**;
   - **Chạy ngầm**: dịch vụ, tác vụ lập lịch, mục khởi động và các tiến trình không có cửa sổ;
   - **Chưa xác minh**: chưa ký, chữ ký không hợp lệ hoặc không xác định;
   - **Rủi ro cao**: mức Cao và Nghiêm trọng;
   - **Whitelist**: các file bạn đã đánh dấu tin cậy.
3. Hoặc gõ vào ô tìm kiếm: tên, PID, một phần đường dẫn, hay tên nhà phát hành.
4. Bấm vào tiêu đề cột để sắp xếp, ví dụ theo **Rủi ro**.

### 6.2. Đọc chi tiết

Bấm một dòng, khung bên phải hiện:

- **Thông tin:**
  - loại, tên, cơ chế khởi chạy, vị trí đăng ký;
  - file thực thi, dòng lệnh (mật khẩu/token đã được che), PID, PID cha;
  - tài khoản chạy, kiểu khởi động, chữ ký, người ký, SHA-256.
- **Lý do chấm điểm:** từng dấu hiệu và số điểm của nó, ví dụ "File không có chữ ký số. +30", "Chạy từ thư mục người dùng ghi được (Temp/AppData/Public/Downloads). +25".
- Nếu một chương trình chạy nhiều tiến trình cùng lúc (ví dụ Chrome), chúng được **gộp thành một dòng**. Danh sách "Các phiên bản đang chạy" cho phép chọn đúng PID muốn thao tác.

### 6.3. Đánh giá một mục rủi ro

Một mục bị điểm cao **không có nghĩa chắc chắn là mã độc**. Hãy tự hỏi:

- **Bạn có biết phần mềm này không?** Nhiều phần mềm hợp pháp vẫn cài vào AppData và không ký số, ví dụ công cụ nhỏ, phần mềm nội bộ công ty.
- **Đường dẫn có hợp lý không?** Ví dụ một file `svchost.exe` nằm trong `C:\Users\...\AppData\` là dấu hiệu giả mạo rất đáng ngờ.
- **Dòng lệnh có lạ không?** Ví dụ PowerShell kèm một chuỗi ký tự dài khó đọc (mã hóa base64).

Để tìm thêm thông tin, bấm **Mở thư mục chứa file** để xem file nằm cùng những gì. Bạn cũng có thể tra mã SHA-256 trên dịch vụ kiểm tra file mà bạn tin cậy (tự làm thủ công; SentinelLite không gửi mã băm đi đâu).

### 6.4. Các hành động

Mọi hành động thay đổi hệ thống đều có hộp thoại xác nhận, nút được chọn sẵn là **No**. Với hành động cần quyền quản trị, sau hộp thoại UAC còn **một hộp thoại xác nhận cuối** nữa.

> Chữ trên nút xác nhận (**Yes/No** hoặc **Có/Không**) tùy theo ngôn ngữ của Windows.

| Nút | Dùng khi | Lưu ý |
|---|---|---|
| **Mở thư mục chứa file** | Muốn xem file trong File Explorer | Không thay đổi gì |
| **Thêm whitelist** | Bạn chắc chắn file này an toàn và không muốn bị cảnh báo nữa | Gắn với đúng nội dung file: nếu file bị sửa (SHA-256 khác), cảnh báo quay lại. Cần có SHA-256; nếu chưa có, hãy chạy Quét sâu. |
| **Kết thúc tiến trình** | Muốn dừng ngay một chương trình đáng ngờ | Mất dữ liệu chưa lưu của chương trình đó. Tiến trình lõi của Windows bị cấm; tiến trình khác của Windows có cảnh báo mạnh. SentinelLite kiểm tra lại đúng tiến trình trước khi kết thúc. Windows có thể hỏi UAC. |
| **Dừng dịch vụ** | Muốn dừng tạm một dịch vụ | Dịch vụ có thể tự chạy lại khi khởi động máy. Cần UAC. |
| **Vô hiệu hóa dịch vụ** | Không muốn dịch vụ chạy nữa | Kiểu khởi động cũ được lưu để **Hoàn tác** (mục 13). Dịch vụ lõi bị cấm. Cần UAC. |

> Nếu nghi ngờ máy nhiễm mã độc thật sự, hãy chạy quét toàn bộ bằng Microsoft Defender (hoặc phần mềm diệt virus của bạn), hoặc nhờ người có chuyên môn.
> Kết thúc tiến trình chỉ là biện pháp tạm thời, không gỡ bỏ được mã độc.

Bấm **Hủy** (hoặc **No**) ở hộp thoại UAC thì hành động bị bỏ qua; thanh trạng thái ghi "Đã hủy.", không có gì thay đổi.

## 7. Lỗ hổng phần mềm và cập nhật

Mở **Lỗ hổng & Bảo mật**.

### 7.1. Đồng bộ dữ liệu cảnh báo

Phía trên màn hình có trạng thái từng nguồn: **CISA KEV**, **NVD**, **NCSC**. Mỗi nguồn cho biết thời điểm cập nhật hoặc lỗi gần nhất.

- Bấm **Đồng bộ ngay** (`Alt+N`) để tải dữ liệu mới.
- Nếu một nguồn báo lỗi (ví dụ "Máy chủ trả HTTP 403" hoặc "Quá thời gian chờ"), SentinelLite tiếp tục dùng dữ liệu đã lưu lần trước, và các nguồn khác vẫn được cập nhật.

### 7.2. Đọc bảng "Lỗ hổng phần mềm đã xác nhận"

| Cột | Ý nghĩa |
|---|---|
| **Sản phẩm / Phiên bản** | Phần mềm và phiên bản đang cài trên máy |
| **CVE** | Mã lỗ hổng; bấm để mở trang chi tiết trên NVD |
| **CVSS** | Mức nghiêm trọng (thang 0–10): Nghiêm trọng ≥ 9, Cao ≥ 7, Trung bình ≥ 4 |
| **KEV** | Có dấu này nghĩa là lỗ hổng **đang bị khai thác thực tế**: cần vá khẩn cấp |
| **Bản sửa** | Phiên bản đã sửa lỗ hổng (nếu NVD có thông tin) |

Bảng **"Cần xác minh thủ công"** ở bên dưới liệt kê những trường hợp SentinelLite không đủ căn cứ để kết luận. Các mục này **không** bị trừ điểm. Hãy tự kiểm tra phiên bản mới nhất trên trang của nhà phát hành.

### 7.3. Cập nhật một phần mềm

**Trước khi bắt đầu**: lưu công việc và **đóng phần mềm sắp được cập nhật**, ví dụ đóng Chrome trước khi cập nhật Chrome.

- **Có nút "Vá ngay (winget)":**
  1. Bấm nút, đọc hộp thoại xác nhận rồi bấm **Yes**.
  2. winget tải và cài bản mới từ nguồn chính thức. Trình cài của nhà phát hành có thể hỏi UAC.
  3. Theo dõi tiến trình trong khung **Nhật ký cập nhật (winget)**.
  4. Khi xong, SentinelLite đọc lại phiên bản để kiểm chứng, rồi tự quét nhanh lại.
- **Chỉ có nút "Mở trang tải chính thức":** bấm để mở trang tải của nhà phát hành trong trình duyệt, rồi tự tải và cài.

Kết quả có thể là:

| Kết quả | Ý nghĩa |
|---|---|
| Đã cập nhật và kiểm chứng | Thành công: SentinelLite đã đọc lại và thấy phiên bản mới |
| Đã cài, cần khởi động lại | Bản mới đã cài, khởi động lại máy để hoàn tất |
| Đã là bản mới nhất trên winget | winget không có bản mới hơn, hoặc phần mềm không do winget quản lý. Hãy dùng trang tải chính thức. |
| Ứng dụng đang chạy – hãy đóng rồi thử lại | Đóng hẳn phần mềm đó (kể cả biểu tượng ở khay hệ thống) rồi vá lại |
| Chưa kiểm chứng được phiên bản mới | Cài xong nhưng phiên bản đọc lại không tăng. Thử mở lại phần mềm hoặc khởi động lại máy, rồi quét lại. |
| Đã hủy | Phần mềm bị bỏ qua, bị dừng giữa chừng, hoặc bạn từ chối UAC của trình cài đặt. Xem dòng giải thích đi kèm. |
| Thất bại | Xem thông báo lỗi trong nhật ký cập nhật |

### 7.4. Vá tất cả khẩn cấp

Nút **Vá tất cả khẩn cấp (N)** gom mọi lỗ hổng đã xác nhận thuộc KEV hoặc có CVSS ≥ 7 mà cập nhật được qua winget.

1. Bấm nút. Một danh sách các phần mềm sẽ được cập nhật hiện ra.
2. Xác nhận **một lần**. SentinelLite cập nhật lần lượt từng phần mềm; một phần mềm lỗi không làm dừng các phần mềm khác.
3. Muốn dừng giữa chừng, bấm **Hủy phần còn lại**. Phần mềm đang cập nhật vẫn được cài xong, các phần mềm chưa tới lượt sẽ được bỏ qua.
4. Cuối cùng có bảng tổng kết. Toàn bộ kết quả được lưu ở *Cài đặt → Lịch sử cập nhật phần mềm*.

> **Nút "Dừng ngay"** xuất hiện trong khung nhật ký mỗi khi đang cập nhật. Nút này ngắt cả phần mềm đang cài, nên bản cài có thể bị dở dang. Chỉ dùng khi việc cập nhật bị treo; sau đó hãy kiểm tra phần mềm và vá lại.

### 7.5. Danh sách phần mềm đã cài

Ở cuối màn hình là toàn bộ phần mềm đã cài: tên, nhà phát hành, phiên bản, ngày cài, và cột **Catalog** cho biết phần mềm có trong danh mục kiểm chứng lỗ hổng không.

- Gõ vào ô tìm kiếm để lọc theo tên hoặc nhà phát hành.
- Đánh dấu **Hiện thành phần hệ thống** để xem cả các thành phần như bộ cài đặt runtime, driver.

## 8. Cấu hình bảo mật Windows

Bảng **Cấu hình bảo mật Windows** (trong *Lỗ hổng & Bảo mật*) có 8 mục kiểm tra. Mỗi mục gồm:

- **Trạng thái:** Đạt / Chưa đạt / Không xác định;
- **Bằng chứng:** SentinelLite đã đọc thấy gì;
- **Khuyến nghị:** cách khắc phục.

### 8.1. Khắc phục nhanh (3 mục)

| Mục | Việc SentinelLite làm khi bấm **Khắc phục nhanh** | Cần khởi động lại? |
|---|---|---|
| **SMBv1** | Tắt giao thức SMBv1: đặt `SMB1=0`, vô hiệu hóa driver `mrxsmb10`, bỏ phụ thuộc của dịch vụ Workstation | Có (SentinelLite không tự khởi động lại) |
| **UAC** | Bật UAC ở mức mặc định (`EnableLUA=1`; nếu đang ở "không bao giờ thông báo" thì đặt về mức mặc định) | Chỉ khi UAC đang bị tắt hoàn toàn |
| **Remote Desktop** | Tạo quy tắc tường lửa `SentinelLite-BlockRDP-External` chặn RDP từ Internet. Máy trong mạng nội bộ vẫn kết nối RDP được. | Không |

Các bước:

1. Bấm **Khắc phục nhanh** ở mục tương ứng.
2. Đọc hộp thoại (ghi rõ sẽ thay đổi gì) rồi bấm **Yes**, sau đó đồng ý ở hộp thoại UAC.
3. Thành phần nâng quyền của SentinelLite hiện **thêm một hộp thoại xác nhận cuối**. Bấm đồng ý để thực hiện.
4. SentinelLite **sao lưu trạng thái cũ trước**, áp dụng thay đổi, rồi quét lại để kiểm chứng.
5. Muốn quay lại, bấm **Hoàn tác** ở cùng mục, hoặc dùng *Cài đặt → Sao lưu & hoàn tác*.

> Mục ghi **"Do chính sách tổ chức quản lý"** đang được Group Policy của công ty/tổ chức kiểm soát. SentinelLite không sửa các mục này; hãy liên hệ bộ phận IT.

### 8.2. Các mục còn lại (sửa thủ công)

| Mục | Gợi ý khắc phục |
|---|---|
| Phiên bản Windows & Windows Update | Mở Windows Update và cài bản vá bảo mật, hoặc dùng [mục 9](#9-windows-update) |
| Chống mã độc | Bật Microsoft Defender: Windows Security → Virus & threat protection → Real-time protection. Nếu một phần mềm diệt virus khác đang bật và cập nhật, SentinelLite không coi là lỗi. Mục này cũng "Chưa đạt" khi dữ liệu nhận diện virus đã cũ: hãy bấm Check for updates. |
| Windows Firewall | Windows Security → Firewall & network protection: bật cả Domain, Private, Public |
| BitLocker | Bật BitLocker cho ổ hệ thống (Windows bản Pro/Enterprise/Education). **Lưu khóa khôi phục cẩn thận** trước khi bật. |
| Secure Boot | Bật trong BIOS/UEFI của máy. Hãy làm theo hướng dẫn của hãng máy và chỉ làm nếu bạn tự tin. |

## 9. Windows Update

Trong *Lỗ hổng & Bảo mật*, khu vực **Windows Update**:

1. Bấm **Tìm bản cập nhật Windows**. Việc tìm có thể mất từ vài chục giây đến vài phút; bấm **Hủy tìm** nếu muốn dừng.
2. Danh sách các bản cập nhật còn thiếu hiện ra (tên, mã KB). Đánh dấu những bản muốn cài.
3. Bấm **Cài bản đã chọn**, đọc hộp thoại rồi xác nhận. Việc tiếp tục đồng nghĩa với chấp nhận điều khoản (EULA) của bản cập nhật. Sau đó đồng ý UAC.
4. Chờ tải và cài; việc này có thể mất nhiều phút.
5. Nếu bản cập nhật yêu cầu khởi động lại, SentinelLite thông báo nhưng **không tự khởi động lại**. Hãy lưu công việc rồi tự khởi động lại máy.

## 10. Cổng mạng & kết nối

Mở **Cổng mạng**.

### 10.1. Lọc và tìm

- **Giao thức:** Tất cả / TCP / UDP.
- **Trạng thái:** Mọi trạng thái / LISTENING (cổng đang mở chờ kết nối) / ESTABLISHED (đang kết nối).
- **Chỉ kết nối ra ngoài:** chỉ hiện các kết nối tới máy khác (bỏ kết nối nội bộ trong máy).
- **Ô tìm kiếm:** theo số cổng, PID, tên tiến trình hoặc địa chỉ IP.

### 10.2. Hiểu cột "Cảnh báo"

| Cảnh báo | Ý nghĩa | Nên làm |
|---|---|---|
| Tiến trình chưa ký số / chữ ký không hợp lệ / rủi ro cao **đang kết nối ra IP công cộng** (mức Cao) | Một chương trình đáng ngờ đang liên lạc với máy chủ trên Internet | Bấm **Chi tiết tiến trình** để xem và đánh giá theo [mục 6](#6-xử-lý-tiến-trình-dịch-vụ-đáng-ngờ) |
| Cổng đang mở bởi tiến trình **không rõ nguồn gốc** (mức Trung bình) | Một chương trình chưa xác minh đang mở cổng để nhận kết nối | Kiểm tra chương trình đó; nếu không cần, gỡ hoặc tắt nó |

### 10.3. Đóng kết nối

- Chọn một kết nối **TCP IPv4 đang ESTABLISHED**, bấm **Đóng kết nối**, xác nhận rồi đồng ý UAC.
- Ứng dụng sở hữu kết nối có thể **tự kết nối lại**; SentinelLite không chặn IP. Muốn chặn hẳn, hãy xử lý chương trình gây ra kết nối.
- Kết nối UDP không có trạng thái kết nối, nên không có nút đóng.

## 11. Xuất báo cáo

1. Chạy quét trước. Nếu chưa quét, SentinelLite sẽ nhắc.
2. Bấm **Xuất báo cáo** (có ở Dashboard, Cổng mạng và Cài đặt).
3. Đọc cảnh báo: báo cáo chứa danh sách phần mềm và tiến trình của máy. Bấm **Yes** để tiếp tục.
4. Chọn nơi lưu và định dạng. Thư mục mặc định là `%LocalAppData%\SentinelLite\Reports\`.
   - **Báo cáo HTML (.html):** mở bằng trình duyệt, đọc và in được. Phù hợp để gửi cho người hỗ trợ.
   - **Dữ liệu JSON (.json):** đầy đủ dữ liệu, dành cho người làm IT xử lý bằng công cụ.
5. SentinelLite báo đường dẫn file đã lưu. Bấm *Cài đặt → Mở thư mục báo cáo* để mở nhanh thư mục này.

> Báo cáo đã che mật khẩu/token trong dòng lệnh, nhưng vẫn chứa thông tin về máy (tên máy, phần mềm, tiến trình). Chỉ gửi cho người bạn tin cậy.

## 12. Cài đặt ứng dụng

Mở **Cài đặt**.

### 12.1. Dữ liệu cảnh báo

- **Tự đồng bộ khi mở ứng dụng (nếu dữ liệu cũ hơn 12 giờ):** bật/tắt tự đồng bộ.
  - SentinelLite **không chạy nền**: chỉ đồng bộ khi ứng dụng đang mở hoặc khi bạn bấm Đồng bộ ngay.
  - Nếu lần đồng bộ trước bị lỗi, ứng dụng chờ 1 giờ mới tự thử lại.

### 12.2. NVD API key (không bắt buộc)

Không có key, việc đồng bộ NVD vẫn chạy nhưng chậm hơn, vì NVD giới hạn 5 lượt truy cập mỗi 30 giây. Có key thì được 50 lượt.

1. Đăng ký key miễn phí trên trang dành cho nhà phát triển của NVD (nvd.nist.gov → Developers → Request an API Key); làm theo hướng dẫn trong email NVD gửi cho bạn.
2. Dán key vào ô **NVD API key**, bấm **Lưu key**.
3. Key được lưu trong **Windows Credential Manager** của tài khoản Windows đang dùng: không lưu dạng văn bản, không ghi vào log hay báo cáo.
4. Muốn xóa key, bấm **Xóa key**.

### 12.3. Nguồn tin NCSC Việt Nam

Mặc định **tắt**, vì chưa xác định được địa chỉ feed RSS/Atom chính thức ổn định.

1. Nhập địa chỉ feed RSS/Atom mà bạn tin cậy. Địa chỉ phải bắt đầu bằng `https://`.
2. Bấm **Lưu**.
3. Để trống rồi lưu thì tính năng tắt.

Nội dung feed chỉ được hiển thị dạng chữ, không bao giờ được thực thi.

### 12.4. Whitelist (file tin cậy)

Danh sách file bạn đã đánh dấu tin cậy, gồm đường dẫn, SHA-256 và thời điểm thêm. Bấm **Bỏ** để bỏ tin cậy một file; lần quét sau file sẽ được chấm điểm lại bình thường.

### 12.5. Sao lưu & hoàn tác

Xem [mục 13](#13-hoàn-tác-thay-đổi).

### 12.6. Nhật ký và lịch sử

- **Nhật ký hành động (100 gần nhất):** mọi hành động thay đổi hệ thống, thêm/bỏ whitelist, xuất báo cáo, lưu key… cùng thời điểm và kết quả.
- **Lịch sử cập nhật phần mềm:** các lần cập nhật qua winget và Windows Update, với phiên bản trước và sau.

### 12.7. Dữ liệu cục bộ

| Nút | Tác dụng |
|---|---|
| **Mở thư mục dữ liệu** | Mở thư mục chứa cơ sở dữ liệu `sentinellite.db` |
| **Mở thư mục log** | Mở thư mục nhật ký kỹ thuật (giữ 7 ngày). Gửi log này cho người hỗ trợ khi gặp lỗi. |
| **Mở thư mục báo cáo** | Mở thư mục chứa các báo cáo đã xuất |
| **Mở thư mục sao lưu** | Mở thư mục chứa bản sao lưu cấu hình |
| **Xóa cache** | Xóa bộ nhớ đệm chữ ký số và dữ liệu KEV/NVD/NCSC đã tải. Whitelist, lịch sử và sao lưu được giữ. Lần quét sau sẽ chậm hơn và cần đồng bộ lại. |

## 13. Hoàn tác thay đổi

Các lần **khắc phục cấu hình** và **vô hiệu hóa dịch vụ** đều hoàn tác được:

1. Vào **Cài đặt → Sao lưu & hoàn tác**.
2. Bảng liệt kê từng thay đổi: thời điểm, nội dung, trạng thái.
3. Bấm **Hoàn tác** ở dòng muốn khôi phục, xác nhận rồi đồng ý UAC.
4. SentinelLite khôi phục trạng thái cũ rồi quét lại để kiểm chứng.

| Thay đổi | Hoàn tác sẽ làm gì |
|---|---|
| Vô hiệu hóa dịch vụ | Khôi phục kiểu khởi động cũ của dịch vụ (ví dụ "Automatic") |
| Tắt SMBv1 / Bật UAC | Khôi phục giá trị cấu hình trước khi thay đổi. SentinelLite báo nếu cần khởi động lại máy. |
| Chặn RDP từ Internet | Gỡ quy tắc tường lửa `SentinelLite-BlockRDP-External` |

Bản sao lưu cấu hình gốc được giữ ở khu vực chỉ quản trị viên ghi được, kèm một bản sao trong thư mục `Backups\`. **Đừng xóa hay sửa** các bản sao lưu này khi còn muốn hoàn tác.

Lưu ý: **Kết thúc tiến trình**, **Dừng dịch vụ**, **Đóng kết nối** và **cập nhật phần mềm** không có nút hoàn tác:

- Tiến trình và dịch vụ có thể được chạy lại bình thường.
- Phần mềm đã cập nhật thì muốn quay về bản cũ phải tự cài lại bản cũ.

## 14. Xử lý sự cố thường gặp

| Hiện tượng | Nguyên nhân & cách xử lý |
|---|---|
| Không mở được, Windows báo thiếu .NET | Cài **.NET 10 Desktop Runtime x64** từ trang chính thức của Microsoft rồi mở lại. |
| SmartScreen chặn "Unknown publisher" | Bản 1.0.0 chưa ký số. Nếu file đến từ nguồn tin cậy: **More info → Run anyway**. |
| Ứng dụng báo không hỗ trợ rồi tự đóng | Máy là Windows Server hoặc không phải x64; SentinelLite không hỗ trợ các máy này. |
| Dải thông báo "Phiên bản Windows này… cũ hơn Windows 10 22H2" | Windows 10 cũ hơn 22H2. Ứng dụng vẫn chạy, nhưng nên cập nhật Windows. |
| Bấm biểu tượng nhưng không thấy cửa sổ mới | SentinelLite đã mở sẵn (chỉ cho phép một cửa sổ); cửa sổ cũ được đưa lên trước. |
| Nhiều mục ghi **"Không đủ quyền đọc"** | Bình thường: ứng dụng chạy với quyền người dùng thường nên không đọc được một số tiến trình hệ thống. Các mục này **không** bị coi là rủi ro. |
| Nguồn **CISA KEV** báo lỗi "HTTP 403" hoặc "Quá thời gian chờ" | Mạng (tường lửa công ty, proxy) hoặc máy chủ CISA chặn truy cập. SentinelLite dùng dữ liệu đã lưu (nếu có); các nguồn khác vẫn chạy. Thử lại sau hoặc ở mạng khác. |
| Đồng bộ NVD rất lâu | NVD giới hạn tốc độ; lần đầu có thể mất vài phút. Thêm NVD API key (mục 12.2) để nhanh hơn. Khi NVD báo quá tải, ứng dụng tự chờ rồi thử lại. |
| Phần Lỗ hổng trống: "Chưa có CVE đã xác nhận… (hoặc chưa đồng bộ dữ liệu)" | Máy không có phần mềm nào bị lỗ hổng đã xác nhận, **hoặc** chưa đồng bộ. Kiểm tra trạng thái nguồn và bấm **Đồng bộ ngay**. |
| "Vá ngay" báo "Đã là bản mới nhất" nhưng vẫn còn CVE | Phần mềm có thể không do winget quản lý, hoặc kênh winget chưa có bản mới. Dùng **Mở trang tải chính thức**. |
| Đã kết thúc tiến trình/đóng kết nối nhưng mục đó vẫn còn trong bảng | Bảng là ảnh chụp lúc quét. Nhấn `F5` để quét lại. |
| Bấm hành động xong thấy "Đã hủy." | Bạn đã bấm No ở hộp thoại UAC hoặc ở hộp thoại xác nhận cuối. Không có gì thay đổi. |
| Dải thông báo "Cơ sở dữ liệu bị hỏng nên đã được đổi tên… và tạo mới" | File dữ liệu bị lỗi. SentinelLite đã giữ bản cũ (đuôi `.bak-ngàygiờ`) và tạo bản mới. Whitelist và lịch sử cũ nằm trong bản `.bak`. Hãy quét và đồng bộ lại. |
| Dải "Catalog sản phẩm … đã quá 90 ngày" | Danh mục phần mềm đi kèm đã cũ. Hãy cập nhật lên phiên bản SentinelLite mới hơn. |
| Hộp thoại "Đã xảy ra lỗi không mong muốn" | Ứng dụng vẫn chạy tiếp. Gửi file log (*Cài đặt → Mở thư mục log*) cho người hỗ trợ. |

## 15. Gỡ cài đặt

- **Bản cài đặt:** Settings → Apps → Installed apps → **SentinelLite** → Uninstall. Khi gỡ:
  - **Được xóa:** chương trình, quy tắc tường lửa `SentinelLite-BlockRDP-External`, bản sao lưu cấu hình trong khu vực quản trị.
  - **Được giữ lại:** các thay đổi **Tắt SMBv1** và **Bật UAC**, vì đây là thiết lập an toàn nên giữ. Nếu muốn khôi phục, hãy **Hoàn tác trước khi gỡ**.
  - **Không bị xóa:** dữ liệu cá nhân trong `%LocalAppData%\SentinelLite\` (cơ sở dữ liệu, log, báo cáo). Muốn xóa hết thì tự xóa thư mục này.
- **Bản portable:** đóng ứng dụng, xóa thư mục đã giải nén và (nếu muốn) thư mục `%LocalAppData%\SentinelLite\`. Nên **Hoàn tác** các thay đổi cấu hình trước khi xóa.

## 16. Câu hỏi thường gặp

**SentinelLite có thay được phần mềm diệt virus không?**
Không. SentinelLite là công cụ đánh giá rủi ro, không chặn mã độc theo thời gian thực. Hãy luôn bật Microsoft Defender hoặc phần mềm diệt virus của bạn.

**SentinelLite có gửi dữ liệu máy tôi đi đâu không?**
Tiến trình, mã băm, dòng lệnh, phiên bản phần mềm và kết quả quét không rời khỏi máy. Ứng dụng không có tài khoản và không thu thập số liệu sử dụng.
Có một ngoại lệ cần biết: khi tra lỗ hổng, ứng dụng gửi tên chuẩn của các phần mềm trên máy **có trong danh mục 32 sản phẩm** (ví dụ "google chrome", không kèm phiên bản) tới NVD. Muốn tránh điều này, hãy tắt tự đồng bộ, không bấm Đồng bộ ngay và không dùng Quét sâu; khi đó phần lỗ hổng sẽ không có dữ liệu mới.

**Vì sao một chương trình tôi tin tưởng lại bị điểm rủi ro cao?**
Điểm dựa trên dấu hiệu kỹ thuật (không ký số, chạy từ AppData…) mà nhiều phần mềm hợp pháp cũng có. Xem "Lý do chấm điểm". Nếu chắc chắn chương trình an toàn, bấm **Thêm whitelist**.

**Tôi đã thêm whitelist nhưng cảnh báo lại xuất hiện?**
File đã thay đổi nội dung (SHA-256 khác), thường do phần mềm tự cập nhật. Hãy kiểm tra lại và thêm whitelist cho phiên bản mới nếu vẫn tin cậy.

**Vì sao điểm thay đổi sau khi đồng bộ dù tôi không làm gì?**
Dữ liệu lỗ hổng mới được công bố hằng ngày. Một phần mềm đang an toàn hôm nay có thể có lỗ hổng mới vào ngày mai.

**Có cần mở SentinelLite thường xuyên không?**
Nên mở và quét ít nhất mỗi tuần một lần, và sau khi cài phần mềm mới. SentinelLite không chạy nền nên không tốn tài nguyên khi đã đóng.

**Phần mềm của tôi không có trong danh mục 32 sản phẩm thì sao?**
Phần mềm vẫn được liệt kê trong "Phần mềm đã cài" và vẫn được kiểm tra nếu nó chạy ngầm. Tuy nhiên SentinelLite không kết luận về lỗ hổng của nó. Hãy bật tự cập nhật của phần mềm đó hoặc kiểm tra trang của nhà phát hành.
