# product-catalog.json: cách thêm và sửa sản phẩm

File: `catalog/product-catalog.json`, đóng gói kèm app và được copy vào thư mục cài đặt. App dựa vào catalog để quyết định:
- phần mềm đã cài khớp sản phẩm nào,
- có được kết luận CVE (**Confirmed**) hay chỉ **Probable**,
- có nút **Vá ngay** (winget) hay **Mở trang tải chính thức**.

## Nguyên tắc bắt buộc: không viết theo trí nhớ
CPE, Winget ID và URL đều phải được kiểm chứng bằng công cụ, kèm ngày và nguồn. Trường chưa kiểm chứng (`verified: false`) có hệ quả cụ thể:

| Trường chưa kiểm chứng | Hệ quả |
|---|---|
| `cpe` | Sản phẩm tối đa **Probable** ("Cần xác minh thủ công"), không tính điểm, không có nút Vá ngay |
| `packages.<manager>` (vd `winget`) | Không có nút Vá ngay qua trình quản lý gói đó |
| `officialUrl` | Không có nút Mở trang tải chính thức |

## Các trường

| Trường | Bắt buộc | Mô tả |
|---|---|---|
| `id` | ✔ | kebab-case, duy nhất |
| `name` | ✔ | Tên hiển thị |
| `displayNamePattern` | ✔ | Regex .NET (không phân biệt hoa thường) áp lên `DisplayName` trong khóa Uninstall. **Phải bắt đầu bằng `^`**, không trùng với mục khác. Lưu ý: `\b` sau ký tự không phải chữ (vd `+`) không khớp, nên dùng `(\s\|$)`. |
| `publisherPattern` | | Regex áp lên `Publisher`. Có giá trị thì Publisher phải khớp mới được Confirmed. |
| `cpe` | | CPE 2.3 cấp sản phẩm: `cpe:2.3:a:<vendor>:<product>:*:*:*:*:*:*:*:*` (escape ký tự đặc biệt, vd `notepad\+\+`). `null` nếu NVD không có CPE. |
| `packageIds` | | Package ID theo trình quản lý gói: `{ "winget": "Google.Chrome" }`. Chỉ ký tự `[A-Za-z0-9.-_+]`. Core không biết tên trình quản lý; bản Windows dùng khóa `"winget"`, bản Linux (v2) sẽ thêm `"apt"`/`"dnf"` mà không sửa Core. |
| `packageIdsByVersionPrefix` | | Dùng thay `packageIds` (cho cùng trình quản lý) khi ID phụ thuộc nhánh phiên bản: `{ "winget": { "3.12": "Python.Python.3.12" } }`. Khớp theo đoạn trọn vẹn: `3.1` không khớp `3.12.4`. |
| `officialUrl` | | URL HTTPS trang tải chính thức |
| `versionScheme` | ✔ | `dotted` (mặc định), `java`, `office` |
| `versionMatchingSupported` | ✔ | `false` khi phiên bản registry không so được với dải NVD (vd Office). Khi đó tối đa Probable. |
| `osvEcosystem`, `osvPackage` | | Chỉ điền khi có ánh xạ ecosystem OSV rõ ràng; hai trường đi cùng nhau |
| `notes` | | Ghi chú cho người bảo trì (kết quả tra cứu, lý do để trống…) |
| `verification` | ✔ | Do công cụ ghi, **không sửa tay** |

## Quy trình thêm sản phẩm
1. Tìm DisplayName/Publisher thật trên máy có cài sản phẩm:
   ```powershell
   Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*, HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* | Where-Object DisplayName -like '*Tên*' | Select DisplayName, Publisher, DisplayVersion
   ```
2. Tìm CPE trong NVD: `https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=<tên>` (lấy phần `vendor:product`, kiểm tra `deprecatedBy` nếu mục cũ đã deprecated).
3. Tìm Winget ID: `winget search <tên>` rồi `winget show --id <id> --exact`.
4. Thêm mục vào JSON với `"verification": {"status": "unverified", "verifiedDate": null, "cpe": null, "winget": null, "url": null}`.
5. Chạy công cụ kiểm chứng (mất khoảng 15 giây mỗi sản phẩm vì giới hạn 5 request/30 giây của NVD):
   ```powershell
   dotnet run tools/VerifyCatalog.cs
   ```
   Công cụ ghi lại `verification` cho **mọi** mục và cập nhật `docs/catalog-verification-report.md`.
6. Tăng `catalogVersion` và `releaseDate` (yyyy-MM-dd). App cảnh báo khi catalog cũ hơn 90 ngày.
7. Chạy test (`dotnet test --solution SentinelLite.slnx`). Test kiểm tra schema, trùng id/regex/Winget ID, CPE/URL đúng định dạng, `status` khớp các trường, mẫu DisplayName không khớp chéo.
8. Commit cả `catalog/product-catalog.json` lẫn báo cáo kiểm chứng.

## Tiêu chí kiểm chứng của công cụ
- **CPE**: tồn tại trong NVD CPE dictionary (`cpeMatchString`) **và** (còn ít nhất một mục không deprecated **hoặc** NVD CVE API `virtualMatchString` trả về CVE tham chiếu CPE đó).
- **Package (winget)**: `winget show --id <id> --exact --accept-source-agreements --disable-interactivity` trả mã thoát 0 (chạy trên máy build).
- **URL**: HTTPS GET (theo redirect) trả mã < 400 và đích cuối vẫn là HTTPS. Một số trang chặn client tự động (HTTP 403); khi đó trường giữ `false` thay vì đoán.

This product uses the NVD API but is not endorsed or certified by the NVD.
