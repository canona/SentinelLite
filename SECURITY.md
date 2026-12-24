# Báo lỗ hổng bảo mật / Security policy

**Xin đừng mở issue công khai cho lỗ hổng bảo mật.** Hãy báo riêng tư qua
[Security → Report a vulnerability](https://github.com/canona/SentinelLite/security/advisories/new).
Bạn viết tiếng Việt hay tiếng Anh đều được. Nên có: phiên bản SentinelLite và Windows, các bước tái hiện, và hậu quả.

*Please report vulnerabilities privately through the link above, in Vietnamese or English.*

Dự án do cá nhân duy trì, nên không cam kết thời hạn phản hồi. Chỉ bản phát hành mới nhất được sửa lỗi bảo mật.

## Những phần đáng xem nhất

- Tiến trình nâng quyền `--elevated-action`: file lệnh, nonce, kiểm chứng lại đối tượng, file kết quả.
- Đọc dữ liệu từ mạng: NVD, CISA KEV, nguồn tin RSS/Atom do người dùng cấu hình.
- Lộ mật khẩu, token hoặc khóa API trong giao diện, log, cơ sở dữ liệu hay báo cáo.
- Báo cáo HTML (chèn mã), và lệnh gọi winget.

SentinelLite không phải phần mềm diệt virus. Việc không phát hiện một mẫu mã độc không phải là lỗ hổng bảo mật; hãy góp ý qua issue thông thường.
