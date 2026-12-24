using System.Globalization;
using SentinelLite.App.Composition;
using SentinelLite.App.Reporting;

namespace SentinelLite.App.ViewModels;

public sealed record DataSourceInfo(string Name, string Url, string Usage);

public sealed partial class AboutViewModel(AppInfo info)
{
    public AppInfo Info { get; } = info;
    public string Version => $"SentinelLite {Info.Version}";

    public string CatalogText => Info.CatalogError is { } e
        ? "Không nạp được catalog sản phẩm: " + e
        : string.Create(CultureInfo.InvariantCulture,
            $"Catalog {Info.Catalog.CatalogVersion}, phát hành {Info.Catalog.ReleaseDate:dd/MM/yyyy}, {Info.Catalog.Products.Count} sản phẩm.");

    public string NvdNotice { get; } = ReportBuilder.NvdNotice;

    public IReadOnlyList<string> Limitations { get; } =
    [
        "SentinelLite KHÔNG phải phần mềm diệt virus hay EDR: không có driver nhân, không chặn theo thời gian thực, không thay thế Microsoft Defender.",
        "Kết quả là đánh giá rủi ro dựa trên quy tắc (vị trí file, chữ ký số, cơ chế khởi động…), không khẳng định một file là mã độc.",
        "Chỉ quét máy này. Không chạy nền, không tự khởi động cùng Windows, không tự kết thúc/vô hiệu hóa/vá khi bạn chưa xác nhận.",
        "Lỗ hổng chỉ được kết luận khi sản phẩm có trong catalog đã kiểm chứng (CPE) và so được phiên bản; còn lại là \"Cần xác minh thủ công\".",
        "Ứng dụng chạy với quyền người dùng; chỉ hỏi quyền quản trị (UAC) cho từng hành động cần thiết.",
    ];

    public IReadOnlyList<string> Privacy { get; } =
    [
        "Không telemetry, không tài khoản. Không gửi danh sách phần mềm, hash hay command-line ra ngoài.",
        "Chỉ gửi ra ngoài: chuỗi CPE công khai của sản phẩm trong catalog (khi tra NVD) và yêu cầu tải danh sách CISA KEV / tin NCSC.",
        "NVD API key lưu trong Windows Credential Manager, không ghi log.",
        "Dữ liệu cục bộ: %LocalAppData%\\SentinelLite (CSDL, log 7 ngày, sao lưu, báo cáo).",
    ];

    /// <summary>Endpoint thật mà app kết nối (lấy từ mã nguồn, không viết theo trí nhớ). NCSC: không có URL mặc định.</summary>
    public IReadOnlyList<DataSourceInfo> Sources { get; } =
    [
        new("CISA Known Exploited Vulnerabilities", Core.ThreatIntel.KevClient.FeedUri.AbsoluteUri, "Danh sách CVE đang bị khai thác thực tế (ưu tiên vá)."),
        new("NIST National Vulnerability Database – API 2.0", Core.ThreatIntel.NvdClient.BaseUrl, "CVE, CVSS và dải phiên bản bị ảnh hưởng, tra theo CPE của sản phẩm trong catalog."),
        new("NCSC Việt Nam (tùy chọn)", "(địa chỉ feed do bạn cấu hình trong Cài đặt)", "Tin cảnh báo an ninh mạng. Mặc định tắt."),
        new("winget (Microsoft)", "(nguồn winget mặc định, chạy với quyền người dùng)", "Cập nhật phần mềm bằng Package ID đã kiểm chứng trong catalog."),
        new("Windows Update Agent", "(dịch vụ Windows Update của máy)", "Tìm và cài bản cập nhật hệ điều hành."),
    ];
}
