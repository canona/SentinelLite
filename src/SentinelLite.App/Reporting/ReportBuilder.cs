using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Unicode;
using System.Text.Json;
using System.Text.Json.Serialization;
using SentinelLite.App.Ui;
using SentinelLite.Core.Model;
using SentinelLite.Core.Scanning;
using SentinelLite.Core.Scoring;
using SentinelLite.Core.Text;

namespace SentinelLite.App.Reporting;

public sealed record ReportInput(
    string AppVersion,
    DateTimeOffset GeneratedUtc,
    string MachineDescription,
    string? CatalogVersion,
    ScanResult Scan,
    IReadOnlyList<CveMatch> Cves,
    IReadOnlyDictionary<string, string> ProductNames,
    SecurityScore Score,
    IReadOnlyList<FeedSyncStatus> Feeds);

/// <summary>
/// Báo cáo JSON (schemaVersion) và HTML một file. Mọi chuỗi command-line được mask lại lần nữa;
/// HTML encode mọi dữ liệu, không tài nguyên ngoài, CSP chặn script, in được.
/// </summary>
public static class ReportBuilder
{
    public const int SchemaVersion = 1;
    public const string NvdNotice = "This product uses the NVD API but is not endorsed or certified by the NVD.";

    public const string SensitiveWarning =
        "Báo cáo chứa thông tin về máy này: tên máy/người dùng trong đường dẫn, danh sách tiến trình, dịch vụ, phần mềm đã cài, cổng mạng và địa chỉ IP kết nối, " +
        "cấu hình bảo mật và lỗ hổng chưa vá. Mật khẩu/token/khóa trong command-line đã được che, nhưng hãy chỉ chia sẻ báo cáo với người bạn tin cậy.";

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
        Encoder = JavaScriptEncoder.Default,
    };

    public static string BuildJson(ReportInput r)
    {
        ArgumentNullException.ThrowIfNull(r);
        var doc = new
        {
            SchemaVersion,
            r.AppVersion,
            GeneratedUtc = r.GeneratedUtc,
            ScanStartedUtc = r.Scan.StartedUtc,
            ScanCompletedUtc = r.Scan.CompletedUtc,
            ScanMode = r.Scan.Mode,
            Machine = r.MachineDescription,
            r.CatalogVersion,
            DataSources = new { Notice = NvdNotice, Feeds = r.Feeds },
            Score = new { r.Score.Score, r.Score.Label, r.Score.Deductions, r.Score.CategoryTotals },
            Findings = r.Scan.Findings.Select(f => new
            {
                Kind = f.Item.Kind,
                f.Item.Name,
                f.Item.DisplayName,
                f.Item.Mechanism,
                f.Item.ExecutablePath,
                f.Item.HostedModulePath,
                CommandLine = SecretMasker.MaskCommandLine(f.Item.CommandLineMasked),
                f.Item.RunAs,
                f.Item.ProcessId,
                f.Item.Location,
                Signature = f.Signature.Status,
                f.Signature.SignerSubject,
                f.Signature.NotAccessible,
                f.File?.Sha256,
                RiskScore = f.Risk.Score,
                RiskLevel = f.Risk.Level,
                Reasons = f.Risk.Reasons,
                f.IsWhitelisted,
                f.Item.AccessNote,
            }),
            Software = r.Scan.Software,
            Vulnerabilities = r.Cves.Select(c => new
            {
                c.CveId,
                Product = r.ProductNames.GetValueOrDefault(c.ProductId, c.ProductId),
                c.InstalledVersion,
                c.Confidence,
                c.CvssScore,
                c.CvssSeverity,
                CisaKev = c.InCisaKev,
                c.FixedVersionHint,
                c.DataAsOfUtc,
            }),
            Hardening = r.Scan.Hardening,
            Network = r.Scan.Network.Select(n => new
            {
                n.Endpoint.Protocol,
                n.Endpoint.LocalAddress,
                n.Endpoint.LocalPort,
                n.Endpoint.RemoteAddress,
                n.Endpoint.RemotePort,
                n.Endpoint.State,
                n.Endpoint.ProcessId,
                n.Endpoint.ProcessName,
                n.Endpoint.ProcessPath,
                Flags = n.Flags,
            }),
            ScanErrors = r.Scan.Errors,
        };
        return JsonSerializer.Serialize(doc, Json);
    }

    public static string BuildHtml(ReportInput r)
    {
        ArgumentNullException.ThrowIfNull(r);
        var sb = new StringBuilder(64 * 1024);
        sb.Append("""
            <!DOCTYPE html>
            <html lang="vi"><head><meta charset="utf-8">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Báo cáo SentinelLite</title>
            <style>
            body{font-family:"Segoe UI",Arial,sans-serif;margin:24px;color:#1b2430;background:#fff;font-size:13px}
            h1{font-size:22px;margin:0 0 4px} h2{font-size:16px;margin:24px 0 8px;border-bottom:2px solid #3aa0e0;padding-bottom:4px}
            table{border-collapse:collapse;width:100%;margin-bottom:8px} th,td{border:1px solid #d0d7de;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}
            th{background:#eef3f8} .muted{color:#5b6875} .score{font-size:40px;font-weight:700}
            .Critical,.High{color:#c62828;font-weight:600} .Medium{color:#b26a00;font-weight:600} .Low{color:#5d8a00} .Safe{color:#2e7d32}
            .kev{background:#c62828;color:#fff;padding:1px 6px;border-radius:3px;font-weight:600}
            .warn{border:1px solid #e3a33b;background:#fff8e6;padding:8px;margin:12px 0}
            @media print{body{margin:8mm} h2{page-break-after:avoid} tr{page-break-inside:avoid}}
            </style></head><body>
            """);
        sb.Append("<h1>Báo cáo SentinelLite</h1>");
        sb.Append("<div class=\"muted\">").Append(E($"Máy: {r.MachineDescription} · Lập lúc {Local(r.GeneratedUtc)} · Quét {(r.Scan.Mode == ScanMode.Deep ? "sâu" : "nhanh")} lúc {Local(r.Scan.StartedUtc)} · SentinelLite {r.AppVersion} · Catalog {r.CatalogVersion ?? "?"}")).Append("</div>");
        sb.Append("<div class=\"warn\">").Append(E(SensitiveWarning)).Append("</div>");

        sb.Append("<h2>Điểm bảo mật</h2><div class=\"score\">").Append(r.Score.Score).Append("/100</div><div>").Append(E(r.Score.Label)).Append("</div>");
        Table(sb, ["Nhóm", "Khoản trừ", "Điểm"], r.Score.Deductions.Select(d => new[] { d.Category, d.Description, "−" + d.Points.ToString(CultureInfo.InvariantCulture) }));

        sb.Append("<h2>Lỗ hổng phần mềm</h2>");
        Table(sb, ["CVE", "Sản phẩm", "Phiên bản", "Mức tin cậy", "CVSS", "KEV", "Khắc phục"],
            r.Cves.OrderByDescending(c => c.InCisaKev).ThenByDescending(c => c.CvssScore).Select(c => new[]
            {
                c.CveId, r.ProductNames.GetValueOrDefault(c.ProductId, c.ProductId), c.InstalledVersion, Display.Confidence(c.Confidence),
                Display.Cvss(c.CvssScore, c.CvssSeverity), c.InCisaKev ? "[KHẨN CẤP - CISA KEV]" : string.Empty, c.FixedVersionHint ?? string.Empty,
            }));

        sb.Append("<h2>Cấu hình bảo mật</h2>");
        Table(sb, ["Mục", "Trạng thái", "Bằng chứng", "Khắc phục"], r.Scan.Hardening.Select(h => new[]
        {
            h.Title, Display.Hardening(h.Status) + (h.ManagedByPolicy ? " (do chính sách tổ chức quản lý)" : string.Empty), h.Evidence, h.Remediation,
        }));

        sb.Append("<h2>Tiến trình, dịch vụ &amp; khởi động (rủi ro từ Trung bình)</h2>");
        sb.Append("<table><tr><th>Mức</th><th>Loại</th><th>Tên</th><th>Đường dẫn</th><th>Chữ ký</th><th>Lý do</th></tr>");
        foreach (var f in r.Scan.Findings.Where(f => f.Risk.Level >= RiskLevel.Medium).OrderByDescending(f => f.Risk.Score))
        {
            sb.Append("<tr><td class=\"").Append(f.Risk.Level).Append("\">").Append(E($"{Display.Risk(f.Risk.Level)} ({f.Risk.Score})")).Append("</td>");
            Cell(sb, Display.Kind(f.Item.Kind));
            Cell(sb, f.Item.DisplayName ?? f.Item.Name);
            Cell(sb, f.Item.EffectiveBinaryPath ?? string.Empty);
            Cell(sb, Display.Signature(f.Signature));
            Cell(sb, string.Join("; ", f.Risk.Reasons.Select(x => $"{x.Description} (+{x.Points})")));
            sb.Append("</tr>");
        }

        sb.Append("</table>");
        sb.Append("<div class=\"muted\">").Append(E($"Tổng {r.Scan.Findings.Count} đối tượng; {r.Scan.Findings.Count(f => f.Risk.Level < RiskLevel.Medium)} mục rủi ro thấp/an toàn không liệt kê (có trong báo cáo JSON).")).Append("</div>");

        sb.Append("<h2>Cổng mạng có cờ cảnh báo</h2>");
        Table(sb, ["Giao thức", "Cục bộ", "Từ xa", "Trạng thái", "Tiến trình", "Cờ"], r.Scan.Network.Where(n => n.Flags.Count > 0).Select(n => new[]
        {
            n.Endpoint.Protocol.ToString().ToUpperInvariant(), Display.Endpoint(n.Endpoint.LocalAddress, n.Endpoint.LocalPort, n.Endpoint.IsIPv6),
            n.Endpoint.RemoteAddress is null ? "*" : Display.Endpoint(n.Endpoint.RemoteAddress, n.Endpoint.RemotePort, n.Endpoint.IsIPv6),
            n.Endpoint.State ?? string.Empty, $"{n.Endpoint.ProcessName} ({n.Endpoint.ProcessId})", string.Join("; ", n.Flags.Select(x => x.Description)),
        }));

        sb.Append("<h2>Phần mềm đã cài</h2>");
        Table(sb, ["Tên", "Nhà phát hành", "Phiên bản"], r.Scan.Software.Where(s => !s.IsSystemComponent).OrderBy(s => s.DisplayName, StringComparer.CurrentCultureIgnoreCase)
            .Select(s => new[] { s.DisplayName, s.Publisher ?? string.Empty, s.DisplayVersion ?? string.Empty }));

        sb.Append("<h2>Nguồn dữ liệu</h2>");
        Table(sb, ["Nguồn", "Đồng bộ thành công lúc", "Lỗi gần nhất"], r.Feeds.Select(f => new[] { f.Source.ToString(), Local(f.LastSuccessUtc), f.LastError ?? string.Empty }));
        sb.Append("<p>").Append(E(NvdNotice)).Append("</p>");
        sb.Append("<p class=\"muted\">").Append(E("SentinelLite không phải phần mềm diệt virus/EDR: không chặn thời gian thực, không thay thế Microsoft Defender. Kết quả là đánh giá rủi ro, cần người dùng xem xét.")).Append("</p>");
        sb.Append("</body></html>");
        return sb.ToString();
    }

    private static void Table(StringBuilder sb, string[] headers, IEnumerable<string[]> rows)
    {
        sb.Append("<table><tr>");
        foreach (var h in headers)
        {
            sb.Append("<th>").Append(E(h)).Append("</th>");
        }

        sb.Append("</tr>");
        var any = false;
        foreach (var row in rows)
        {
            any = true;
            sb.Append("<tr>");
            foreach (var c in row)
            {
                Cell(sb, c);
            }

            sb.Append("</tr>");
        }

        if (!any)
        {
            sb.Append("<tr><td colspan=\"").Append(headers.Length).Append("\" class=\"muted\">Không có.</td></tr>");
        }

        sb.Append("</table>");
    }

    private static void Cell(StringBuilder sb, string text) => sb.Append("<td>").Append(E(SecretMasker.MaskCommandLine(text) ?? text)).Append("</td>");

    // Chỉ escape ký tự nhạy cảm HTML (< > & " ' …); giữ nguyên chữ tiếng Việt cho dễ đọc.
    private static readonly HtmlEncoder Html = HtmlEncoder.Create(UnicodeRanges.All);

    private static string E(string s) => Html.Encode(s);

    private static string Local(DateTimeOffset? utc) => utc is null ? "chưa có" : utc.Value.ToLocalTime().ToString("HH:mm dd/MM/yyyy", CultureInfo.InvariantCulture);
}
