using System.Globalization;
using System.Windows.Media;
using SentinelLite.Core.Model;

namespace SentinelLite.App.Ui;

/// <summary>Màu dùng trong code (đồng bộ với bảng màu App.xaml), đã Freeze.</summary>
public static class Palette
{
    public static readonly Brush Safe = Make(0x3F, 0xB9, 0x50);
    public static readonly Brush Low = Make(0x8B, 0xC3, 0x4A);
    public static readonly Brush Medium = Make(0xE3, 0xA3, 0x3B);
    public static readonly Brush High = Make(0xF0, 0x60, 0x5A);
    public static readonly Brush Critical = Make(0xFF, 0x3B, 0x30);
    public static readonly Brush Muted = Make(0x9A, 0xA7, 0xB4);
    public static readonly Brush Accent = Make(0x3A, 0xA0, 0xE0);

    private static SolidColorBrush Make(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    public static Brush ForRisk(RiskLevel level) => level switch
    {
        RiskLevel.Safe => Safe,
        RiskLevel.Low => Low,
        RiskLevel.Medium => Medium,
        RiskLevel.High => High,
        _ => Critical,
    };

    public static Brush ForScore(int score) => score switch
    {
        >= 90 => Safe,
        >= 75 => Low,
        >= 50 => Medium,
        _ => High,
    };

    public static Brush ForHardening(HardeningStatus s) => s switch
    {
        HardeningStatus.Pass => Safe,
        HardeningStatus.Fail => High,
        _ => Muted,
    };

    public static Brush ForCvss(double? cvss) => cvss switch
    {
        >= 9 => Critical,
        >= 7 => High,
        >= 4 => Medium,
        null => Muted,
        _ => Low,
    };
}

/// <summary>Văn bản hiển thị tiếng Việt (thuần logic, có test).</summary>
public static class Display
{
    public static string Risk(RiskLevel level) => level switch
    {
        RiskLevel.Safe => "An toàn",
        RiskLevel.Low => "Thấp",
        RiskLevel.Medium => "Trung bình",
        RiskLevel.High => "Cao",
        _ => "Nghiêm trọng",
    };

    public static string Signature(SignatureInfo s)
    {
        ArgumentNullException.ThrowIfNull(s);
        if (s.NotAccessible)
        {
            return "Không đủ quyền đọc";
        }

        return s.Status switch
        {
            SignatureStatus.ValidEmbedded => $"Hợp lệ ({ShortSigner(s.SignerSubject)})",
            SignatureStatus.ValidCatalog => $"Hợp lệ – catalog ({ShortSigner(s.SignerSubject)})",
            SignatureStatus.Unsigned => "Chưa ký",
            SignatureStatus.Invalid => "Chữ ký KHÔNG hợp lệ",
            _ => "Không xác định",
        };
    }

    /// <summary>Lấy CN/O từ subject chứng thư ("CN=Microsoft Windows, O=Microsoft Corporation, …").</summary>
    public static string ShortSigner(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
        {
            return "?";
        }

        foreach (var key in new[] { "O=", "CN=" })
        {
            var i = subject.IndexOf(key, StringComparison.Ordinal);
            if (i >= 0)
            {
                var rest = subject[(i + key.Length)..];
                if (rest.StartsWith('"'))
                {
                    var end = rest.IndexOf('"', 1);
                    return end > 0 ? rest[1..end] : rest.Trim('"');
                }

                var comma = rest.IndexOf(',', StringComparison.Ordinal);
                return (comma >= 0 ? rest[..comma] : rest).Trim();
            }
        }

        return subject.Length > 40 ? subject[..40] + "…" : subject;
    }

    public static string Kind(AutorunKind k) => k switch
    {
        AutorunKind.Process => "Tiến trình",
        AutorunKind.Service => "Dịch vụ",
        AutorunKind.ScheduledTask => "Tác vụ lập lịch",
        _ => "Khởi động cùng máy",
    };

    public static string Hardening(HardeningStatus s) => s switch
    {
        HardeningStatus.Pass => "Đạt",
        HardeningStatus.Fail => "Chưa đạt",
        _ => "Không xác định",
    };

    public static string Confidence(MatchConfidence c) => c switch
    {
        MatchConfidence.Confirmed => "Đã xác nhận",
        MatchConfidence.Probable => "Cần xác minh thủ công",
        _ => "Không rõ",
    };

    public static string Cvss(double? score, string? severity) =>
        score is null ? "chưa có CVSS" : $"{score.Value.ToString("0.0", CultureInfo.InvariantCulture)}{(severity is null ? string.Empty : " " + SeverityVi(severity))}";

    public static string SeverityVi(string severity) => severity.ToUpperInvariant() switch
    {
        "CRITICAL" => "Nghiêm trọng",
        "HIGH" => "Cao",
        "MEDIUM" => "Trung bình",
        "LOW" => "Thấp",
        _ => severity,
    };

    public static string HardeningFixName(string code) => code switch
    {
        "DisableSmbV1" => "Tắt giao thức SMBv1",
        "BlockRdpExternal" => "Chặn Remote Desktop từ mạng ngoài",
        "EnableUac" => "Bật UAC ở mức mặc định",
        "ServiceStartType" => "Khôi phục kiểu khởi động dịch vụ",
        _ => code,
    };

    public static string HardeningFixDetail(string code) => code switch
    {
        "DisableSmbV1" => "Đặt LanmanServer\\Parameters\\SMB1=0, vô hiệu hóa driver mrxsmb10 và bỏ phụ thuộc MRxSmb10 của dịch vụ Workstation.",
        "BlockRdpExternal" => "Tạo rule Windows Firewall \"SentinelLite-BlockRDP-External\" chặn kết nối RDP từ địa chỉ Internet; mạng nội bộ vẫn dùng được.",
        "EnableUac" => "Đặt EnableLUA=1 và (nếu đang \"không bao giờ thông báo\") ConsentPromptBehaviorAdmin=5.",
        _ => string.Empty,
    };

    public static string Endpoint(string address, int? port, bool ipv6) =>
        port is null ? address : ipv6 ? $"[{address}]:{port}" : $"{address}:{port}";

    public static string Bytes(long bytes) => bytes >= 1024L * 1024 * 1024
        ? $"{bytes / (1024.0 * 1024 * 1024):0.0} GB"
        : $"{bytes / (1024.0 * 1024):0} MB";
}
