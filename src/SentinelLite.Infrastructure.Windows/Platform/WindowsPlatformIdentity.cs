using Microsoft.Win32;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Vulnerabilities;

namespace SentinelLite.Infrastructure.Windows.Platform;

/// <summary>
/// Trả lời "nút nền tảng" trong cấu hình NVD (vd CVE của Chrome chỉ áp dụng khi chạy trên Windows/macOS/Linux).
/// Chấp nhận: <c>o:microsoft:windows</c> (chung), <c>windows_10</c>/<c>windows_11</c> (chung theo đời),
/// và <c>windows_{đời}_{bản phát hành}</c> khi trùng bản phát hành đang chạy (vd <c>windows_10_22h2</c>).
/// Không chấp nhận Windows Server hay hệ điều hành khác.
/// </summary>
public sealed class WindowsPlatformIdentity(int generation, string? release) : IPlatformIdentity
{
    public int Generation { get; } = generation;
    public string? Release { get; } = release?.ToLowerInvariant();

    public static WindowsPlatformIdentity ForCurrentMachine()
    {
        using var cv = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var build = int.TryParse(cv?.GetValue("CurrentBuild") as string, out var b) ? b : 0;
        var release = cv?.GetValue("DisplayVersion") as string ?? cv?.GetValue("ReleaseId") as string;
        return new WindowsPlatformIdentity(build >= 22000 ? 11 : 10, release);
    }

    public bool MatchesRunningPlatform(CpeName cpe)
    {
        ArgumentNullException.ThrowIfNull(cpe);
        if (!string.Equals(cpe.Part, "o", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(cpe.Vendor, "microsoft", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var product = cpe.Product.ToLowerInvariant();
        if (product == "windows")
        {
            return true;
        }

        var family = $"windows_{Generation}";
        if (product == family)
        {
            return true;
        }

        return Release is not null && product == $"{family}_{Release}";
    }

    public bool MatchesTargetSoftware(string targetSoftware) =>
        targetSoftware is not null &&
        (targetSoftware.Equals("windows", StringComparison.OrdinalIgnoreCase) ||
         targetSoftware.StartsWith("windows_", StringComparison.OrdinalIgnoreCase) && !targetSoftware.Contains("server", StringComparison.OrdinalIgnoreCase));
}
