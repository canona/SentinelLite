using Microsoft.Win32;

namespace SentinelLite.Infrastructure.Windows.Platform;

public enum SupportLevel
{
    Supported = 0,
    /// <summary>Chạy được nhưng ngoài phạm vi đã kiểm thử (Windows 10 cũ hơn 22H2).</summary>
    Untested = 1,
    /// <summary>Không hỗ trợ (Windows Server, không phải x64) – app thoát sau khi báo.</summary>
    Unsupported = 2,
}

public sealed record SupportVerdict(SupportLevel Level, string Message);

/// <summary>Kiểm tra phạm vi hỗ trợ: Windows 11 x64, Windows 10 22H2 (build 19045) x64. Không hỗ trợ Windows Server.</summary>
public static class WindowsSupportCheck
{
    public const int MinimumTestedBuild = 19045;

    public static SupportVerdict Evaluate(int build, string? installationType, bool is64BitOs)
    {
        if (!is64BitOs)
        {
            return new(SupportLevel.Unsupported, "SentinelLite chỉ hỗ trợ Windows 64-bit (x64).");
        }

        if (installationType is not null && !string.Equals(installationType, "Client", StringComparison.OrdinalIgnoreCase))
        {
            return new(SupportLevel.Unsupported, $"SentinelLite không hỗ trợ Windows Server (loại cài đặt: {installationType}).");
        }

        if (build < MinimumTestedBuild)
        {
            return new(SupportLevel.Untested,
                $"Phiên bản Windows này (build {build}) cũ hơn Windows 10 22H2 – ngoài phạm vi đã kiểm thử. Một số kết quả có thể không chính xác; nên cập nhật Windows.");
        }

        return new(SupportLevel.Supported, string.Empty);
    }

    public static SupportVerdict ForCurrentMachine()
    {
        using var cv = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var build = int.TryParse(cv?.GetValue("CurrentBuild") as string, out var b) ? b : Environment.OSVersion.Version.Build;
        return Evaluate(build, cv?.GetValue("InstallationType") as string, Environment.Is64BitOperatingSystem);
    }
}
