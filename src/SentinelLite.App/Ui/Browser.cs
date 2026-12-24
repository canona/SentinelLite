using System.Diagnostics;

namespace SentinelLite.App.Ui;

/// <summary>Mở liên kết trong trình duyệt mặc định – chỉ khi người dùng bấm và chỉ URL HTTPS tuyệt đối (không file:, không lệnh).</summary>
public static class Browser
{
    public static bool IsSafeHttps(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps && string.IsNullOrEmpty(u.UserInfo);

    public static bool Open(string? url)
    {
        if (!IsSafeHttps(url))
        {
            return false;
        }

        // UseShellExecute với URL https:// đã kiểm → shell mở trình duyệt mặc định; không truyền tham số nào khác.
        using var p = Process.Start(new ProcessStartInfo(new Uri(url!).AbsoluteUri) { UseShellExecute = true });
        return true;
    }
}
