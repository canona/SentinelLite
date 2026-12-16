using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using SentinelLite.Infrastructure.Windows.Native;

namespace SentinelLite.Infrastructure.Windows.Elevation;

/// <summary>
/// Sổ nonce ở <c>HKLM\SOFTWARE\SentinelLite\Elevation\UsedNonces</c> – chỉ admin ghi được, nên người dùng thường
/// không xóa được dấu vết để chạy lại một file lệnh cũ. Lưu SHA-256 của nonce, dọn mục quá 7 ngày.
/// </summary>
public sealed class RegistryNonceLedger : INonceLedger
{
    public const string KeyPath = @"SOFTWARE\SentinelLite\Elevation\UsedNonces";
    private static readonly TimeSpan Retention = TimeSpan.FromDays(7);

    public bool TryConsume(string nonce, DateTimeOffset utcNow)
    {
        ArgumentException.ThrowIfNullOrEmpty(nonce);
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = hklm.CreateSubKey(KeyPath, writable: true)
                        ?? throw new IOException("Không tạo được khóa sổ nonce.");
        var name = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(nonce)));
        if (key.GetValue(name) is not null)
        {
            return false;
        }

        foreach (var old in key.GetValueNames())
        {
            if (key.GetValue(old) is string s &&
                DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var when) &&
                utcNow - when > Retention)
            {
                key.DeleteValue(old, throwOnMissingValue: false);
            }
        }

        key.SetValue(name, utcNow.UtcDateTime.ToString("O", CultureInfo.InvariantCulture), RegistryValueKind.String);
        return true;
    }
}

/// <summary>Hộp thoại xác nhận cuối bằng MessageBoxW (không cần WPF trong tiến trình elevated). Mặc định chọn "No".</summary>
public sealed class MessageBoxPrompt : IElevationPrompt
{
    public bool Confirm(string title, string message) =>
        User32.MessageBox(0, message, title,
            User32.MB_YESNO | User32.MB_ICONWARNING | User32.MB_DEFBUTTON2 | User32.MB_TOPMOST | User32.MB_SETFOREGROUND) == User32.IDYES;
}
