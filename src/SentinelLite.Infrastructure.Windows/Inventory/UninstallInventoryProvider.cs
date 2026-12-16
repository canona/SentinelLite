using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;

namespace SentinelLite.Infrastructure.Windows.Inventory;

/// <summary>
/// Phần mềm đã cài từ khóa Uninstall HKLM/HKCU, cả view 64/32-bit. Khử trùng lặp; đánh dấu bản cập nhật KB và
/// thành phần hệ thống (SystemComponent, ParentKeyName, ReleaseType) là <see cref="InstalledSoftware.IsSystemComponent"/>.
/// </summary>
public sealed partial class UninstallInventoryProvider : ISoftwareInventoryProvider
{
    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private static readonly HashSet<string> UpdateReleaseTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Update", "Hotfix", "Security Update", "Service Pack", "Update Rollup",
    };

    [GeneratedRegex(@"\bKB\d{6,8}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KbRegex();

    public Task<IReadOnlyList<InstalledSoftware>> GetInstalledSoftwareAsync(CancellationToken cancellationToken) => Task.Run(() =>
    {
        var result = new List<InstalledSoftware>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (hive, view, label) in new[]
                 {
                     (RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM 64-bit"),
                     (RegistryHive.LocalMachine, RegistryView.Registry32, "HKLM 32-bit"),
                     (RegistryHive.CurrentUser, RegistryView.Registry64, "HKCU 64-bit"),
                     (RegistryHive.CurrentUser, RegistryView.Registry32, "HKCU 32-bit"),
                 })
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var root = baseKey.OpenSubKey(UninstallKey);
            if (root is null)
            {
                continue;
            }

            foreach (var name in root.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    using var k = root.OpenSubKey(name);
                    if (k?.GetValue("DisplayName") is not string displayName || string.IsNullOrWhiteSpace(displayName))
                    {
                        continue;
                    }

                    displayName = displayName.Trim();
                    var version = (k.GetValue("DisplayVersion") as string)?.Trim();
                    var publisher = (k.GetValue("Publisher") as string)?.Trim();
                    if (!seen.Add($"{displayName}|{version}|{publisher}"))
                    {
                        continue;
                    }

                    var system = k.GetValue("SystemComponent") is int sc && sc == 1 ||
                                 k.GetValue("ParentKeyName") is string ||
                                 (k.GetValue("ReleaseType") is string rt && UpdateReleaseTypes.Contains(rt)) ||
                                 KbRegex().IsMatch(displayName);

                    result.Add(new InstalledSoftware(
                        displayName,
                        publisher,
                        version,
                        ParseDate(k.GetValue("InstallDate") as string),
                        (k.GetValue("InstallLocation") as string)?.Trim().Trim('"') is { Length: > 0 } loc ? loc : null,
                        label,
                        system));
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
                {
                    // Bỏ qua khóa không đọc được.
                }
            }
        }

        return (IReadOnlyList<InstalledSoftware>)result.OrderBy(s => s.DisplayName, StringComparer.CurrentCultureIgnoreCase).ToList();
    }, cancellationToken);

    internal static DateOnly? ParseDate(string? s) =>
        s is not null && DateOnly.TryParseExact(s.Trim(), "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;
}
