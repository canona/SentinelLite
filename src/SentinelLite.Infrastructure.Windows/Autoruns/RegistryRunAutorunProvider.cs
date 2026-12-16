using Microsoft.Win32;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Text;
using SentinelLite.Infrastructure.Windows.Platform;

namespace SentinelLite.Infrastructure.Windows.Autoruns;

/// <summary>Run/RunOnce ở HKLM + HKCU, cả view 64-bit và 32-bit (WOW6432Node).</summary>
public sealed class RegistryRunAutorunProvider : IAutorunProvider
{
    private static readonly string[] Keys =
    [
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    ];

    public string Name => "Registry Run/RunOnce";

    public Task<IReadOnlyList<AutorunItem>> EnumerateAsync(CancellationToken cancellationToken) => Task.Run(() =>
    {
        var items = new List<AutorunItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
        {
            foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                foreach (var sub in Keys)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    RegistryKey? key;
                    try
                    {
                        key = baseKey.OpenSubKey(sub);
                    }
                    catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException)
                    {
                        continue;
                    }

                    if (key is null)
                    {
                        continue;
                    }

                    using (key)
                    {
                        foreach (var valueName in key.GetValueNames())
                        {
                            var raw = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString();
                            if (string.IsNullOrWhiteSpace(raw))
                            {
                                continue; // Giá trị rỗng: Windows không chạy gì.
                            }

                            var hiveName = hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU";
                            var bits = view == RegistryView.Registry64 ? "64-bit" : "32-bit";
                            // HKCU\Software dùng chung giữa hai view: khử trùng lặp theo nội dung.
                            if (!seen.Add($"{hiveName}|{key.Name}|{valueName}|{raw}") ||
                                !seen.Add($"{hiveName}|{sub}|{valueName}|{raw}"))
                            {
                                continue;
                            }

                            var resolved = WindowsCommandLine.Resolve(raw);
                            items.Add(new AutorunItem
                            {
                                Kind = AutorunKind.StartupEntry,
                                Name = string.IsNullOrEmpty(valueName) ? "(Default)" : valueName,
                                Mechanism = $"Registry {(sub.EndsWith("RunOnce", StringComparison.Ordinal) ? "RunOnce" : "Run")} – {hiveName} ({bits})",
                                ExecutablePath = resolved.ExecutablePath,
                                HostedModulePath = resolved.HostedModulePath,
                                CommandLineMasked = SecretMasker.MaskCommandLine(raw is null ? null : Environment.ExpandEnvironmentVariables(raw)),
                                RunAs = hive == RegistryHive.LocalMachine ? "Mọi người dùng" : Environment.UserName,
                                State = "Bật",
                                StartMode = "Khi đăng nhập",
                                Location = key.Name,
                                IsBackground = true,
                            });
                        }
                    }
                }
            }
        }

        return (IReadOnlyList<AutorunItem>)items;
    }, cancellationToken);
}
