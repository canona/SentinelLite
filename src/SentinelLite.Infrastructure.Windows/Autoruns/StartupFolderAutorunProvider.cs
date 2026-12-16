using System.Runtime.InteropServices;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Text;
using SentinelLite.Infrastructure.Windows.Platform;

namespace SentinelLite.Infrastructure.Windows.Autoruns;

/// <summary>Thư mục Startup của người dùng hiện tại và của mọi người dùng; .lnk được phân giải tới file đích.</summary>
public sealed class StartupFolderAutorunProvider : IAutorunProvider
{
    public string Name => "Thư mục Startup";

    public Task<IReadOnlyList<AutorunItem>> EnumerateAsync(CancellationToken cancellationToken)
    {
        var tcs = new TaskCompletionSource<IReadOnlyList<AutorunItem>>();
        // WScript.Shell an toàn nhất trên luồng STA.
        var thread = new Thread(() =>
        {
            try
            {
                tcs.SetResult(Enumerate(cancellationToken));
            }
            catch (Exception ex)
            {
                tcs.SetException(ex);
            }
        })
        { IsBackground = true, Name = "SentinelLite.StartupFolders" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return tcs.Task;
    }

    private static List<AutorunItem> Enumerate(CancellationToken ct)
    {
        var items = new List<AutorunItem>();
        dynamic? shell = null;
        try
        {
            shell = ComDispatch.Create("WScript.Shell");
        }
        catch (Exception ex) when (ex is InvalidOperationException or COMException)
        {
            // Không phân giải được .lnk: vẫn liệt kê file, đánh dấu ghi chú.
        }

        try
        {
            foreach (var (folder, scope) in new[]
                     {
                         (Environment.GetFolderPath(Environment.SpecialFolder.Startup), "người dùng hiện tại"),
                         (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "mọi người dùng"),
                     })
            {
                if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder))
                {
                    continue;
                }

                IEnumerable<string> files;
                try
                {
                    files = Directory.EnumerateFiles(folder).ToList();
                }
                catch (UnauthorizedAccessException)
                {
                    continue;
                }

                foreach (var file in files)
                {
                    ct.ThrowIfCancellationRequested();
                    if (string.Equals(Path.GetFileName(file), "desktop.ini", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string? exe = file, args = null, hosted = null, note = null;
                    if (file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        if (shell is null)
                        {
                            exe = null;
                            note = "Không phân giải được shortcut";
                        }
                        else
                        {
                            try
                            {
                                dynamic link = shell.CreateShortcut(file);
                                string target = link.TargetPath;
                                args = link.Arguments as string;
                                ComDispatch.Release(link);
                                var resolved = WindowsCommandLine.Resolve($"\"{target}\" {args}".Trim());
                                exe = string.IsNullOrWhiteSpace(target) ? null : resolved.ExecutablePath;
                                hosted = resolved.HostedModulePath;
                                if (exe is null)
                                {
                                    note = "Shortcut không có đích là file (vd đối tượng shell)";
                                }
                            }
                            catch (COMException ex)
                            {
                                exe = null;
                                note = $"Không đọc được shortcut (0x{ex.HResult:X8})";
                            }
                        }
                    }

                    items.Add(new AutorunItem
                    {
                        Kind = AutorunKind.StartupEntry,
                        Name = Path.GetFileName(file),
                        Mechanism = $"Thư mục Startup ({scope})",
                        ExecutablePath = exe,
                        HostedModulePath = hosted,
                        CommandLineMasked = SecretMasker.MaskCommandLine(exe is null ? null : $"\"{exe}\" {args}".Trim()),
                        State = "Bật",
                        StartMode = "Khi đăng nhập",
                        Location = file,
                        IsBackground = true,
                        AccessNote = note,
                    });
                }
            }
        }
        finally
        {
            ComDispatch.Release(shell);
        }

        return items;
    }
}
