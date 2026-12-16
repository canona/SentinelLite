using System.Runtime.InteropServices;
using Microsoft.Win32;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Text;
using SentinelLite.Infrastructure.Windows.Platform;

namespace SentinelLite.Infrastructure.Windows.Autoruns;

/// <summary>
/// Scheduled Tasks qua Task Scheduler 2.0 COM ("Schedule.Service", late binding) – không parse output schtasks.
/// Duyệt đệ quy thư mục, gồm task ẩn. Thư mục/tác vụ không đủ quyền đọc được ghi chú, không coi là rủi ro.
/// </summary>
public sealed class ScheduledTaskAutorunProvider : IAutorunProvider
{
    private const int TaskEnumHidden = 1;

    public string Name => "Tác vụ theo lịch";

    public Task<IReadOnlyList<AutorunItem>> EnumerateAsync(CancellationToken cancellationToken) => Task.Run(() =>
    {
        var items = new List<AutorunItem>();
        dynamic service = ComDispatch.Create("Schedule.Service");
        try
        {
            service.Connect();
            dynamic root = service.GetFolder("\\");
            Walk(root, items, cancellationToken);
        }
        finally
        {
            ComDispatch.Release(service);
        }

        return (IReadOnlyList<AutorunItem>)items;
    }, cancellationToken);

    private static void Walk(dynamic folder, List<AutorunItem> items, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        string folderPath = folder.Path;
        try
        {
            dynamic tasks = folder.GetTasks(TaskEnumHidden);
            int count = tasks.Count;
            for (var i = 1; i <= count; i++)
            {
                dynamic? task = null;
                try
                {
                    task = tasks.Item(i);
                    items.AddRange(Build(task));
                }
                catch (COMException ex)
                {
                    items.Add(new AutorunItem
                    {
                        Kind = AutorunKind.ScheduledTask,
                        Name = $"{folderPath}\\(tác vụ #{i})",
                        Mechanism = "Tác vụ theo lịch",
                        Location = folderPath,
                        IsBackground = true,
                        AccessNote = ComDispatch.IsAccessDenied(ex) ? "Không đủ quyền đọc" : $"Không đọc được (0x{ex.HResult:X8})",
                    });
                }
                finally
                {
                    ComDispatch.Release(task);
                }
            }

            ComDispatch.Release(tasks);
        }
        catch (COMException ex) when (ComDispatch.IsAccessDenied(ex))
        {
            items.Add(new AutorunItem
            {
                Kind = AutorunKind.ScheduledTask,
                Name = folderPath,
                Mechanism = "Thư mục tác vụ theo lịch",
                Location = folderPath,
                IsBackground = true,
                AccessNote = "Không đủ quyền đọc thư mục tác vụ",
            });
        }

        dynamic? subs = null;
        try
        {
            subs = folder.GetFolders(0);
            int n = subs.Count;
            for (var i = 1; i <= n; i++)
            {
                dynamic sub = subs.Item(i);
                try
                {
                    Walk(sub, items, ct);
                }
                finally
                {
                    ComDispatch.Release(sub);
                }
            }
        }
        catch (COMException ex) when (ComDispatch.IsAccessDenied(ex))
        {
            // Không liệt kê được thư mục con: bỏ qua, đã có ghi chú ở mức tác vụ nếu cần.
        }
        finally
        {
            ComDispatch.Release(subs);
        }
    }

    private static IEnumerable<AutorunItem> Build(dynamic task)
    {
        string path = task.Path;
        string name = task.Name;
        bool enabled = task.Enabled;
        int state = task.State;
        dynamic def = task.Definition;
        try
        {
            dynamic principal = def.Principal;
            string? userId = principal.UserId as string;
            string? groupId = principal.GroupId as string;
            int runLevel = principal.RunLevel;
            var runAs = !string.IsNullOrWhiteSpace(userId) ? userId : groupId;
            var trigger = DescribeTriggers(def.Triggers);
            var stateText = !enabled ? "Disabled" : StateName(state);

            dynamic actions = def.Actions;
            int count = actions.Count;
            var produced = 0;
            for (var i = 1; i <= count; i++)
            {
                dynamic action = actions.Item(i);
                int type = action.Type;
                string? exe = null, args = null, hosted = null, mechanism, note = null;
                if (type == 0) // TASK_ACTION_EXEC
                {
                    string? rawPath = action.Path as string;
                    args = action.Arguments as string;
                    string? workDir = action.WorkingDirectory as string;
                    var cmd = rawPath is null ? null : (rawPath.Contains('"', StringComparison.Ordinal) ? rawPath : $"\"{rawPath.Trim()}\"") + (string.IsNullOrWhiteSpace(args) ? "" : " " + args);
                    var resolved = WindowsCommandLine.Resolve(cmd, string.IsNullOrWhiteSpace(workDir) ? null : Environment.ExpandEnvironmentVariables(workDir));
                    exe = resolved.ExecutablePath;
                    hosted = resolved.HostedModulePath;
                    args = cmd is null ? null : Environment.ExpandEnvironmentVariables(cmd);
                    mechanism = "Tác vụ theo lịch (chạy chương trình)";
                }
                else if (type == 5) // TASK_ACTION_COM_HANDLER
                {
                    string? clsid = action.ClassId as string;
                    hosted = ResolveInprocServer(clsid);
                    if (hosted is null && ResolveAppIdService(clsid) is { } svc)
                    {
                        // COM handler chạy trong dịch vụ (AppID\LocalService): kiểm tra binary của dịch vụ đó.
                        exe = svc.ImagePath;
                        hosted = svc.ServiceDll;
                    }
                    else if (hosted is null)
                    {
                        note = "Không xác định được COM server của tác vụ (CLSID chưa đăng ký hoặc không đủ quyền đọc)";
                    }
                    args = $"COM {clsid}";
                    mechanism = "Tác vụ theo lịch (COM handler)";
                }
                else
                {
                    ComDispatch.Release(action);
                    continue;
                }

                ComDispatch.Release(action);
                produced++;
                yield return new AutorunItem
                {
                    Kind = AutorunKind.ScheduledTask,
                    Name = path,
                    DisplayName = name,
                    Mechanism = mechanism,
                    ExecutablePath = exe,
                    HostedModulePath = hosted,
                    CommandLineMasked = SecretMasker.MaskCommandLine(args),
                    RunAs = (runAs ?? "(không rõ)") + (runLevel == 1 ? " [quyền cao nhất]" : string.Empty),
                    State = stateText,
                    StartMode = trigger,
                    Location = path,
                    IsBackground = true,
                    AccessNote = note,
                };
            }

            ComDispatch.Release(actions);
            ComDispatch.Release(principal);
            if (produced == 0)
            {
                yield break;
            }
        }
        finally
        {
            ComDispatch.Release(def);
        }
    }

    private static string DescribeTriggers(dynamic triggers)
    {
        var names = new List<string>();
        int n = triggers.Count;
        for (var i = 1; i <= n; i++)
        {
            dynamic t = triggers.Item(i);
            int type = t.Type;
            names.Add(type switch
            {
                0 => "Sự kiện",
                1 => "Một lần",
                2 => "Hằng ngày",
                3 => "Hằng tuần",
                4 or 5 => "Hằng tháng",
                6 => "Khi rảnh",
                7 => "Khi đăng ký",
                8 => "Khi khởi động",
                9 => "Khi đăng nhập",
                11 => "Khi đổi phiên",
                _ => "Khác",
            });
            ComDispatch.Release(t);
        }

        ComDispatch.Release(triggers);
        return names.Count == 0 ? "Không có trigger" : string.Join(", ", names.Distinct());
    }

    private static string StateName(int s) => s switch
    {
        1 => "Disabled",
        2 => "Queued",
        3 => "Ready",
        4 => "Running",
        _ => "Unknown",
    };

    /// <summary>CLSID → AppID → LocalService → (ImagePath, ServiceDll) của dịch vụ host COM server.</summary>
    internal static (string? ImagePath, string? ServiceDll)? ResolveAppIdService(string? clsid)
    {
        if (string.IsNullOrWhiteSpace(clsid))
        {
            return null;
        }

        try
        {
            using var cr = RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot, RegistryView.Registry64);
            using var clsKey = cr.OpenSubKey($@"CLSID\{clsid.Trim()}");
            if (clsKey?.GetValue("AppID") is not string appId || appId.Length == 0)
            {
                return null;
            }

            using var appKey = cr.OpenSubKey($@"AppID\{appId.Trim()}");
            if (appKey?.GetValue("LocalService") is not string service || service.Length == 0
                || service.IndexOfAny(['\\', '/']) >= 0)
            {
                return null;
            }

            using var svcKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{service}");
            if (svcKey is null)
            {
                return null;
            }

            var image = svcKey.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            using var parameters = svcKey.OpenSubKey("Parameters");
            var dll = (parameters?.GetValue("ServiceDll", null, RegistryValueOptions.DoNotExpandEnvironmentNames)
                       ?? svcKey.GetValue("ServiceDll", null, RegistryValueOptions.DoNotExpandEnvironmentNames)) as string;
            var exe = WindowsCommandLine.Resolve(image).ExecutablePath;
            var module = string.IsNullOrWhiteSpace(dll) ? null : Environment.ExpandEnvironmentVariables(dll.Trim().Trim('"'));
            return exe is null && module is null ? null : (exe, module);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }

    /// <summary>CLSID → DLL InprocServer32 (HKCR, view 64-bit).</summary>
    internal static string? ResolveInprocServer(string? clsid)
    {
        if (string.IsNullOrWhiteSpace(clsid))
        {
            return null;
        }

        try
        {
            using var key = RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot, RegistryView.Registry64)
                .OpenSubKey($@"CLSID\{clsid.Trim()}\InprocServer32");
            return key?.GetValue(null) is string dll && dll.Length > 0
                ? Environment.ExpandEnvironmentVariables(dll.Trim().Trim('"'))
                : null;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }
}
