using System.Runtime.InteropServices;
using Microsoft.Win32;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Text;
using SentinelLite.Infrastructure.Windows.Native;
using SentinelLite.Infrastructure.Windows.Platform;

namespace SentinelLite.Infrastructure.Windows.Autoruns;

/// <summary>
/// Windows Services (Win32, không gồm driver): trạng thái/PID qua SCM; cấu hình (ImagePath, Start, ObjectName,
/// DelayedAutostart, Parameters\ServiceDll) đọc từ HKLM\SYSTEM\CurrentControlSet\Services – người dùng thường đọc được.
/// Service chạy trong svchost: kiểm tra chữ ký/đường dẫn trên ServiceDll (DLL thật).
/// </summary>
public sealed unsafe class ServiceAutorunProvider : IAutorunProvider
{
    public string Name => "Dịch vụ";

    public Task<IReadOnlyList<AutorunItem>> EnumerateAsync(CancellationToken cancellationToken) => Task.Run(() =>
    {
        var items = new List<AutorunItem>();
        using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        foreach (var s in EnumerateStatus())
        {
            cancellationToken.ThrowIfCancellationRequested();
            items.Add(Build(s, services));
        }

        return (IReadOnlyList<AutorunItem>)items;
    }, cancellationToken);

    internal sealed record ServiceStatus(string Name, string DisplayName, uint State, uint ProcessId, uint Type);

    internal static List<ServiceStatus> EnumerateStatus()
    {
        var scm = Advapi32.OpenSCManager(null, null, Advapi32.SC_MANAGER_CONNECT | Advapi32.SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == 0)
        {
            throw new InvalidOperationException($"Không mở được Service Control Manager (lỗi {Marshal.GetLastPInvokeError()})");
        }

        try
        {
            uint resume = 0;
            Advapi32.EnumServicesStatusEx(scm, Advapi32.SC_ENUM_PROCESS_INFO, Advapi32.SERVICE_WIN32, Advapi32.SERVICE_STATE_ALL,
                null, 0, out var needed, out _, ref resume, null);
            var list = new List<ServiceStatus>();
            var buffer = new byte[needed + 4096];
            resume = 0;
            while (true)
            {
                fixed (byte* p = buffer)
                {
                    var ok = Advapi32.EnumServicesStatusEx(scm, Advapi32.SC_ENUM_PROCESS_INFO, Advapi32.SERVICE_WIN32, Advapi32.SERVICE_STATE_ALL,
                        p, (uint)buffer.Length, out needed, out var count, ref resume, null);
                    var err = ok ? 0 : Marshal.GetLastPInvokeError();
                    var entries = (Advapi32.ENUM_SERVICE_STATUS_PROCESSW*)p;
                    for (var i = 0; i < count; i++)
                    {
                        var e = entries[i];
                        list.Add(new ServiceStatus(new string(e.lpServiceName), new string(e.lpDisplayName),
                            e.ServiceStatusProcess.dwCurrentState, e.ServiceStatusProcess.dwProcessId, e.ServiceStatusProcess.dwServiceType));
                    }

                    if (ok)
                    {
                        return list;
                    }

                    if (err != Kernel32.ERROR_MORE_DATA)
                    {
                        throw new InvalidOperationException($"EnumServicesStatusEx lỗi {err}");
                    }
                }

                if (needed > buffer.Length)
                {
                    buffer = new byte[needed + 4096];
                }
            }
        }
        finally
        {
            Advapi32.CloseServiceHandle(scm);
        }
    }

    private static AutorunItem Build(ServiceStatus s, RegistryKey? servicesKey)
    {
        string? imagePath = null, account = null, serviceDll = null, note = null;
        int? start = null;
        var delayed = false;
        try
        {
            using var key = servicesKey?.OpenSubKey(s.Name);
            if (key is null)
            {
                note = "Không đủ quyền đọc cấu hình dịch vụ";
            }
            else
            {
                imagePath = key.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                account = key.GetValue("ObjectName") as string;
                start = key.GetValue("Start") as int?;
                delayed = key.GetValue("DelayedAutostart") is int d && d == 1;
                using var parameters = key.OpenSubKey("Parameters");
                serviceDll = (parameters?.GetValue("ServiceDll", null, RegistryValueOptions.DoNotExpandEnvironmentNames)
                              ?? key.GetValue("ServiceDll", null, RegistryValueOptions.DoNotExpandEnvironmentNames)) as string;
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            note = "Không đủ quyền đọc cấu hình dịch vụ";
        }

        var resolved = WindowsCommandLine.Resolve(imagePath);
        string? hosted = null;
        if (!string.IsNullOrWhiteSpace(serviceDll))
        {
            hosted = Environment.ExpandEnvironmentVariables(serviceDll.Trim().Trim('"'));
        }

        return new AutorunItem
        {
            Kind = AutorunKind.Service,
            Name = s.Name,
            DisplayName = s.DisplayName,
            Mechanism = hosted is not null ? "Dịch vụ Windows (svchost + ServiceDll)" : "Dịch vụ Windows",
            ExecutablePath = resolved.ExecutablePath,
            HostedModulePath = hosted,
            CommandLineMasked = SecretMasker.MaskCommandLine(imagePath is null ? null : Environment.ExpandEnvironmentVariables(imagePath)),
            RunAs = string.IsNullOrWhiteSpace(account) ? "LocalSystem" : account,
            ProcessId = s.ProcessId == 0 ? null : (int)s.ProcessId,
            State = StateName(s.State),
            StartMode = StartName(start, delayed),
            Location = @"HKLM\SYSTEM\CurrentControlSet\Services\" + s.Name,
            IsBackground = true,
            AccessNote = note,
        };
    }

    public static string StateName(uint state) => state switch
    {
        1 => "Stopped",
        2 => "StartPending",
        3 => "StopPending",
        4 => "Running",
        5 => "ContinuePending",
        6 => "PausePending",
        7 => "Paused",
        _ => "Unknown",
    };

    public static string StartName(int? start, bool delayed) => start switch
    {
        0 => "Boot",
        1 => "System",
        2 => delayed ? "AutomaticDelayed" : "Automatic",
        3 => "Manual",
        4 => "Disabled",
        _ => "Unknown",
    };
}
