using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using SentinelLite.Core.Abstractions;
using SentinelLite.Infrastructure.Windows.Autoruns;
using SentinelLite.Infrastructure.Windows.Native;
using SentinelLite.Infrastructure.Windows.Network;

namespace SentinelLite.Infrastructure.Windows.Elevation;

/// <summary>
/// Thao tác hệ thống THẬT trong tiến trình elevated. Không bao giờ được gọi từ test (test dùng bản giả).
/// Hardening và cài bản cập nhật hệ điều hành được nối vào qua delegate (hiện thực ở Giai đoạn 3).
/// </summary>
public sealed unsafe class WindowsElevatedOperations(
    IPlatformSecurityProfile profile,
    Func<HardeningCode, OperationOutcome>? applyHardening = null,
    Func<HardeningCode, string, OperationOutcome>? rollbackHardening = null,
    Func<IReadOnlyList<string>, OperationOutcome>? installUpdates = null) : IElevatedOperations
{
    private const int ErrorServiceNotActive = 1062;
    private const uint ServiceStopped = 1;
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(30);

    public ElevatedProcessInfo? GetProcess(int processId)
    {
        var h = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)processId);
        if (h == 0)
        {
            return null;
        }

        try
        {
            return Describe(h, processId);
        }
        finally
        {
            Kernel32.CloseHandle(h);
        }
    }

    public OperationOutcome KillProcess(int processId, long startTimeFileTimeUtc, string imagePath)
    {
        var h = Kernel32.OpenProcess(Kernel32.PROCESS_TERMINATE | Kernel32.PROCESS_QUERY_LIMITED_INFORMATION | Kernel32.SYNCHRONIZE, false, (uint)processId);
        if (h == 0)
        {
            var err = Marshal.GetLastPInvokeError();
            return OperationOutcome.Fail(err == Kernel32.ERROR_ACCESS_DENIED
                ? "Windows từ chối quyền kết thúc tiến trình (có thể là tiến trình được bảo vệ)."
                : $"Không mở được tiến trình (lỗi {err}).");
        }

        try
        {
            // Kiểm chứng lại trên CHÍNH handle sẽ dùng để kill: PID không thể bị tái sử dụng khi handle còn mở.
            var info = Describe(h, processId);
            if (info is null || info.StartTimeFileTimeUtc != startTimeFileTimeUtc ||
                !string.Equals(profile.NormalizePath(info.ImagePath), profile.NormalizePath(imagePath), StringComparison.Ordinal))
            {
                return OperationOutcome.Fail("Tiến trình đã thay đổi so với lúc yêu cầu – không kết thúc.");
            }

            if (!Kernel32.TerminateProcess(h, 1))
            {
                return OperationOutcome.Fail($"TerminateProcess lỗi {Marshal.GetLastPInvokeError()}.");
            }

            var waited = Kernel32.WaitForSingleObject(h, 5000) == Kernel32.WAIT_OBJECT_0;
            return new OperationOutcome(true, waited
                ? $"Đã kết thúc {info.Name} (PID {processId})."
                : $"Đã gửi lệnh kết thúc {info.Name} (PID {processId}); tiến trình chưa thoát hẳn sau 5 giây.");
        }
        finally
        {
            Kernel32.CloseHandle(h);
        }
    }

    private static ElevatedProcessInfo? Describe(nint h, int processId)
    {
        var path = ProcessReader.QueryImagePath(h);
        if (path is null || !Kernel32.GetProcessTimes(h, out var creation, out _, out _, out _) || creation <= 0)
        {
            return null;
        }

        return new ElevatedProcessInfo(processId, creation, path, Path.GetFileName(path));
    }

    public ElevatedServiceInfo? GetService(string serviceName)
    {
        using var scm = new ScHandle(Advapi32.OpenSCManager(null, null, Advapi32.SC_MANAGER_CONNECT));
        if (scm.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "Không mở được Service Control Manager.");
        }

        using var svc = new ScHandle(Advapi32.OpenService(scm.Value, serviceName, Advapi32.SERVICE_QUERY_CONFIG | Advapi32.SERVICE_QUERY_STATUS));
        if (svc.IsInvalid)
        {
            return null;
        }

        var (start, display) = QueryConfig(svc.Value);
        var state = QueryState(svc.Value);
        return new ElevatedServiceInfo(serviceName, display ?? serviceName, start, ServiceAutorunProvider.StateName(state));
    }

    public OperationOutcome StopService(string serviceName)
    {
        using var scm = new ScHandle(Advapi32.OpenSCManager(null, null, Advapi32.SC_MANAGER_CONNECT));
        using var svc = new ScHandle(scm.IsInvalid ? 0 : Advapi32.OpenService(scm.Value, serviceName, Advapi32.SERVICE_STOP | Advapi32.SERVICE_QUERY_STATUS));
        if (svc.IsInvalid)
        {
            return OperationOutcome.Fail($"Không mở được dịch vụ {serviceName} (lỗi {Marshal.GetLastPInvokeError()}).");
        }

        if (!Advapi32.ControlService(svc.Value, Advapi32.SERVICE_CONTROL_STOP, out _))
        {
            var err = Marshal.GetLastPInvokeError();
            return err == ErrorServiceNotActive
                ? new OperationOutcome(true, $"Dịch vụ {serviceName} đã dừng sẵn.")
                : OperationOutcome.Fail($"Không dừng được dịch vụ {serviceName}: {new Win32Exception(err).Message}");
        }

        var deadline = DateTime.UtcNow + StopTimeout;
        while (DateTime.UtcNow < deadline)
        {
            if (QueryState(svc.Value) == ServiceStopped)
            {
                return new OperationOutcome(true, $"Đã dừng dịch vụ {serviceName}.");
            }

            Thread.Sleep(250);
        }

        return OperationOutcome.Fail($"Đã gửi lệnh dừng nhưng dịch vụ {serviceName} chưa dừng sau {StopTimeout.TotalSeconds:0} giây.");
    }

    public OperationOutcome SetServiceStartType(string serviceName, string startType)
    {
        if (!ServiceStartTypes.All.Contains(startType))
        {
            return OperationOutcome.Fail("Start type không hợp lệ.");
        }

        using var scm = new ScHandle(Advapi32.OpenSCManager(null, null, Advapi32.SC_MANAGER_CONNECT));
        using var svc = new ScHandle(scm.IsInvalid ? 0 : Advapi32.OpenService(scm.Value, serviceName, Advapi32.SERVICE_CHANGE_CONFIG | Advapi32.SERVICE_QUERY_CONFIG));
        if (svc.IsInvalid)
        {
            return OperationOutcome.Fail($"Không mở được dịch vụ {serviceName} (lỗi {Marshal.GetLastPInvokeError()}).");
        }

        var (previous, _) = QueryConfig(svc.Value);
        var native = startType switch
        {
            ServiceStartTypes.Automatic or ServiceStartTypes.AutomaticDelayed => 2u,
            ServiceStartTypes.Manual => 3u,
            _ => 4u,
        };
        if (!Advapi32.ChangeServiceConfig(svc.Value, Advapi32.SERVICE_NO_CHANGE, native, Advapi32.SERVICE_NO_CHANGE, null, null, 0, null, null, null, null))
        {
            return OperationOutcome.Fail($"Không đổi được startup type: {new Win32Exception(Marshal.GetLastPInvokeError()).Message}");
        }

        if (native == 2)
        {
            var delayed = new Advapi32.SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart = startType == ServiceStartTypes.AutomaticDelayed ? 1 : 0 };
            if (!Advapi32.ChangeServiceConfig2(svc.Value, Advapi32.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayed))
            {
                return new OperationOutcome(true, $"Đã đặt startup type = Automatic nhưng không đặt được chế độ trễ (lỗi {Marshal.GetLastPInvokeError()}).", PreviousState: previous);
            }
        }

        return new OperationOutcome(true, $"Đã đặt startup type của {serviceName} = {startType} (trước đó: {previous}).", PreviousState: previous);
    }

    private static (string StartType, string? DisplayName) QueryConfig(nint svc)
    {
        Advapi32.QueryServiceConfig(svc, null, 0, out var needed);
        if (needed == 0)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "QueryServiceConfig lỗi.");
        }

        var buf = new byte[needed];
        fixed (byte* p = buf)
        {
            if (!Advapi32.QueryServiceConfig(svc, p, needed, out _))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "QueryServiceConfig lỗi.");
            }

            var cfg = (Advapi32.QUERY_SERVICE_CONFIGW*)p;
            var display = cfg->lpDisplayName == null ? null : new string(cfg->lpDisplayName);
            var start = cfg->dwStartType switch
            {
                2 => IsDelayed(svc) ? ServiceStartTypes.AutomaticDelayed : ServiceStartTypes.Automatic,
                3 => ServiceStartTypes.Manual,
                4 => ServiceStartTypes.Disabled,
                0 => "Boot",
                1 => "System",
                _ => "Unknown",
            };
            return (start, display);
        }
    }

    private static bool IsDelayed(nint svc)
    {
        Advapi32.SERVICE_DELAYED_AUTO_START_INFO info;
        return Advapi32.QueryServiceConfig2(svc, Advapi32.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, (byte*)&info, (uint)sizeof(Advapi32.SERVICE_DELAYED_AUTO_START_INFO), out _)
               && info.fDelayedAutostart != 0;
    }

    private static uint QueryState(nint svc)
    {
        Advapi32.SERVICE_STATUS_PROCESS status;
        return Advapi32.QueryServiceStatusEx(svc, 0, (byte*)&status, (uint)sizeof(Advapi32.SERVICE_STATUS_PROCESS), out _) ? status.dwCurrentState : 0;
    }

    public int? FindTcpConnectionOwner(string localAddress, int localPort, string remoteAddress, int remotePort) =>
        IpHelperNetworkProvider.ReadTcp(IpHlpApi.AF_INET)
            .Where(e => e.LocalPort == localPort && e.RemotePort == remotePort &&
                        string.Equals(e.LocalAddress, localAddress, StringComparison.Ordinal) &&
                        string.Equals(e.RemoteAddress, remoteAddress, StringComparison.Ordinal) &&
                        !string.Equals(e.State, "LISTENING", StringComparison.Ordinal))
            .Select(e => (int?)e.ProcessId)
            .FirstOrDefault();

    public OperationOutcome CloseTcpConnection(string localAddress, int localPort, string remoteAddress, int remotePort)
    {
        var row = new IpHlpApi.MIB_TCPROW
        {
            dwState = IpHlpApi.MIB_TCP_STATE_DELETE_TCB,
            dwLocalAddr = Ipv4(localAddress),
            dwLocalPort = NetworkPort(localPort),
            dwRemoteAddr = Ipv4(remoteAddress),
            dwRemotePort = NetworkPort(remotePort),
        };
        var rc = IpHlpApi.SetTcpEntry(&row);
        return rc == 0
            ? new OperationOutcome(true, $"Đã đóng kết nối {localAddress}:{localPort} → {remoteAddress}:{remotePort}.")
            : OperationOutcome.Fail($"Không đóng được kết nối (SetTcpEntry lỗi {rc}).");
    }

    // Bộ nhớ của DWORD địa chỉ/cổng theo thứ tự byte mạng.
    private static uint Ipv4(string address) => BinaryPrimitives.ReadUInt32LittleEndian(IPAddress.Parse(address).GetAddressBytes());

    private static uint NetworkPort(int port) => (uint)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));

    public OperationOutcome ApplyHardening(HardeningCode code) =>
        applyHardening?.Invoke(code) ?? OperationOutcome.Fail("Chưa hỗ trợ áp dụng hardening trong bản dựng này.");

    public OperationOutcome RollbackHardening(HardeningCode code, string backupFile) =>
        rollbackHardening?.Invoke(code, backupFile) ?? OperationOutcome.Fail("Chưa hỗ trợ hoàn tác hardening trong bản dựng này.");

    public OperationOutcome InstallWindowsUpdates(IReadOnlyList<string> updateIds) =>
        installUpdates?.Invoke(updateIds) ?? OperationOutcome.Fail("Chưa hỗ trợ cài bản cập nhật Windows trong bản dựng này.");

    private readonly struct ScHandle(nint value) : IDisposable
    {
        public nint Value { get; } = value;

        public bool IsInvalid => Value == 0;

        public void Dispose()
        {
            if (Value != 0)
            {
                Advapi32.CloseServiceHandle(Value);
            }
        }
    }
}
