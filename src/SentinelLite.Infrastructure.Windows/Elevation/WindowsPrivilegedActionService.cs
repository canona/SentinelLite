using System.Runtime.InteropServices;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Actions;
using SentinelLite.Core.Model;
using SentinelLite.Infrastructure.Windows.Native;

namespace SentinelLite.Infrastructure.Windows.Elevation;

/// <summary>
/// Hiện thực <see cref="IPrivilegedActionService"/> cho Windows. Người gọi (UI) đã hỏi xác nhận và sẽ ghi audit.
/// Kết thúc tiến trình cùng người dùng: thử trực tiếp (không UAC); chỉ nâng quyền khi Windows từ chối.
/// Mọi thao tác khác cần quyền quản trị đi qua <see cref="ElevatedActionClient"/>.
/// </summary>
public sealed class WindowsPrivilegedActionService(ElevatedActionClient client, IPlatformSecurityProfile profile) : IPrivilegedActionService
{
    public async Task<PrivilegedActionResult> KillProcessAsync(ProcessTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (ActionGuard.EvaluateKill(profile, target.Name, target.ImagePath, target.ProcessId) == KillPolicy.Blocked)
        {
            return new PrivilegedActionResult(false, false, ElevatedExitCodes.Blocked, ElevatedActionClient.DescribeExitCode(ElevatedExitCodes.Blocked));
        }

        var startFt = target.StartTime.ToFileTime();
        var direct = TryKillDirect(target.ProcessId, startFt, target.ImagePath);
        if (direct is not null)
        {
            return direct;
        }

        return await client.RunAsync(new ElevatedActionRequest
        {
            SchemaVersion = ElevatedActionRequest.CurrentSchemaVersion,
            Nonce = string.Empty,
            CreatedUtc = default,
            Action = ElevatedActionKind.KillProcess,
            ProcessId = target.ProcessId,
            ProcessStartTimeFileTimeUtc = startFt,
            ProcessImagePath = target.ImagePath,
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Trả null khi cần nâng quyền (Windows từ chối quyền kết thúc).</summary>
    private PrivilegedActionResult? TryKillDirect(int pid, long startFt, string imagePath)
    {
        var ops = new WindowsElevatedOperations(profile);
        var h = Kernel32.OpenProcess(Kernel32.PROCESS_TERMINATE | Kernel32.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (h == 0)
        {
            return Marshal.GetLastPInvokeError() == Kernel32.ERROR_ACCESS_DENIED
                ? null
                : new PrivilegedActionResult(false, false, ElevatedExitCodes.TargetMismatch, $"Tiến trình PID {pid} không còn chạy.");
        }

        Kernel32.CloseHandle(h);
        var outcome = ops.KillProcess(pid, startFt, imagePath);
        return new PrivilegedActionResult(outcome.Success, false, outcome.Success ? ElevatedExitCodes.Success : ElevatedExitCodes.Failed, outcome.Message);
    }

    public Task<PrivilegedActionResult> StopServiceAsync(string serviceName, CancellationToken cancellationToken) =>
        Run(ElevatedActionKind.StopService, r => r with { ServiceName = serviceName }, cancellationToken);

    public Task<PrivilegedActionResult> DisableServiceAsync(string serviceName, CancellationToken cancellationToken) =>
        Run(ElevatedActionKind.DisableService, r => r with { ServiceName = serviceName }, cancellationToken);

    public Task<PrivilegedActionResult> RestoreServiceAsync(string serviceName, string previousStartType, CancellationToken cancellationToken) =>
        Run(ElevatedActionKind.RestoreService, r => r with { ServiceName = serviceName, ServiceStartType = previousStartType }, cancellationToken);

    public Task<PrivilegedActionResult> CloseTcpConnectionAsync(NetworkEndpoint endpoint, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (endpoint.Protocol != NetProtocol.Tcp || endpoint.IsIPv6 || endpoint.RemoteAddress is null || endpoint.RemotePort is null)
        {
            return Task.FromResult(new PrivilegedActionResult(false, false, ElevatedExitCodes.InvalidRequest,
                "Windows chỉ cho phép đóng kết nối TCP IPv4 đang có địa chỉ từ xa."));
        }

        return Run(ElevatedActionKind.CloseTcpConnection, r => r with
        {
            ProcessId = endpoint.ProcessId,
            LocalAddress = endpoint.LocalAddress,
            LocalPort = endpoint.LocalPort,
            RemoteAddress = endpoint.RemoteAddress,
            RemotePort = endpoint.RemotePort,
        }, cancellationToken);
    }

    public Task<PrivilegedActionResult> ApplyHardeningAsync(string hardeningCode, CancellationToken cancellationToken) =>
        Enum.TryParse<HardeningCode>(hardeningCode, ignoreCase: false, out var code) && Enum.IsDefined(code)
            ? Run(ElevatedActionKind.ApplyHardening, r => r with { Hardening = code }, cancellationToken)
            : Task.FromResult(Unsupported(hardeningCode));

    public Task<PrivilegedActionResult> RollbackHardeningAsync(string hardeningCode, string backupPath, CancellationToken cancellationToken) =>
        Enum.TryParse<HardeningCode>(hardeningCode, ignoreCase: false, out var code) && Enum.IsDefined(code)
            ? Run(ElevatedActionKind.RollbackHardening, r => r with { Hardening = code, BackupFile = backupPath }, cancellationToken)
            : Task.FromResult(Unsupported(hardeningCode));

    public Task<PrivilegedActionResult> InstallOsUpdatesAsync(IReadOnlyList<string> updateIds, CancellationToken cancellationToken) =>
        Run(ElevatedActionKind.InstallWindowsUpdates, r => r with { UpdateIds = updateIds }, cancellationToken);

    private static PrivilegedActionResult Unsupported(string code) =>
        new(false, false, ElevatedExitCodes.InvalidRequest, $"Mã hardening '{code}' không nằm trong allowlist.");

    private Task<PrivilegedActionResult> Run(ElevatedActionKind action, Func<ElevatedActionRequest, ElevatedActionRequest> fill, CancellationToken ct) =>
        client.RunAsync(fill(new ElevatedActionRequest
        {
            SchemaVersion = ElevatedActionRequest.CurrentSchemaVersion,
            Nonce = string.Empty,
            CreatedUtc = default,
            Action = action,
        }), ct);
}
