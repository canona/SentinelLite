using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;

namespace SentinelLite.Core.Actions;

/// <summary>Định danh tiến trình đủ để chống PID reuse: PID + thời điểm khởi động + đường dẫn file.</summary>
public sealed record ProcessTarget(int ProcessId, DateTimeOffset StartTime, string ImagePath, string Name);

public sealed record PrivilegedActionResult(
    bool Success,
    bool Cancelled,
    int ExitCode,
    string Message,
    string? BackupPath = null,
    bool RestartRequired = false,
    string? PreviousState = null)
{
    public static PrivilegedActionResult UserCancelled(string message = "Người dùng đã hủy.") => new(false, true, -1, message);
}

/// <summary>
/// Hành động thay đổi hệ thống (có thể cần nâng quyền). Hiện thực riêng từng OS (Windows: UAC elevator với
/// allowlist cố định). Mã hardening là chuỗi do <see cref="IHardeningProvider"/> của nền tảng cấp.
/// Người gọi phải đã xin xác nhận người dùng; hiện thực vẫn tự kiểm chứng lại đối tượng.
/// </summary>
public interface IPrivilegedActionService
{
    Task<PrivilegedActionResult> KillProcessAsync(ProcessTarget target, CancellationToken cancellationToken);
    Task<PrivilegedActionResult> StopServiceAsync(string serviceName, CancellationToken cancellationToken);
    /// <summary>Vô hiệu hóa service; <see cref="PrivilegedActionResult.PreviousState"/> chứa start type cũ để khôi phục.</summary>
    Task<PrivilegedActionResult> DisableServiceAsync(string serviceName, CancellationToken cancellationToken);
    Task<PrivilegedActionResult> RestoreServiceAsync(string serviceName, string previousStartType, CancellationToken cancellationToken);
    Task<PrivilegedActionResult> CloseTcpConnectionAsync(NetworkEndpoint endpoint, CancellationToken cancellationToken);
    Task<PrivilegedActionResult> ApplyHardeningAsync(string hardeningCode, CancellationToken cancellationToken);
    Task<PrivilegedActionResult> RollbackHardeningAsync(string hardeningCode, string backupPath, CancellationToken cancellationToken);
    Task<PrivilegedActionResult> InstallOsUpdatesAsync(IReadOnlyList<string> updateIds, CancellationToken cancellationToken);
}

public enum KillPolicy
{
    Allowed = 0,
    /// <summary>Tiến trình hệ thống (không lõi): cho phép nhưng phải cảnh báo mạnh.</summary>
    StrongWarning = 1,
    /// <summary>Tiến trình lõi: tuyệt đối không kill.</summary>
    Blocked = 2,
}

public static class ActionGuard
{
    public static KillPolicy EvaluateKill(IPlatformSecurityProfile profile, string processName, string? path, int processId)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (profile.IsReservedProcessId(processId))
        {
            return KillPolicy.Blocked;
        }

        var name = Path.GetFileNameWithoutExtension(processName).ToLowerInvariant();
        if (profile.IsCriticalProcess(name, path))
        {
            return KillPolicy.Blocked;
        }

        return profile.IsSystemProcess(name, path) ? KillPolicy.StrongWarning : KillPolicy.Allowed;
    }
}
