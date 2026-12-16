using System.Text.Json;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Actions;

namespace SentinelLite.Infrastructure.Windows.Elevation;

/// <summary>
/// Lõi của nhánh <c>--elevated-action</c>. Trình tự cố định:
/// đọc + xóa file lệnh → kiểm schema/allowlist/hạn → tiêu nonce → kiểm chứng lại đối tượng (chặn tiến trình/dịch vụ lõi)
/// → tự hiện hộp thoại xác nhận cuối → thực thi → ghi file kết quả <c>res-{nonce}.json</c>.
/// KHÔNG ghi SQLite (app chính ghi audit sau khi đọc kết quả).
/// </summary>
public sealed class ElevatedActionExecutor(
    IElevationFileSystem files,
    INonceLedger ledger,
    IElevationPrompt prompt,
    IElevatedOperations operations,
    IPlatformSecurityProfile profile,
    IClock clock)
{
    public const string PromptTitle = "SentinelLite – Xác nhận thao tác quản trị";

    public int Run(string requestPath)
    {
        var content = files.ReadAndDeleteRequest(requestPath, out _);
        if (content is null)
        {
            return ElevatedExitCodes.InvalidRequest;
        }

        var parsed = ElevatedRequestParser.Parse(content, clock.UtcNow);
        if (parsed.Request is null)
        {
            return parsed.ExitCode; // không có nonce hợp lệ → không ghi kết quả
        }

        var request = parsed.Request;
        if (!parsed.IsValid)
        {
            return Finish(request, parsed.ExitCode, false, parsed.Error ?? "Lệnh không hợp lệ.");
        }

        bool consumed;
        try
        {
            consumed = ledger.TryConsume(request.Nonce, clock.UtcNow);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return Finish(request, ElevatedExitCodes.InvalidRequest, false, "Không ghi được sổ nonce: " + ex.Message);
        }

        if (!consumed)
        {
            return Finish(request, ElevatedExitCodes.InvalidRequest, false, "Nonce đã được dùng – từ chối chạy lại lệnh.");
        }

        Plan plan;
        try
        {
            plan = Prepare(request);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return Finish(request, ElevatedExitCodes.Failed, false, "Lỗi kiểm chứng đối tượng: " + ex.Message);
        }

        if (plan.RejectCode is { } reject)
        {
            return Finish(request, reject, false, plan.Message);
        }

        if (!prompt.Confirm(PromptTitle, plan.Message))
        {
            return Finish(request, ElevatedExitCodes.UserCancelled, false, "Người dùng đã hủy ở hộp thoại xác nhận.");
        }

        OperationOutcome outcome;
        try
        {
            outcome = Execute(request);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            outcome = OperationOutcome.Fail("Lỗi khi thực thi: " + ex.Message);
        }

        return Finish(request, outcome.Success ? ElevatedExitCodes.Success : ElevatedExitCodes.Failed, outcome.Success, outcome.Message,
            outcome.BackupPath, outcome.RestartRequired, outcome.PreviousState);
    }

    private sealed record Plan(int? RejectCode, string Message)
    {
        public static Plan Reject(int code, string message) => new(code, message);

        public static Plan Ask(string message) => new(null, message);
    }

    private Plan Prepare(ElevatedActionRequest r)
    {
        switch (r.Action)
        {
            case ElevatedActionKind.KillProcess:
            {
                var pid = r.ProcessId!.Value;
                if (profile.IsReservedProcessId(pid))
                {
                    return Plan.Reject(ElevatedExitCodes.Blocked, "Không được kết thúc tiến trình lõi của hệ điều hành.");
                }

                var p = operations.GetProcess(pid);
                if (p is null)
                {
                    return Plan.Reject(ElevatedExitCodes.TargetMismatch, $"Tiến trình PID {pid} không còn chạy.");
                }

                if (p.StartTimeFileTimeUtc != r.ProcessStartTimeFileTimeUtc)
                {
                    return Plan.Reject(ElevatedExitCodes.TargetMismatch, $"PID {pid} đã thuộc về tiến trình khác (thời điểm khởi động không khớp).");
                }

                if (!string.Equals(profile.NormalizePath(p.ImagePath), profile.NormalizePath(r.ProcessImagePath!), StringComparison.Ordinal))
                {
                    return Plan.Reject(ElevatedExitCodes.TargetMismatch, $"Đường dẫn của PID {pid} không khớp với lúc yêu cầu.");
                }

                var policy = ActionGuard.EvaluateKill(profile, p.Name, p.ImagePath, pid);
                if (policy == KillPolicy.Blocked)
                {
                    return Plan.Reject(ElevatedExitCodes.Blocked, $"{p.Name} là tiến trình lõi của hệ thống – SentinelLite không kết thúc tiến trình này.");
                }

                var warn = policy == KillPolicy.StrongWarning
                    ? "\n\nCẢNH BÁO: đây là tiến trình của hệ điều hành. Kết thúc có thể làm Windows hoạt động sai."
                    : string.Empty;
                return Plan.Ask($"Kết thúc tiến trình:\n{p.Name} (PID {pid})\n{p.ImagePath}{warn}\n\nDữ liệu chưa lưu của chương trình này sẽ mất. Tiếp tục?");
            }

            case ElevatedActionKind.StopService:
            case ElevatedActionKind.DisableService:
            case ElevatedActionKind.RestoreService:
            {
                var name = r.ServiceName!;
                if (r.Action != ElevatedActionKind.RestoreService && profile.IsCriticalService(name))
                {
                    return Plan.Reject(ElevatedExitCodes.Blocked, $"Dịch vụ {name} là dịch vụ lõi – SentinelLite không dừng/vô hiệu hóa dịch vụ này.");
                }

                var s = operations.GetService(name);
                if (s is null)
                {
                    return Plan.Reject(ElevatedExitCodes.TargetMismatch, $"Không tìm thấy dịch vụ {name}.");
                }

                var what = r.Action switch
                {
                    ElevatedActionKind.StopService => "Dừng dịch vụ",
                    ElevatedActionKind.DisableService => "Vô hiệu hóa dịch vụ (Startup type = Disabled)",
                    _ => $"Khôi phục startup type = {r.ServiceStartType} cho dịch vụ",
                };
                return Plan.Ask($"{what}:\n{s.DisplayName} ({s.Name})\nTrạng thái: {s.State}, khởi động: {s.StartType}\n\nTiếp tục?");
            }

            case ElevatedActionKind.CloseTcpConnection:
            {
                var owner = operations.FindTcpConnectionOwner(r.LocalAddress!, r.LocalPort!.Value, r.RemoteAddress!, r.RemotePort!.Value);
                if (owner is null)
                {
                    return Plan.Reject(ElevatedExitCodes.TargetMismatch, "Kết nối không còn tồn tại.");
                }

                if (owner != r.ProcessId)
                {
                    return Plan.Reject(ElevatedExitCodes.TargetMismatch, "Kết nối hiện thuộc tiến trình khác với lúc yêu cầu.");
                }

                if (profile.IsReservedProcessId(owner.Value))
                {
                    return Plan.Reject(ElevatedExitCodes.Blocked, "Không đóng kết nối của tiến trình lõi hệ thống.");
                }

                return Plan.Ask($"Đóng kết nối TCP:\n{r.LocalAddress}:{r.LocalPort} → {r.RemoteAddress}:{r.RemotePort} (PID {owner})\n\nTiếp tục?");
            }

            case ElevatedActionKind.ApplyHardening:
                return Plan.Ask($"Áp dụng cấu hình bảo mật: {HardeningText(r.Hardening!.Value)}\nCấu hình hiện tại sẽ được sao lưu trước khi thay đổi.\n\nTiếp tục?");

            case ElevatedActionKind.RollbackHardening:
                return Plan.Ask($"Hoàn tác cấu hình bảo mật: {HardeningText(r.Hardening!.Value)}\nTừ bản sao lưu: {Path.GetFileName(r.BackupFile)}\n\nTiếp tục?");

            case ElevatedActionKind.InstallWindowsUpdates:
                return Plan.Ask($"Cài {r.UpdateIds!.Count} bản cập nhật Windows đã chọn.\nMáy có thể cần khởi động lại sau khi cài.\n\nTiếp tục?");

            default:
                return Plan.Reject(ElevatedExitCodes.InvalidRequest, "Hành động không nằm trong allowlist.");
        }
    }

    private OperationOutcome Execute(ElevatedActionRequest r) => r.Action switch
    {
        ElevatedActionKind.KillProcess => operations.KillProcess(r.ProcessId!.Value, r.ProcessStartTimeFileTimeUtc!.Value, r.ProcessImagePath!),
        ElevatedActionKind.StopService => operations.StopService(r.ServiceName!),
        ElevatedActionKind.DisableService => operations.SetServiceStartType(r.ServiceName!, ServiceStartTypes.Disabled),
        ElevatedActionKind.RestoreService => operations.SetServiceStartType(r.ServiceName!, r.ServiceStartType!),
        ElevatedActionKind.CloseTcpConnection => operations.CloseTcpConnection(r.LocalAddress!, r.LocalPort!.Value, r.RemoteAddress!, r.RemotePort!.Value),
        ElevatedActionKind.ApplyHardening => operations.ApplyHardening(r.Hardening!.Value),
        ElevatedActionKind.RollbackHardening => operations.RollbackHardening(r.Hardening!.Value, r.BackupFile!),
        ElevatedActionKind.InstallWindowsUpdates => operations.InstallWindowsUpdates(r.UpdateIds!),
        _ => OperationOutcome.Fail("Hành động không nằm trong allowlist."),
    };

    public static string HardeningText(HardeningCode code) => code switch
    {
        HardeningCode.DisableSmbV1 => "Tắt SMBv1",
        HardeningCode.BlockRdpExternal => "Chặn Remote Desktop từ mạng ngoài (rule tường lửa SentinelLite-BlockRDP-External)",
        HardeningCode.EnableUac => "Bật UAC",
        _ => code.ToString(),
    };

    private int Finish(ElevatedActionRequest r, int exitCode, bool success, string message, string? backupPath = null, bool restartRequired = false, string? previousState = null)
    {
        var result = new ElevatedActionResult
        {
            Nonce = r.Nonce,
            Action = r.Action,
            Success = success,
            ExitCode = exitCode,
            Message = message,
            BackupPath = backupPath,
            RestartRequired = restartRequired,
            PreviousState = previousState,
            CompletedUtc = clock.UtcNow,
        };
        files.TryWriteResult(r.Nonce, JsonSerializer.SerializeToUtf8Bytes(result, ElevationJson.Options), out _);
        return exitCode;
    }
}
