using System.Globalization;
using System.IO;
using Microsoft.Extensions.Logging;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Actions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Patching;
using SentinelLite.Core.Text;
using SentinelLite.Core.Vulnerabilities;
using SentinelLite.Core.Whitelisting;
using SentinelLite.Data;

namespace SentinelLite.App.Services;

/// <summary>
/// Mọi hành động thay đổi hệ thống từ UI đi qua đây: hỏi xác nhận (mặc định "Không") → thực thi (elevator khi cần) →
/// ghi audit log (không secret) → ghi lịch sử backup/vá → báo kết quả. Không có hành động tự động.
/// </summary>
public sealed class ActionService(
    AppState state,
    IDialogService dialogs,
    IPrivilegedActionService privileged,
    IPlatformSecurityProfile profile,
    AuditLogRepository audit,
    BackupHistoryRepository backups,
    PatchHistoryRepository patchHistory,
    PatchCoordinator patcher,
    IPackageUpdater updater,
    IWhitelistStore whitelist,
    IClock clock,
    ILogger<ActionService> logger)
{
    public const string ServiceBackupCode = "ServiceStartType";

    public Func<Task>? RescanQuick { get; set; }

    // ───────────── Tiến trình / dịch vụ ─────────────
    public async Task KillProcessAsync(AutorunItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.ProcessId is not { } pid || item.StartTime is not { } start || item.ExecutablePath is not { } path)
        {
            dialogs.Info("Kết thúc tiến trình", "Không đủ thông tin (PID, thời điểm khởi động, đường dẫn) để kiểm chứng tiến trình – không thể kết thúc an toàn.");
            return;
        }

        var policy = ActionGuard.EvaluateKill(profile, item.Name, path, pid);
        if (policy == KillPolicy.Blocked)
        {
            dialogs.ShowError("Kết thúc tiến trình", $"{item.Name} là tiến trình lõi của hệ điều hành – SentinelLite không cho phép kết thúc.");
            return;
        }

        var warn = policy == KillPolicy.StrongWarning
            ? "\n\n⚠ ĐÂY LÀ TIẾN TRÌNH CỦA WINDOWS. Kết thúc có thể làm hệ thống mất ổn định hoặc mất dữ liệu chưa lưu."
            : "\n\nDữ liệu chưa lưu của tiến trình sẽ bị mất.";
        if (!dialogs.Confirm("Xác nhận kết thúc tiến trình", $"Kết thúc tiến trình {item.Name} (PID {pid})?\n{path}{warn}"))
        {
            return;
        }

        await RunAsync("KillProcess", $"{item.Name} (PID {pid})", () => privileged.KillProcessAsync(new ProcessTarget(pid, start, path, item.Name), CancellationToken.None));
    }

    public async Task StopServiceAsync(AutorunItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (profile.IsCriticalService(item.Name))
        {
            dialogs.ShowError("Dừng dịch vụ", $"{item.Name} là dịch vụ lõi – SentinelLite không cho phép dừng.");
            return;
        }

        if (dialogs.Confirm("Xác nhận dừng dịch vụ", $"Dừng dịch vụ {item.DisplayName ?? item.Name} ({item.Name})?\nDịch vụ có thể tự chạy lại ở lần khởi động sau. Cần quyền quản trị (UAC)."))
        {
            await RunAsync("StopService", item.Name, () => privileged.StopServiceAsync(item.Name, CancellationToken.None));
        }
    }

    public async Task DisableServiceAsync(AutorunItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (profile.IsCriticalService(item.Name))
        {
            dialogs.ShowError("Vô hiệu hóa dịch vụ", $"{item.Name} là dịch vụ lõi – SentinelLite không cho phép vô hiệu hóa.");
            return;
        }

        if (!dialogs.Confirm("Xác nhận vô hiệu hóa dịch vụ",
                $"Vô hiệu hóa dịch vụ {item.DisplayName ?? item.Name} ({item.Name})?\nKiểu khởi động hiện tại sẽ được lưu để hoàn tác trong Cài đặt → Sao lưu. Cần quyền quản trị (UAC)."))
        {
            return;
        }

        var r = await RunAsync("DisableService", item.Name, () => privileged.DisableServiceAsync(item.Name, CancellationToken.None));
        if (r is { Success: true, PreviousState: { } prev })
        {
            await backups.AddAsync(clock.UtcNow, ServiceBackupCode, item.Name, "(registry dịch vụ)", prev, CancellationToken.None);
        }
    }

    public async Task<bool> RollbackAsync(BackupHistoryEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        PrivilegedActionResult? r;
        if (entry.Code == ServiceBackupCode)
        {
            if (!dialogs.Confirm("Xác nhận hoàn tác", $"Khôi phục kiểu khởi động của dịch vụ {entry.Target} về \"{entry.StateJson}\"?"))
            {
                return false;
            }

            r = await RunAsync("RestoreService", entry.Target ?? "?", () => privileged.RestoreServiceAsync(entry.Target!, entry.StateJson, CancellationToken.None));
        }
        else
        {
            if (!dialogs.Confirm("Xác nhận hoàn tác", $"Hoàn tác cấu hình \"{Ui.Display.HardeningFixName(entry.Code)}\" về trạng thái trước khi áp dụng ({AppState.FormatLocal(entry.CreatedUtc)})?"))
            {
                return false;
            }

            r = await RunAsync("RollbackHardening", entry.Code, () => privileged.RollbackHardeningAsync(entry.Code, entry.BackupPath, CancellationToken.None));
        }

        if (r is { Success: true })
        {
            await backups.MarkRolledBackAsync(entry.Id, clock.UtcNow, r.Message, CancellationToken.None);
            return true;
        }

        return false;
    }

    public async Task CloseConnectionAsync(NetworkEndpoint ep)
    {
        ArgumentNullException.ThrowIfNull(ep);
        if (ep.Protocol != NetProtocol.Tcp || ep.IsIPv6 || ep.RemoteAddress is null)
        {
            dialogs.Info("Đóng kết nối", "Windows chỉ cho phép đóng kết nối TCP IPv4 đang có địa chỉ từ xa. UDP không có khái niệm kết nối để đóng.");
            return;
        }

        var desc = $"{ep.LocalAddress}:{ep.LocalPort} → {ep.RemoteAddress}:{ep.RemotePort} ({ep.ProcessName} PID {ep.ProcessId})";
        if (dialogs.Confirm("Xác nhận đóng kết nối", $"Đóng kết nối TCP {desc}?\nỨng dụng có thể tự kết nối lại. SentinelLite không chặn IP. Cần quyền quản trị (UAC)."))
        {
            await RunAsync("CloseTcpConnection", desc, () => privileged.CloseTcpConnectionAsync(ep, CancellationToken.None));
        }
    }

    public async Task AddWhitelistAsync(Finding f)
    {
        ArgumentNullException.ThrowIfNull(f);
        if (f.File is null)
        {
            dialogs.Info("Whitelist", "Chưa có SHA-256 của file (chưa đọc được file). Hãy chạy Quét sâu rồi thử lại.");
            return;
        }

        if (!dialogs.Confirm("Thêm vào whitelist",
                $"Tin cậy file này?\n{f.File.NormalizedPath}\nSHA-256: {f.File.Sha256}\nNgười ký: {f.Signature.SignerSubject ?? "(không có)"}\n\n" +
                "Whitelist gắn với đúng nội dung file: nếu file bị thay đổi (hash khác), cảnh báo sẽ xuất hiện lại."))
        {
            return;
        }

        await whitelist.AddAsync(new WhitelistEntry(0, f.File.NormalizedPath, f.File.Sha256, f.Signature.SignerSubject ?? string.Empty,
            "Người dùng đánh dấu tin cậy", clock.UtcNow, null), CancellationToken.None);
        await audit.AddAsync(new AuditEntry(clock.UtcNow, "WhitelistAdd", f.File.NormalizedPath, "Success", null, null, false, f.File.Sha256), CancellationToken.None);
        if (RescanQuick is { } rescan)
        {
            await rescan();
        }
    }

    // ───────────── Hardening ─────────────
    public async Task ApplyHardeningAsync(HardeningCheckResult check)
    {
        ArgumentNullException.ThrowIfNull(check);
        if (check.FixCode is null || check.ManagedByPolicy)
        {
            return;
        }

        var restart = check.FixRequiresRestart ? "\nCần khởi động lại máy để có hiệu lực (SentinelLite không tự khởi động lại)." : string.Empty;
        if (!dialogs.Confirm("Xác nhận khắc phục",
                $"{Ui.Display.HardeningFixName(check.FixCode)}\n\n{Ui.Display.HardeningFixDetail(check.FixCode)}\n\n" +
                $"Trạng thái hiện tại sẽ được sao lưu trước khi thay đổi; có thể Hoàn tác.{restart}\nCần quyền quản trị (UAC)."))
        {
            return;
        }

        var r = await RunAsync("ApplyHardening", check.FixCode, () => privileged.ApplyHardeningAsync(check.FixCode, CancellationToken.None));
        if (r is { Success: true, PreviousState: { } stateJson, BackupPath: { } path })
        {
            await backups.AddAsync(clock.UtcNow, check.FixCode, check.Title, path, stateJson, CancellationToken.None);
        }

        if (r is { Success: true } && RescanQuick is { } rescan)
        {
            await rescan();
        }
    }

    public async Task<BackupHistoryEntry?> FindActiveBackupAsync(string code) =>
        (await backups.GetAsync(activeOnly: true, CancellationToken.None)).FirstOrDefault(b => b.Code == code);

    public Task<IReadOnlyList<BackupHistoryEntry>> GetActiveBackupsAsync() => backups.GetAsync(activeOnly: true, CancellationToken.None);

    public Task<IReadOnlyList<BackupHistoryEntry>> GetAllBackupsAsync() => backups.GetAsync(activeOnly: false, CancellationToken.None);

    // ───────────── Vá lỗi ─────────────
    public bool CanPatch(SoftwareMatch m) => patcher.CanPatch(m);

    /// <summary>Package ID đã kiểm chứng trong catalog cho trình quản lý gói của nền tảng (null = không vá được).</summary>
    public string? PackageIdFor(SoftwareMatch m) => PatchCoordinator.PackageIdFor(m, updater.ManagerName);

    public async Task<IReadOnlyList<PatchReport>> PatchAsync(IReadOnlyList<SoftwareMatch> targets, IProgress<string> output, CancellationToken stopRemaining, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(targets);
        state.IsActing = true;
        try
        {
            var reports = await patcher.PatchAllAsync(targets, output, stopRemaining, ct);
            foreach (var r in reports)
            {
                await patchHistory.AddAsync(Data.PatchHistoryRepository.FromReport(updater.ManagerName, r), CancellationToken.None);
                await audit.AddAsync(new AuditEntry(clock.UtcNow, "Patch", $"{r.ProductName} ({r.PackageId})", r.Outcome.Result.ToString(),
                    r.Outcome.ExitCode, null, false, $"{r.FromVersion} → {r.VerifiedVersion ?? "?"}"), CancellationToken.None);
            }

            return reports;
        }
        finally
        {
            state.IsActing = false;
        }
    }

    public async Task<PrivilegedActionResult?> InstallOsUpdatesAsync(IReadOnlyList<OsUpdate> updates)
    {
        ArgumentNullException.ThrowIfNull(updates);
        var list = string.Join("\n", updates.Take(20).Select(u => $"• {u.Title}"));
        if (!dialogs.Confirm("Xác nhận cài bản cập nhật Windows",
                $"Tải và cài {updates.Count} bản cập nhật:\n{list}\n\nBằng việc tiếp tục, bạn chấp nhận điều khoản cấp phép (EULA) của các bản cập nhật này. " +
                "SentinelLite không tự khởi động lại máy. Cần quyền quản trị (UAC). Có thể mất nhiều phút."))
        {
            return null;
        }

        var r = await RunAsync("InstallWindowsUpdates", string.Join(",", updates.SelectMany(u => u.KbArticleIds)),
            () => privileged.InstallOsUpdatesAsync(updates.Select(u => u.UpdateId).ToList(), CancellationToken.None));
        if (r is not null)
        {
            foreach (var u in updates)
            {
                await patchHistory.AddAsync(new PatchHistoryEntry(clock.UtcNow, clock.UtcNow, "wua", null, string.Join(",", u.KbArticleIds) is { Length: > 0 } kb ? kb : u.UpdateId,
                    null, null, null, r.ExitCode, r.Success ? (r.RestartRequired ? "RestartRequired" : "Succeeded") : "Failed", r.RestartRequired, r.Message), CancellationToken.None);
            }
        }

        return r;
    }

    // ───────────── chung ─────────────
    private async Task<PrivilegedActionResult?> RunAsync(string action, string target, Func<Task<PrivilegedActionResult>> run)
    {
        state.IsActing = true;
        state.StatusText = $"Đang thực hiện: {action} {target}…";
        PrivilegedActionResult r;
        try
        {
            r = await run();
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            logger.LogError(ex, "Hành động {Action} lỗi", action);
            r = new PrivilegedActionResult(false, false, -1, ex.Message);
        }
        finally
        {
            state.IsActing = false;
        }

        await audit.AddAsync(new AuditEntry(clock.UtcNow, action, SecretMasker.MaskCommandLine(target) ?? target,
            r.Cancelled ? "Cancelled" : r.Success ? "Success" : "Failed", r.ExitCode, r.BackupPath, true, r.Message), CancellationToken.None);
        logger.LogInformation("Hành động {Action} → {Result} (mã {Code})", action, r.Success ? "thành công" : r.Cancelled ? "hủy" : "thất bại", r.ExitCode);

        if (r.Cancelled)
        {
            state.StatusText = "Đã hủy.";
            return r;
        }

        var msg = r.Message + (r.RestartRequired ? "\n\nCần khởi động lại máy để hoàn tất (SentinelLite không tự khởi động lại)." : string.Empty);
        state.StatusText = (r.Success ? "Thành công: " : "Thất bại: ") + r.Message;
        if (r.Success)
        {
            dialogs.Info("Kết quả", msg);
        }
        else
        {
            dialogs.ShowError("Không thực hiện được", msg + $"\n(mã {r.ExitCode.ToString(CultureInfo.InvariantCulture)})");
        }

        return r;
    }
}
