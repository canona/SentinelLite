using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using System.Windows.Controls;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging;
using SentinelLite.App.Composition;
using SentinelLite.App.Reporting;
using SentinelLite.App.Services;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Whitelisting;
using SentinelLite.Data;

namespace SentinelLite.App.ViewModels;

public interface IActivatable
{
    Task OnShownAsync();
}

public sealed record BackupRow(BackupHistoryEntry Entry)
{
    public string Created => AppState.FormatLocal(Entry.CreatedUtc);
    public string Name => Ui.Display.HardeningFixName(Entry.Code) + (Entry.Target is { } t ? $" – {t}" : string.Empty);
    public bool IsActive => Entry.RolledBackUtc is null;
    public string Status => IsActive ? "Đang áp dụng (có thể hoàn tác)" : $"Đã hoàn tác {AppState.FormatLocal(Entry.RolledBackUtc)}";
}

public sealed partial class SettingsViewModel : ObservableObject, IActivatable
{
    private static readonly Regex NvdKeyPattern = new("^[A-Za-z0-9-]{16,64}$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private readonly SettingsRepository _settings;
    private readonly ISecretStore _secrets;
    private readonly SqliteWhitelistStore _whitelist;
    private readonly SqliteSignatureCache _signatureCache;
    private readonly SqliteThreatIntelStore _intelStore;
    private readonly AuditLogRepository _audit;
    private readonly PatchHistoryRepository _patches;
    private readonly ActionService _actions;
    private readonly IntelCoordinator _intel;
    private readonly ScanCoordinator _scan;
    private readonly ReportExporter _exporter;
    private readonly IDialogService _dialogs;
    private readonly IClock _clock;
    private readonly ILogger<SettingsViewModel> _logger;
    private bool _loading;

    public SettingsViewModel(
        AppState state, AppInfo info, SettingsRepository settings, ISecretStore secrets, SqliteWhitelistStore whitelist,
        SqliteSignatureCache signatureCache, SqliteThreatIntelStore intelStore, AuditLogRepository audit, PatchHistoryRepository patches,
        ActionService actions, IntelCoordinator intel, ScanCoordinator scan, ReportExporter exporter, IDialogService dialogs, IClock clock,
        ILogger<SettingsViewModel> logger)
    {
        State = state;
        Info = info;
        _settings = settings;
        _secrets = secrets;
        _whitelist = whitelist;
        _signatureCache = signatureCache;
        _intelStore = intelStore;
        _audit = audit;
        _patches = patches;
        _actions = actions;
        _intel = intel;
        _scan = scan;
        _exporter = exporter;
        _dialogs = dialogs;
        _clock = clock;
        _logger = logger;
    }

    public AppState State { get; }
    public AppInfo Info { get; }

    [ObservableProperty]
    public partial bool AutoSync { get; set; } = true;

    [ObservableProperty]
    public partial string NvdKeyStatus { get; set; } = "…";

    [ObservableProperty]
    public partial bool HasNvdKey { get; set; }

    [ObservableProperty]
    public partial string? NcscUrl { get; set; }

    [ObservableProperty]
    public partial string? NcscMessage { get; set; }

    [ObservableProperty]
    public partial IReadOnlyList<WhitelistEntry> Whitelist { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<BackupRow> Backups { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<AuditEntry> Audit { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<PatchHistoryEntry> PatchHistory { get; set; } = [];

    public async Task OnShownAsync()
    {
        _loading = true;
        try
        {
            AutoSync = await _settings.GetBoolAsync(SettingKeys.AutoSync, true, CancellationToken.None);
            NcscUrl = await _settings.GetAsync(SettingKeys.NcscFeedUrl, CancellationToken.None);
            RefreshKeyStatus();
            Whitelist = await _whitelist.GetAllAsync(CancellationToken.None);
            Backups = (await _actions.GetAllBackupsAsync()).Select(b => new BackupRow(b)).ToList();
            Audit = await _audit.RecentAsync(100, CancellationToken.None);
            PatchHistory = await _patches.RecentAsync(50, CancellationToken.None);
        }
        finally
        {
            _loading = false;
        }
    }

    partial void OnAutoSyncChanged(bool value)
    {
        if (!_loading)
        {
            _ = _settings.SetBoolAsync(SettingKeys.AutoSync, value, CancellationToken.None);
        }
    }

    private void RefreshKeyStatus()
    {
        try
        {
            HasNvdKey = !string.IsNullOrEmpty(_secrets.Read(SettingKeys.NvdSecretName));
            NvdKeyStatus = HasNvdKey
                ? "Đã lưu API key trong Windows Credential Manager (giới hạn 50 yêu cầu/30 giây)."
                : "Chưa có API key – vẫn dùng được NVD, giới hạn 5 yêu cầu/30 giây (đồng bộ chậm hơn).";
        }
        catch (InvalidOperationException ex)
        {
            HasNvdKey = false;
            NvdKeyStatus = "Không đọc được Credential Manager: " + ex.Message;
        }
    }

    /// <summary>Tham số là PasswordBox: key không đi qua binding/thuộc tính chuỗi lâu dài, xóa khỏi ô ngay sau khi lưu.</summary>
    [RelayCommand]
    private async Task SaveNvdKey(object? parameter)
    {
        if (parameter is not PasswordBox box)
        {
            return;
        }

        var key = box.Password.Trim();
        box.Clear();
        if (!NvdKeyPattern.IsMatch(key))
        {
            _dialogs.ShowError("NVD API key", "API key không đúng định dạng (chỉ gồm chữ, số và dấu gạch ngang).");
            return;
        }

        try
        {
            _secrets.Write(SettingKeys.NvdSecretName, key);
            await _audit.AddAsync(new AuditEntry(_clock.UtcNow, "NvdKeySaved", "Credential Manager", "Success", null, null, false, null), CancellationToken.None);
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning("Không lưu được NVD API key: {Message}", ex.Message);
            _dialogs.ShowError("NVD API key", "Không lưu được vào Credential Manager: " + ex.Message);
        }

        RefreshKeyStatus();
    }

    [RelayCommand]
    private async Task DeleteNvdKey()
    {
        if (!_dialogs.Confirm("Xóa NVD API key", "Xóa API key NVD khỏi Windows Credential Manager?"))
        {
            return;
        }

        try
        {
            _secrets.Delete(SettingKeys.NvdSecretName);
            await _audit.AddAsync(new AuditEntry(_clock.UtcNow, "NvdKeyDeleted", "Credential Manager", "Success", null, null, false, null), CancellationToken.None);
        }
        catch (InvalidOperationException ex)
        {
            _dialogs.ShowError("NVD API key", ex.Message);
        }

        RefreshKeyStatus();
    }

    public static string? ValidateFeedUrl(string? url, out string? normalized)
    {
        normalized = null;
        if (string.IsNullOrWhiteSpace(url))
        {
            return null;
        }

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)
        {
            return "Chỉ chấp nhận địa chỉ HTTPS đầy đủ (bắt đầu bằng https://).";
        }

        if (!string.IsNullOrEmpty(u.UserInfo))
        {
            return "Địa chỉ không được chứa tên đăng nhập/mật khẩu.";
        }

        normalized = u.AbsoluteUri;
        return null;
    }

    [RelayCommand]
    private async Task SaveNcsc()
    {
        if (ValidateFeedUrl(NcscUrl, out var normalized) is { } error)
        {
            NcscMessage = error;
            return;
        }

        await _settings.SetAsync(SettingKeys.NcscFeedUrl, normalized, CancellationToken.None);
        NcscUrl = normalized;
        NcscMessage = normalized is null ? "Đã tắt nguồn tin NCSC." : "Đã lưu. Bấm \"Đồng bộ ngay\" ở màn hình Lỗ hổng để tải tin.";
        await _audit.AddAsync(new AuditEntry(_clock.UtcNow, "NcscFeedChanged", normalized ?? "(tắt)", "Success", null, null, false, null), CancellationToken.None);
        await _intel.RefreshStatusAsync(CancellationToken.None);
    }

    [RelayCommand]
    private async Task RemoveWhitelist(WhitelistEntry? entry)
    {
        if (entry is null || !_dialogs.Confirm("Bỏ khỏi whitelist", $"Bỏ tin cậy file này?\n{entry.NormalizedPath}"))
        {
            return;
        }

        await _whitelist.RemoveAsync(entry.Id, CancellationToken.None);
        await _audit.AddAsync(new AuditEntry(_clock.UtcNow, "WhitelistRemove", entry.NormalizedPath, "Success", null, null, false, entry.Sha256), CancellationToken.None);
        Whitelist = await _whitelist.GetAllAsync(CancellationToken.None);
        await _scan.RunAsync(Core.Model.ScanMode.Quick);
    }

    [RelayCommand]
    private async Task Undo(BackupRow? row)
    {
        if (row is { IsActive: true } && State.IsIdle && await _actions.RollbackAsync(row.Entry))
        {
            await OnShownAsync();
            await _scan.RunAsync(Core.Model.ScanMode.Quick);
        }
    }

    [RelayCommand]
    private void OpenFolder(string? which)
    {
        var path = which switch
        {
            "backups" => Info.Paths.BackupDirectory,
            "logs" => Info.Paths.LogDirectory,
            "reports" => Info.Paths.ReportsDirectory,
            _ => Info.Paths.Root,
        };
        Directory.CreateDirectory(path);
        var psi = new ProcessStartInfo("explorer.exe") { UseShellExecute = false };
        psi.ArgumentList.Add(path);
        using var p = Process.Start(psi);
    }

    [RelayCommand]
    private async Task ClearCache()
    {
        if (!State.IsIdle || !_dialogs.Confirm("Xóa cache",
                "Xóa cache chữ ký số và dữ liệu cảnh báo đã tải (CISA KEV, NVD, NCSC)?\n" +
                "Lần quét sau sẽ kiểm tra lại toàn bộ chữ ký (chậm hơn) và cần đồng bộ lại. Whitelist, lịch sử và sao lưu được giữ nguyên."))
        {
            return;
        }

        var n = await _signatureCache.ClearAsync(CancellationToken.None);
        await _intelStore.ClearAsync(CancellationToken.None);
        await _audit.AddAsync(new AuditEntry(_clock.UtcNow, "ClearCache", "signature+threatintel", "Success", null, null, false, $"{n} chữ ký"), CancellationToken.None);
        await _intel.RefreshStatusAsync(CancellationToken.None);
        await _scan.ReassessAsync(CancellationToken.None);
        _dialogs.Info("Xóa cache", "Đã xóa cache.");
    }

    [RelayCommand]
    private Task Export() => _exporter.ExportAsync();
}
