using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging;
using SentinelLite.App.Composition;
using SentinelLite.App.Services;
using SentinelLite.App.Ui;
using SentinelLite.Core.Model;
using SentinelLite.Core.Patching;
using SentinelLite.Core.ThreatIntel;
using SentinelLite.Core.Vulnerabilities;
using SentinelLite.Data;

namespace SentinelLite.App.ViewModels;

public sealed record SourceRow(string Name, string Status, string? Error, Brush Brush);

public sealed class HardeningRow(HardeningCheckResult check, BackupHistoryEntry? backup)
{
    public HardeningCheckResult Check { get; } = check;
    public BackupHistoryEntry? Backup { get; } = backup;
    public string Title => Check.Title;
    public string StatusText => Display.Hardening(Check.Status) + (Check.CriticalGap && Check.Status == HardeningStatus.Fail ? " – nghiêm trọng" : string.Empty);
    public Brush StatusBrush => Palette.ForHardening(Check.Status);
    public string Evidence => Check.Evidence;
    public string Remediation => Check.Remediation;
    public bool ManagedByPolicy => Check.ManagedByPolicy;
    public bool CanFix => Check is { FixCode: not null, ManagedByPolicy: false, Status: HardeningStatus.Fail };
    public bool CanUndo => Backup is not null && !Check.ManagedByPolicy;
    public string? FixName => Check.FixCode is { } c ? Display.HardeningFixName(c) : null;
}

public sealed record SoftwareRow(string Name, string Publisher, string Version, string InstallDate, string Source, string Catalog, bool IsSystem);

public sealed partial class VulnerabilitiesViewModel : ObservableObject
{
    private const int MaxLogChars = 60_000;
    private readonly ActionService _actions;
    private readonly IntelCoordinator _intel;
    private readonly ScanCoordinator _scan;
    private readonly IDialogService _dialogs;
    private readonly IOsUpdateClient _os;
    private readonly AppInfo _info;
    private readonly ILogger<VulnerabilitiesViewModel> _logger;
    private readonly StringBuilder _log = new();
    private CancellationTokenSource? _stopRemainingCts;
    private CancellationTokenSource? _patchCts;
    private CancellationTokenSource? _osCts;
    private IReadOnlyList<SoftwareRow> _allSoftware = [];

    public VulnerabilitiesViewModel(
        AppState state, ActionService actions, IntelCoordinator intel, ScanCoordinator scan, IDialogService dialogs,
        IOsUpdateClient os, AppInfo info, ILogger<VulnerabilitiesViewModel> logger)
    {
        ArgumentNullException.ThrowIfNull(state);
        State = state;
        _actions = actions;
        _intel = intel;
        _scan = scan;
        _dialogs = dialogs;
        _os = os;
        _info = info;
        _logger = logger;
        State.ResultsChanged += async (_, _) => await ReloadAsync();
        State.PropertyChanged += OnStateChanged;
    }

    public AppState State { get; }

    [ObservableProperty]
    public partial IReadOnlyList<SourceRow> Sources { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<CveRow> Confirmed { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<CveRow> Probable { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<HardeningRow> Hardening { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<SoftwareRow> Software { get; set; } = [];

    [ObservableProperty]
    public partial bool ShowSystemComponents { get; set; }

    [ObservableProperty]
    public partial string? SoftwareSearch { get; set; }

    [ObservableProperty]
    public partial string PatchLog { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsPatching { get; set; }

    /// <summary>Đang vá nhiều phần mềm và chưa yêu cầu bỏ qua phần còn lại.</summary>
    [ObservableProperty]
    public partial bool CanSkipRemaining { get; set; }

    [ObservableProperty]
    public partial int UrgentCount { get; set; }

    [ObservableProperty]
    public partial IReadOnlyList<OsUpdateRow> OsUpdates { get; set; } = [];

    [ObservableProperty]
    public partial string OsStatus { get; set; } = "Chưa tìm. Bấm \"Tìm bản cập nhật Windows\" (có thể mất vài phút).";

    [ObservableProperty]
    public partial bool IsSearchingOs { get; set; }

    public string CatalogNote => $"Catalog sản phẩm {_info.Catalog.CatalogVersion} ({_info.Catalog.Products.Count} sản phẩm). " +
                                 "Chỉ CVE \"Đã xác nhận\" (CPE đã kiểm chứng + so được phiên bản) mới được kết luận và có nút Vá ngay.";

    partial void OnShowSystemComponentsChanged(bool value) => ApplySoftware();

    partial void OnSoftwareSearchChanged(string? value) => ApplySoftware();

    private void OnStateChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(AppState.FeedStatus) or nameof(AppState.NcscConfigured))
        {
            BuildSources();
        }
    }

    // ───────────── Nguồn dữ liệu ─────────────
    [RelayCommand]
    private Task Sync() => _intel.SyncNowAsync();

    private void BuildSources()
    {
        var list = new List<SourceRow>();
        foreach (var kind in new[] { DataSourceKind.CisaKev, DataSourceKind.Nvd, DataSourceKind.NcscVn })
        {
            State.FeedStatus.TryGetValue(kind, out var s);
            var name = IntelCoordinator.SourceName(kind);
            if (kind == DataSourceKind.NcscVn && !State.NcscConfigured)
            {
                list.Add(new(name, "Chưa cấu hình feed (Cài đặt)", null, Palette.Muted));
                continue;
            }

            if (s?.LastSuccessUtc is { } ok)
            {
                list.Add(new(name, "dữ liệu lúc " + AppState.FormatLocal(ok) + (s.UsingStaleCache ? " (đang dùng cache cũ)" : string.Empty), s.LastError,
                    s.LastError is null ? Palette.Safe : Palette.Medium));
            }
            else
            {
                list.Add(new(name, "chưa đồng bộ", s?.LastError, s?.LastError is null ? Palette.Muted : Palette.High));
            }
        }

        Sources = list;
    }

    // ───────────── CVE + vá ─────────────
    [RelayCommand]
    private async Task Patch(CveRow? row)
    {
        if (row is { CanPatch: true, Match: { } m })
        {
            await RunPatchAsync([m]);
        }
    }

    [RelayCommand]
    private async Task PatchAllUrgent()
    {
        var targets = CveRow.UrgentTargets(Confirmed);
        if (targets.Count == 0)
        {
            _dialogs.Info("Vá tất cả khẩn cấp", "Không có phần mềm nào vừa có CVE khẩn cấp đã xác nhận (CISA KEV hoặc CVSS ≥ 7) vừa vá được qua winget.");
            return;
        }

        await RunPatchAsync(targets);
    }

    /// <summary>Bỏ qua các phần mềm chưa tới lượt; phần mềm đang cập nhật vẫn chạy đến khi xong.</summary>
    [RelayCommand]
    private void SkipRemaining()
    {
        if (_stopRemainingCts is not { } cts)
        {
            return;
        }

        cts.Cancel();
        CanSkipRemaining = false;
        AppendLog("Đã nhận yêu cầu hủy phần còn lại – chờ phần mềm đang cập nhật cài xong.");
    }

    /// <summary>Dừng cả winget đang chạy (vd bị treo). Có thể để lại bản cài dở dang nên phải xác nhận.</summary>
    [RelayCommand]
    private void AbortPatch()
    {
        if (_dialogs.Confirm("Dừng ngay bản đang cập nhật",
                "Dừng winget ngay lập tức và bỏ qua các phần mềm còn lại?\n\n" +
                "Phần mềm đang cập nhật có thể bị cài dở dang và cần vá lại. Trình cài đặt đang chạy quyền quản trị có thể không dừng được. " +
                "Chỉ nên dùng khi việc cập nhật bị treo."))
        {
            // Việc vá có thể đã xong trong lúc hộp thoại mở – khi đó _patchCts là null.
            _patchCts?.Cancel();
        }
    }

    [RelayCommand]
    private static void OpenOfficialPage(CveRow? row) => Browser.Open(row?.OfficialUrl);

    [RelayCommand]
    private static void OpenNvd(CveRow? row) => Browser.Open(row?.NvdUrl);

    [RelayCommand]
    private static void OpenNcsc(FeedItem? item) => Browser.Open(item?.Link);

    private async Task RunPatchAsync(IReadOnlyList<SoftwareMatch> targets)
    {
        if (!State.IsIdle)
        {
            return;
        }

        var lines = string.Join("\n", targets.Select(t => $"• {t.Product.Name} {t.Software.DisplayVersion} (winget: {_actions.PackageIdFor(t)})"));
        if (!_dialogs.Confirm("Xác nhận cập nhật phần mềm",
                $"Cập nhật {targets.Count.ToString(CultureInfo.InvariantCulture)} phần mềm qua winget (nguồn winget chính thức):\n{lines}\n\n" +
                "winget chạy với quyền người dùng; trình cài đặt của nhà phát hành có thể hỏi UAC. Hãy lưu công việc và đóng ứng dụng liên quan trước. " +
                "Sau khi cài, SentinelLite đọc lại phiên bản để kiểm chứng."))
        {
            return;
        }

        _log.Clear();
        PatchLog = string.Empty;
        IsPatching = true;
        CanSkipRemaining = targets.Count > 1;
        using var stopRemaining = new CancellationTokenSource();
        using var cts = new CancellationTokenSource();
        _stopRemainingCts = stopRemaining;
        _patchCts = cts;
        var progress = new Progress<string>(AppendLog);
        IReadOnlyList<PatchReport> reports;
        try
        {
            reports = await _actions.PatchAsync(targets, progress, stopRemaining.Token, cts.Token);
        }
        finally
        {
            IsPatching = false;
            CanSkipRemaining = false;
            _stopRemainingCts = null;
            _patchCts = null;
        }

        if (reports.Count > 0)
        {
            var summary = string.Join("\n", reports.Select(r => $"• {r.ProductName}: {PatchResultText(r.Outcome.Result)}" +
                                                                 (r.VerifiedVersion is { } v ? $" (phiên bản sau khi cài: {v})" : string.Empty) +
                                                                 (string.IsNullOrWhiteSpace(r.Outcome.Message) ? string.Empty : $" – {r.Outcome.Message}")));
            AppendLog(summary);
            _dialogs.Info("Kết quả cập nhật", summary);
        }

        await _scan.RunAsync(ScanMode.Quick);
    }

    public static string PatchResultText(PatchResult r) => r switch
    {
        PatchResult.Succeeded => "Đã cập nhật và kiểm chứng",
        PatchResult.AlreadyLatest => "Đã là bản mới nhất trên winget",
        PatchResult.RestartRequired => "Đã cài, cần khởi động lại",
        PatchResult.AppRunning => "Ứng dụng đang chạy – hãy đóng rồi thử lại",
        PatchResult.Cancelled => "Đã hủy",
        PatchResult.NotVerified => "Chưa kiểm chứng được phiên bản mới",
        PatchResult.Refused => "Từ chối (không có Package ID đã kiểm chứng)",
        _ => "Thất bại",
    };

    private void AppendLog(string line)
    {
        _log.AppendLine(line);
        if (_log.Length > MaxLogChars)
        {
            _log.Remove(0, _log.Length - MaxLogChars);
        }

        PatchLog = _log.ToString();
    }

    // ───────────── Hardening ─────────────
    [RelayCommand]
    private async Task Fix(HardeningRow? row)
    {
        if (row is { CanFix: true } && State.IsIdle)
        {
            await _actions.ApplyHardeningAsync(row.Check);
            await ReloadAsync();
        }
    }

    [RelayCommand]
    private async Task Undo(HardeningRow? row)
    {
        if (row is { CanUndo: true, Backup: { } b } && State.IsIdle && await _actions.RollbackAsync(b))
        {
            await _scan.RunAsync(ScanMode.Quick);
        }
    }

    // ───────────── Windows Update ─────────────
    [RelayCommand]
    private async Task SearchOsUpdates()
    {
        if (IsSearchingOs)
        {
            return;
        }

        IsSearchingOs = true;
        OsStatus = "Đang tìm bản cập nhật Windows (có thể mất vài phút)…";
        using var cts = new CancellationTokenSource();
        _osCts = cts;
        try
        {
            var list = await _os.SearchAsync(null, cts.Token);
            OsUpdates = list.Select(u => new OsUpdateRow(u)).ToList();
            OsStatus = list.Count == 0
                ? "Không có bản cập nhật Windows nào chưa cài."
                : $"{list.Count} bản cập nhật chưa cài, trong đó {list.Count(u => u.IsSecurity)} bản bảo mật.";
        }
        catch (OperationCanceledException)
        {
            OsStatus = "Đã hủy tìm bản cập nhật Windows.";
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Tìm Windows Update lỗi");
            OsStatus = "Không tìm được bản cập nhật: " + ex.Message;
        }
        finally
        {
            IsSearchingOs = false;
            _osCts = null;
        }
    }

    [RelayCommand]
    private void CancelOsSearch() => _osCts?.Cancel();

    [RelayCommand]
    private async Task InstallOsUpdates()
    {
        var selected = OsUpdates.Where(u => u.IsSelected).Select(u => u.Update).ToList();
        if (selected.Count == 0)
        {
            _dialogs.Info("Cài bản cập nhật Windows", "Hãy chọn ít nhất một bản cập nhật.");
            return;
        }

        if (!State.IsIdle)
        {
            return;
        }

        var r = await _actions.InstallOsUpdatesAsync(selected);
        if (r is not null)
        {
            OsStatus = (r.Success ? "Đã cài. " : "Chưa cài được. ") + r.Message + (r.RestartRequired ? " Cần khởi động lại máy." : string.Empty);
        }
    }

    // ───────────── nạp lại ─────────────
    private async Task ReloadAsync()
    {
        BuildSources();
        var names = _info.Catalog.Products.ToDictionary(p => p.Id, p => p.Name, StringComparer.Ordinal);
        var rows = State.Cves.Select(c =>
        {
            var m = CveRow.FindMatch(c, State.SoftwareMatches);
            return new CveRow(c, m, names.GetValueOrDefault(c.ProductId, c.ProductId), m is null ? null : _actions.PackageIdFor(m));
        }).ToList();
        Confirmed = rows.Where(r => r.IsConfirmed).OrderByDescending(r => r.IsKev).ThenByDescending(r => r.Cve.CvssScore ?? -1).ToList();
        Probable = rows.Where(r => !r.IsConfirmed).OrderByDescending(r => r.Cve.CvssScore ?? -1).ToList();
        UrgentCount = CveRow.UrgentTargets(Confirmed).Count;

        var scan = State.LastScan;
        var active = await _actions.GetActiveBackupsAsync();
        Hardening = scan is null
            ? []
            : scan.Hardening.Select(h => new HardeningRow(h, h.FixCode is { } code ? active.FirstOrDefault(b => b.Code == code) : null)).ToList();

        var catalogByName = State.SoftwareMatches
            .GroupBy(m => (m.Software.DisplayName, m.Software.DisplayVersion))
            .ToDictionary(g => g.Key, g => g.First());
        _allSoftware = scan is null
            ? []
            : scan.Software
                .Select(s => new SoftwareRow(
                    s.DisplayName, s.Publisher ?? string.Empty, s.DisplayVersion ?? string.Empty,
                    s.InstallDate?.ToString("dd/MM/yyyy", CultureInfo.InvariantCulture) ?? string.Empty, s.Source,
                    catalogByName.TryGetValue((s.DisplayName, s.DisplayVersion), out var m) ? $"{m.Product.Name} – {Display.Confidence(m.Confidence)}" : string.Empty,
                    s.IsSystemComponent))
                .OrderBy(s => s.Name, StringComparer.CurrentCultureIgnoreCase)
                .ToList();
        ApplySoftware();
    }

    private void ApplySoftware()
    {
        var q = SoftwareSearch?.Trim();
        Software = _allSoftware
            .Where(s => (ShowSystemComponents || !s.IsSystem) &&
                        (string.IsNullOrEmpty(q) || ProcessRow.Contains(s.Name, q) || ProcessRow.Contains(s.Publisher, q)))
            .ToList();
    }
}
