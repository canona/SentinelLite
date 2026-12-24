using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Windows.Media;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SentinelLite.App.Reporting;
using SentinelLite.App.Services;
using SentinelLite.App.Ui;
using SentinelLite.Core.Model;
using SentinelLite.Core.Scoring;

namespace SentinelLite.App.ViewModels;

public sealed record KevAlert(string CveId, string Product, string Version, string Fixed);

public sealed partial class DashboardViewModel : ObservableObject, IDisposable
{
    private readonly ScanCoordinator _scan;
    private readonly IntelCoordinator _intel;
    private readonly ReportExporter _exporter;
    private readonly Navigator _navigator;
    private readonly DispatcherTimer _timer;
    private readonly Process _self = Process.GetCurrentProcess();
    private TimeSpan _lastCpu;
    private DateTime _lastSample;

    public DashboardViewModel(AppState state, ScanCoordinator scan, IntelCoordinator intel, ReportExporter exporter, Navigator navigator, Composition.AppInfo info)
    {
        ArgumentNullException.ThrowIfNull(state);
        State = state;
        _scan = scan;
        _intel = intel;
        _exporter = exporter;
        _navigator = navigator;
        ProductNames = info.Catalog.Products.ToDictionary(p => p.Id, p => p.Name, StringComparer.Ordinal);
        State.ResultsChanged += (_, _) => Refresh();
        State.PropertyChanged += OnStateChanged;
        _lastCpu = _self.TotalProcessorTime;
        _lastSample = DateTime.UtcNow;
        _timer = new DispatcherTimer(TimeSpan.FromSeconds(2), DispatcherPriority.Background, (_, _) => SampleSelf(), Dispatcher.CurrentDispatcher);
        _timer.Start();
        SampleSelf();
    }

    public AppState State { get; }
    private IReadOnlyDictionary<string, string> ProductNames { get; }

    public int? ScoreValue => State.Score?.Score;
    public string ScoreLabel => State.Score?.Label.ToUpperInvariant() ?? "CHƯA QUÉT";
    public Brush ScoreBrush => State.Score is { } s ? Palette.ForScore(s.Score) : Palette.Muted;
    public IReadOnlyList<ScoreDeduction> Deductions => State.Score?.Deductions ?? [];
    public string ScoreFormula { get; } =
        "Bắt đầu 100 điểm, trừ: khởi động/dịch vụ rủi ro Nghiêm trọng −10, Cao −5 (tối đa −30); CVE đã xác nhận theo CVSS ≥9 −8, ≥7 −5, ≥4 −2, còn lại −1 (tối đa −30); " +
        "CVE trong CISA KEV −15 mỗi CVE thay cho mức CVSS (tối đa −30); cấu hình chưa đạt −5, lỗ hổng cấu hình nghiêm trọng −10 (tối đa −20). Mục đã whitelist không bị trừ.";

    [ObservableProperty]
    public partial bool ShowDeductions { get; set; }

    [ObservableProperty]
    public partial int HighRiskBackground { get; set; }

    [ObservableProperty]
    public partial int ConfirmedCves { get; set; }

    [ObservableProperty]
    public partial int KevCount { get; set; }

    [ObservableProperty]
    public partial int ProbableCves { get; set; }

    [ObservableProperty]
    public partial int OpenPorts { get; set; }

    [ObservableProperty]
    public partial int FlaggedConnections { get; set; }

    [ObservableProperty]
    public partial int HardeningFails { get; set; }

    [ObservableProperty]
    public partial string SelfRam { get; set; } = "—";

    [ObservableProperty]
    public partial string SelfCpu { get; set; } = "—";

    [ObservableProperty]
    public partial IReadOnlyList<KevAlert> KevAlerts { get; set; } = [];

    [ObservableProperty]
    public partial string LastScanText { get; set; } = "Quét gần nhất: chưa có";

    [ObservableProperty]
    public partial string LastSyncText { get; set; } = "Dữ liệu cảnh báo: chưa đồng bộ";

    [ObservableProperty]
    public partial string ScanDetailText { get; set; } = string.Empty;

    public bool HasKev => KevAlerts.Count > 0;

    [RelayCommand]
    private void ToggleDeductions() => ShowDeductions = !ShowDeductions;

    [RelayCommand]
    private Task QuickScan() => _scan.RunAsync(ScanMode.Quick);

    [RelayCommand]
    private Task DeepScan() => _scan.RunAsync(ScanMode.Deep);

    [RelayCommand]
    private void Cancel()
    {
        _scan.Cancel();
        _intel.Cancel();
    }

    [RelayCommand]
    private Task Export() => _exporter.ExportAsync();

    [RelayCommand]
    private void Go(AppPage page) => _navigator.Go(page);

    partial void OnKevAlertsChanged(IReadOnlyList<KevAlert> value) => OnPropertyChanged(nameof(HasKev));

    private void OnStateChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(AppState.FeedStatus))
        {
            UpdateSyncText();
        }
    }

    private void UpdateSyncText()
    {
        State.FeedStatus.TryGetValue(DataSourceKind.CisaKev, out var kev);
        State.FeedStatus.TryGetValue(DataSourceKind.Nvd, out var nvd);
        LastSyncText = $"CISA KEV: {AppState.FormatLocal(kev?.LastSuccessUtc)} · NVD: {AppState.FormatLocal(nvd?.LastSuccessUtc)}" +
                       (kev?.LastError is not null || nvd?.LastError is not null ? " · có lỗi đồng bộ – xem màn hình Lỗ hổng" : string.Empty);
    }

    public void Refresh()
    {
        OnPropertyChanged(nameof(ScoreValue));
        OnPropertyChanged(nameof(ScoreLabel));
        OnPropertyChanged(nameof(ScoreBrush));
        OnPropertyChanged(nameof(Deductions));
        if (State.LastScan is not { } scan)
        {
            return;
        }

        HighRiskBackground = scan.Findings
            .Where(f => f.Item.IsBackground && f.Risk.Level >= RiskLevel.High && !f.IsWhitelisted)
            .Select(f => f.Item.EffectiveBinaryPath ?? f.Item.Name)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();
        var confirmed = State.Cves.Where(c => c.Confidence == MatchConfidence.Confirmed).ToList();
        ConfirmedCves = confirmed.Count;
        KevCount = confirmed.Count(c => c.InCisaKev);
        ProbableCves = State.Cves.Count(c => c.Confidence == MatchConfidence.Probable);
        OpenPorts = NetworkRow.CountOpenPorts(scan.Network);
        FlaggedConnections = scan.Network.Count(n => n.Flags.Count > 0);
        HardeningFails = scan.Hardening.Count(h => h.Status == HardeningStatus.Fail);
        KevAlerts = confirmed.Where(c => c.InCisaKev)
            .OrderByDescending(c => c.CvssScore)
            .Select(c => new KevAlert(c.CveId, ProductNames.GetValueOrDefault(c.ProductId, c.ProductId), c.InstalledVersion, c.FixedVersionHint ?? "bản mới nhất"))
            .ToList();
        LastScanText = $"Quét {(scan.Mode == ScanMode.Deep ? "sâu" : "nhanh")} gần nhất: {AppState.FormatLocal(scan.CompletedUtc)} ({scan.Duration.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture)} giây)";
        ScanDetailText = $"{scan.Findings.Count} đối tượng · {scan.Software.Count} phần mềm · chữ ký: {scan.SignaturesVerified} kiểm tra mới, {scan.SignatureCacheHits} từ cache" +
                         (scan.Errors.Count > 0 ? $" · {scan.Errors.Count} nguồn lỗi: {string.Join(", ", scan.Errors.Select(e => e.Source))}" : string.Empty);
        UpdateSyncText();
    }

    private void SampleSelf()
    {
        try
        {
            _self.Refresh();
            var now = DateTime.UtcNow;
            var cpu = _self.TotalProcessorTime;
            var elapsed = (now - _lastSample).TotalMilliseconds;
            if (elapsed > 0)
            {
                var pct = (cpu - _lastCpu).TotalMilliseconds / (elapsed * Environment.ProcessorCount) * 100;
                SelfCpu = Math.Clamp(pct, 0, 100).ToString("0.0", CultureInfo.InvariantCulture) + " %";
            }

            _lastCpu = cpu;
            _lastSample = now;
            SelfRam = (_self.WorkingSet64 / (1024.0 * 1024)).ToString("0", CultureInfo.InvariantCulture) + " MB";
        }
        catch (InvalidOperationException)
        {
            SelfCpu = SelfRam = "—";
        }
    }

    public void Dispose()
    {
        _timer.Stop();
        _self.Dispose();
    }
}
