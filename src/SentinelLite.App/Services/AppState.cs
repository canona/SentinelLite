using CommunityToolkit.Mvvm.ComponentModel;
using SentinelLite.Core.Model;
using SentinelLite.Core.Scanning;
using SentinelLite.Core.Scoring;
using SentinelLite.Core.ThreatIntel;
using SentinelLite.Core.Vulnerabilities;

namespace SentinelLite.App.Services;

/// <summary>Trạng thái dùng chung giữa các màn hình (kết quả quét gần nhất, CVE, điểm, trạng thái nguồn dữ liệu).</summary>
public sealed partial class AppState : ObservableObject
{
    [ObservableProperty]
    public partial ScanResult? LastScan { get; set; }

    [ObservableProperty]
    public partial long? LastRunId { get; set; }

    [ObservableProperty]
    public partial IReadOnlyList<SoftwareMatch> SoftwareMatches { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<CveMatch> Cves { get; set; } = [];

    [ObservableProperty]
    public partial SecurityScore? Score { get; set; }

    [ObservableProperty]
    public partial IReadOnlyDictionary<DataSourceKind, FeedSyncStatus?> FeedStatus { get; set; } = new Dictionary<DataSourceKind, FeedSyncStatus?>();

    [ObservableProperty]
    public partial IReadOnlyList<FeedItem> NcscItems { get; set; } = [];

    [ObservableProperty]
    public partial bool NcscConfigured { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle))]
    public partial bool IsScanning { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle))]
    public partial bool IsSyncing { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle))]
    public partial bool IsActing { get; set; }

    [ObservableProperty]
    public partial string StatusText { get; set; } = "Sẵn sàng.";

    [ObservableProperty]
    public partial double? ProgressPercent { get; set; }

    [ObservableProperty]
    public partial string? CatalogWarning { get; set; }

    [ObservableProperty]
    public partial string? StartupNotice { get; set; }

    public bool IsIdle => !IsScanning && !IsSyncing && !IsActing;

    /// <summary>Phát khi kết quả quét/CVE/điểm thay đổi (các màn hình làm mới bảng).</summary>
    public event EventHandler? ResultsChanged;

    public void RaiseResultsChanged() => ResultsChanged?.Invoke(this, EventArgs.Empty);

    public static string FormatLocal(DateTimeOffset? utc) => utc is null ? "chưa có" : utc.Value.ToLocalTime().ToString("HH:mm dd/MM/yyyy", System.Globalization.CultureInfo.InvariantCulture);
}
