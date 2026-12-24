using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging;
using SentinelLite.App.Composition;
using SentinelLite.App.Services;
using SentinelLite.Core.Model;

namespace SentinelLite.App.ViewModels;

public enum AppPage
{
    Dashboard = 0,
    Processes = 1,
    Vulnerabilities = 2,
    Network = 3,
    Settings = 4,
    About = 5,
}

/// <summary>Điều hướng giữa các màn hình mà không tạo vòng phụ thuộc giữa ViewModel.</summary>
public sealed class Navigator
{
    public event EventHandler<AppPage>? Requested;

    public void Go(AppPage page) => Requested?.Invoke(this, page);
}

public sealed record NavItem(AppPage Page, string Title, string Glyph, object ViewModel);

public sealed partial class MainViewModel : ObservableObject
{
    private readonly ScanCoordinator _scan;
    private readonly IntelCoordinator _intel;
    private readonly ILogger<MainViewModel> _logger;

    public MainViewModel(
        AppState state,
        AppInfo info,
        Navigator navigator,
        ScanCoordinator scan,
        IntelCoordinator intel,
        DashboardViewModel dashboard,
        ProcessesViewModel processes,
        VulnerabilitiesViewModel vulnerabilities,
        NetworkViewModel network,
        SettingsViewModel settings,
        AboutViewModel about,
        ILogger<MainViewModel> logger)
    {
        ArgumentNullException.ThrowIfNull(navigator);
        State = state;
        Info = info;
        _scan = scan;
        _intel = intel;
        _logger = logger;
        // Glyph: font Segoe MDL2 Assets (có sẵn trên Windows 10/11).
        Pages =
        [
            new(AppPage.Dashboard, "Dashboard", "", dashboard),
            new(AppPage.Processes, "Dịch vụ & Tiến trình", "", processes),
            new(AppPage.Vulnerabilities, "Lỗ hổng & Bảo mật", "", vulnerabilities),
            new(AppPage.Network, "Cổng mạng", "", network),
            new(AppPage.Settings, "Cài đặt", "", settings),
            new(AppPage.About, "Giới thiệu", "", about),
        ];
        SelectedPage = Pages[0];
        navigator.Requested += (_, page) => SelectedPage = Pages.First(p => p.Page == page);
    }

    public AppState State { get; }
    public AppInfo Info { get; }
    public ObservableCollection<NavItem> Pages { get; }

    [ObservableProperty]
    public partial NavItem SelectedPage { get; set; }

    public string WindowTitle => $"SentinelLite {Info.Version}";

    partial void OnSelectedPageChanged(NavItem value)
    {
        if (value.ViewModel is IActivatable a)
        {
            Activate(a);
        }
    }

    // async void có chủ đích: lỗi (nếu có) đi tới DispatcherUnhandledException → log + thông báo tiếng Việt.
    private static async void Activate(IActivatable page) => await page.OnShownAsync();

    [RelayCommand]
    private void Cancel()
    {
        _scan.Cancel();
        _intel.Cancel();
    }

    [RelayCommand]
    private Task QuickScan() => _scan.RunAsync(ScanMode.Quick);

    [RelayCommand]
    private void DismissNotice() => State.StartupNotice = null;

    /// <summary>Khi mở app: hiện trạng thái nguồn → quét nhanh → tự đồng bộ nếu bật và đã quá hạn.</summary>
    public async Task InitializeAsync()
    {
        await _intel.RefreshStatusAsync(CancellationToken.None);
        await _scan.RunAsync(ScanMode.Quick);
        if (await _intel.IsAutoSyncDueAsync(CancellationToken.None))
        {
            _logger.LogInformation("Tự đồng bộ dữ liệu cảnh báo khi mở app");
            await _intel.SyncNowAsync();
        }
    }
}
