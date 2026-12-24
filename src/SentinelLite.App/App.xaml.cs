using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelLite.App.Composition;
using SentinelLite.App.Services;
using SentinelLite.App.ViewModels;
using SentinelLite.Core.Text;
using SentinelLite.Data;
using SentinelLite.Infrastructure.Windows.Platform;
using Serilog;

namespace SentinelLite.App;

public partial class App : Application
{
    private const string Title = "SentinelLite";
    private ServiceProvider? _services;
    private Serilog.Core.Logger? _serilog;
    private ILoggerFactory? _loggerFactory;
    private Microsoft.Extensions.Logging.ILogger? _log;
    private string _logDirectory = string.Empty;
    private DateTime _lastErrorShown = DateTime.MinValue;

    /// <summary>Chỉ nạp tài nguyên giao diện, không khởi động (không mở CSDL, không quét). Dùng cho bộ tạo ảnh màn hình trong test.</summary>
    internal bool ResourcesOnly { get; init; }

    // async void có chủ đích (override sự kiện khởi động): mọi ngoại lệ đi tới DispatcherUnhandledException.
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (ResourcesOnly)
        {
            return;
        }

        var paths = new AppPaths();
        try
        {
            paths.EnsureCreated();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show($"Không tạo được thư mục dữ liệu {paths.Root}:\n{ex.Message}", Title, MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }

        _logDirectory = paths.LogDirectory;
        _serilog = new LoggerConfiguration()
            .MinimumLevel.Information()
            .WriteTo.File(
                Path.Combine(paths.LogDirectory, "sentinellite-.log"),
                rollingInterval: RollingInterval.Day,
                retainedFileCountLimit: 7,
                fileSizeLimitBytes: 10 * 1024 * 1024,
                rollOnFileSizeLimit: true,
                formatProvider: CultureInfo.InvariantCulture)
            .CreateLogger();
        _loggerFactory = LoggerFactory.Create(b => b.AddSerilog(_serilog, dispose: false));
        _log = _loggerFactory.CreateLogger("SentinelLite.App");
        RegisterGlobalHandlers();
#if DEBUG
        Ui.BindingErrorListener.Attach(_log);
#endif
        _log.LogInformation("Khởi động SentinelLite {Version}", ScanCoordinator.AppVersion);

        var support = WindowsSupportCheck.ForCurrentMachine();
        if (support.Level == SupportLevel.Unsupported)
        {
            _log.LogWarning("Hệ điều hành không được hỗ trợ: {Message}", support.Message);
            MessageBox.Show(support.Message, Title, MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(2);
            return;
        }

        var db = new SqliteDatabase(paths.DatabaseFile, _loggerFactory.CreateLogger<SqliteDatabase>());
        DatabaseInitResult init;
        try
        {
            init = await Task.Run(() => db.InitializeAsync());
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            _log.LogError(ex, "Không khởi tạo được CSDL");
            MessageBox.Show($"Không mở được cơ sở dữ liệu {paths.DatabaseFile}:\n{ex.Message}", Title, MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(3);
            return;
        }

        var info = CreateInfo(paths);
        _services = AppServices.Build(info, db, _loggerFactory);
        var state = _services.GetRequiredService<AppState>();
        state.StartupNotice = StartupNotice(init, support);
        state.CatalogWarning = CatalogWarning(info, DateTimeOffset.UtcNow);

        var vm = _services.GetRequiredService<MainViewModel>();
        var window = new MainWindow { DataContext = vm };
        MainWindow = window;
        window.Show();
        await vm.InitializeAsync();
    }

    private static AppInfo CreateInfo(AppPaths paths)
    {
        var file = Path.Combine(AppContext.BaseDirectory, "catalog", "product-catalog.json");
        var (catalog, error) = AppServices.LoadCatalog(file);
        return new AppInfo(ScanCoordinator.AppVersion, paths, catalog, error);
    }

    internal static string? StartupNotice(DatabaseInitResult init, SupportVerdict support)
    {
        var parts = new List<string>();
        if (init.RecoveredFromCorruption)
        {
            parts.Add($"Cơ sở dữ liệu bị hỏng nên đã được đổi tên thành \"{Path.GetFileName(init.CorruptBackupPath)}\" và tạo mới. " +
                      "Whitelist, lịch sử và cache trước đó nằm trong file đó.");
        }

        if (support.Level == SupportLevel.Untested)
        {
            parts.Add(support.Message);
        }

        return parts.Count == 0 ? null : string.Join(" ", parts);
    }

    internal static string? CatalogWarning(AppInfo info, DateTimeOffset utcNow)
    {
        if (info.CatalogError is { } e)
        {
            return $"Không nạp được catalog sản phẩm ({e}) – không thể đối chiếu lỗ hổng phần mềm.";
        }

        return info.Catalog.IsStale(utcNow)
            ? $"Catalog sản phẩm phát hành {info.Catalog.ReleaseDate.ToString("dd/MM/yyyy", CultureInfo.InvariantCulture)} – đã quá 90 ngày, ánh xạ sản phẩm có thể đã cũ. Hãy cập nhật SentinelLite."
            : null;
    }

    private void RegisterGlobalHandlers()
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            var ex = args.ExceptionObject as Exception;
            _log?.LogCritical(ex, "Lỗi nghiêm trọng không xử lý được");
            _serilog?.Dispose();
            MessageBox.Show($"SentinelLite gặp lỗi nghiêm trọng và phải đóng:\n{Safe(ex?.Message)}\n\nChi tiết trong log: {_logDirectory}",
                Title, MessageBoxButton.OK, MessageBoxImage.Error);
        };
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            _log?.LogWarning(args.Exception, "Tác vụ nền lỗi (không ai chờ)");
            args.SetObserved();
        };
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        _log?.LogError(e.Exception, "Lỗi không mong muốn trên giao diện");
        e.Handled = true;
        var services = _services;
        if (services?.GetService<AppState>() is { } state)
        {
            // Không để UI kẹt ở trạng thái "đang chạy" sau lỗi.
            state.IsScanning = state.IsSyncing = state.IsActing = false;
            state.ProgressPercent = null;
            state.StatusText = "Đã xảy ra lỗi – xem log.";
        }

        // Tránh dồn hàng loạt hộp thoại nếu lỗi lặp liên tục.
        if (DateTime.UtcNow - _lastErrorShown < TimeSpan.FromSeconds(3))
        {
            return;
        }

        _lastErrorShown = DateTime.UtcNow;
        MessageBox.Show($"Đã xảy ra lỗi không mong muốn:\n{Safe(e.Exception.Message)}\n\nỨng dụng vẫn tiếp tục chạy. Chi tiết đã ghi vào log: {_logDirectory}",
            Title, MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    private static string Safe(string? message) => SecretMasker.MaskCommandLine(message) ?? "(không rõ)";

    protected override void OnExit(ExitEventArgs e)
    {
        _services?.Dispose();
        _log?.LogInformation("Đóng SentinelLite");
        _loggerFactory?.Dispose();
        _serilog?.Dispose();
        base.OnExit(e);
    }
}
