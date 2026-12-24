using System.IO;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelLite.App.Reporting;
using SentinelLite.App.Services;
using SentinelLite.App.ViewModels;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Actions;
using SentinelLite.Core.Catalog;
using SentinelLite.Core.Model;
using SentinelLite.Core.Patching;
using SentinelLite.Core.Risk;
using SentinelLite.Core.Scanning;
using SentinelLite.Core.ThreatIntel;
using SentinelLite.Core.Vulnerabilities;
using SentinelLite.Core.Whitelisting;
using SentinelLite.Data;
using SentinelLite.Infrastructure.Windows.Autoruns;
using SentinelLite.Infrastructure.Windows.Elevation;
using SentinelLite.Infrastructure.Windows.Hardening;
using SentinelLite.Infrastructure.Windows.Inventory;
using SentinelLite.Infrastructure.Windows.Network;
using SentinelLite.Infrastructure.Windows.Patching;
using SentinelLite.Infrastructure.Windows.Platform;
using SentinelLite.Infrastructure.Windows.Signatures;

namespace SentinelLite.App.Composition;

/// <summary>Thông tin tĩnh của phiên chạy (phiên bản, đường dẫn dữ liệu, catalog).</summary>
public sealed record AppInfo(string Version, AppPaths Paths, ProductCatalog Catalog, string? CatalogError);

/// <summary>Composition root: nơi DUY NHẤT nối Core/Data với hiện thực Windows.</summary>
public static class AppServices
{
    public static ProductCatalog EmptyCatalog => new()
    {
        SchemaVersion = ProductCatalog.SupportedSchemaVersion,
        CatalogVersion = "(không nạp được)",
        ReleaseDate = DateOnly.MinValue,
        Products = [],
    };

    public static (ProductCatalog Catalog, string? Error) LoadCatalog(string path)
    {
        try
        {
            return (ProductCatalogLoader.Parse(File.ReadAllText(path)), null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
        {
            return (EmptyCatalog, ex.Message);
        }
    }

    public static ServiceProvider Build(AppInfo info, SqliteDatabase db, ILoggerFactory loggerFactory)
    {
        ArgumentNullException.ThrowIfNull(info);
        var s = new ServiceCollection();
        s.AddSingleton(loggerFactory);
        s.AddLogging();
        s.AddSingleton(info);
        s.AddSingleton(info.Paths);
        s.AddSingleton(info.Catalog);
        s.AddSingleton(db);

        // ── Nền tảng (Windows) ──
        s.AddSingleton<IClock, SystemClock>();
        s.AddSingleton<IPlatformSecurityProfile>(_ => WindowsSecurityProfile.ForCurrentMachine());
        s.AddSingleton<IPlatformIdentity>(_ => WindowsPlatformIdentity.ForCurrentMachine());
        s.AddSingleton<ISecretStore, WindowsCredentialStore>();
        s.AddSingleton<WindowsUpdateClient>();
        s.AddSingleton<IOsUpdateClient>(sp => sp.GetRequiredService<WindowsUpdateClient>());
        s.AddSingleton<ISoftwareInventoryProvider, UninstallInventoryProvider>();
        s.AddSingleton(_ => new SafeHttpClient(SafeHttpClient.CreateDefaultHttpClient()));

        // ── Dữ liệu ──
        s.AddSingleton<SqliteSignatureCache>();
        s.AddSingleton<ISignatureCache>(sp => sp.GetRequiredService<SqliteSignatureCache>());
        s.AddSingleton<SqliteWhitelistStore>();
        s.AddSingleton<IWhitelistStore>(sp => sp.GetRequiredService<SqliteWhitelistStore>());
        s.AddSingleton<AuditLogRepository>();
        s.AddSingleton<SettingsRepository>();
        s.AddSingleton<ScanRunRepository>();
        s.AddSingleton<SqliteThreatIntelStore>();
        s.AddSingleton<IThreatIntelStore>(sp => sp.GetRequiredService<SqliteThreatIntelStore>());
        s.AddSingleton<CveMatchRepository>();
        s.AddSingleton<PatchHistoryRepository>();
        s.AddSingleton<BackupHistoryRepository>();

        // ── Quét ──
        s.AddSingleton(sp =>
        {
            var profile = sp.GetRequiredService<IPlatformSecurityProfile>();
            return new ScanOrchestrator(
                [new ProcessAutorunProvider(), new ServiceAutorunProvider(), new ScheduledTaskAutorunProvider(), new RegistryRunAutorunProvider(), new StartupFolderAutorunProvider()],
                new WindowsFileIdentityProvider(profile),
                new AuthenticodeVerifier(),
                sp.GetRequiredService<ISignatureCache>(),
                new RiskEngine(profile),
                sp.GetRequiredService<IWhitelistStore>(),
                sp.GetRequiredService<ISoftwareInventoryProvider>(),
                new WindowsHardeningProvider(sp.GetRequiredService<WindowsUpdateClient>()),
                new IpHelperNetworkProvider(),
                sp.GetRequiredService<IClock>(),
                logger: sp.GetRequiredService<ILogger<ScanOrchestrator>>());
        });
        s.AddSingleton(sp => new SoftwareMatcher(sp.GetRequiredService<ProductCatalog>()));

        // ── Hành động ──
        s.AddSingleton<IPackageUpdater>(_ => new WingetPackageUpdater(new ProcessRunner()));
        s.AddSingleton<PatchCoordinator>();
        s.AddSingleton(sp => new ElevatedActionClient(
            info.Paths.ElevationDirectory,
            Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "SentinelLite.App.exe"),
            new RunAsProcessLauncher(),
            sp.GetRequiredService<IClock>(),
            sp.GetRequiredService<ILogger<ElevatedActionClient>>()));
        s.AddSingleton<IPrivilegedActionService>(sp => new WindowsPrivilegedActionService(
            sp.GetRequiredService<ElevatedActionClient>(), sp.GetRequiredService<IPlatformSecurityProfile>(), info.Paths.BackupDirectory));

        // ── Ứng dụng ──
        s.AddSingleton<AppState>();
        s.AddSingleton<Navigator>();
        s.AddSingleton<IDialogService, WpfDialogService>();
        s.AddSingleton<IntelCoordinator>();
        s.AddSingleton<ScanCoordinator>();
        s.AddSingleton<ActionService>();
        s.AddSingleton<ReportExporter>();

        s.AddSingleton<MainViewModel>();
        s.AddSingleton<DashboardViewModel>();
        s.AddSingleton<ProcessesViewModel>();
        s.AddSingleton<VulnerabilitiesViewModel>();
        s.AddSingleton<NetworkViewModel>();
        s.AddSingleton<SettingsViewModel>();
        s.AddSingleton<AboutViewModel>();

        var provider = s.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });

        var scan = provider.GetRequiredService<ScanCoordinator>();
        provider.GetRequiredService<IntelCoordinator>().AfterSync = scan.ReassessAsync;
        provider.GetRequiredService<ActionService>().RescanQuick = () => scan.RunAsync(ScanMode.Quick);
        return provider;
    }
}
