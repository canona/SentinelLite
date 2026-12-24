using System.Runtime.ExceptionServices;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelLite.App.Composition;
using SentinelLite.App.Services;
using SentinelLite.App.ViewModels;
using SentinelLite.Core.Catalog;
using SentinelLite.Core.Model;
using SentinelLite.Core.Network;
using SentinelLite.Core.Risk;
using SentinelLite.Core.Scanning;
using SentinelLite.Core.Scoring;
using SentinelLite.Core.Vulnerabilities;
using SentinelLite.Data;
using SentinelLite.Infrastructure.Windows.Platform;
using SlApp = SentinelLite.App.App;
using SlMainWindow = SentinelLite.App.MainWindow;

namespace SentinelLite.Tests.AppLayer;

/// <summary>
/// Tạo ảnh màn hình cho README bằng dữ liệu HƯ CẤU (Contoso/Fabrikam…, CVE-2099-*, IP dành cho tài liệu) – không quét máy thật.
/// Giao diện, bộ chấm điểm rủi ro, cờ mạng và điểm bảo mật là mã thật của app.
/// Chỉ chạy khi đặt SENTINELLITE_SCREENSHOTS=&lt;thư mục xuất&gt; và lọc riêng lớp này (WPF chỉ cho một Application mỗi tiến trình).
/// </summary>
public sealed class DemoScreenshots
{
    private const string Env = "SENTINELLITE_SCREENSHOTS";
    private const int Width = 1360;
    private const int Height = 800;

    private static readonly WindowsSecurityProfile Profile = new(new WindowsPathEnvironment(
        @"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)", @"C:\Users", @"C:\Users\Public",
        [@"C:\Users\demo\AppData\Local\Temp\"]));

    private static readonly DateTimeOffset Now = new(2026, 12, 24, 2, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Render_demo_screens()
    {
        var output = Environment.GetEnvironmentVariable(Env);
        Assert.SkipWhen(string.IsNullOrWhiteSpace(output), $"Đặt {Env}=<thư mục> để tạo ảnh màn hình.");
        Directory.CreateDirectory(output!);

        ExceptionDispatchInfo? error = null;
        var t = new Thread(() =>
        {
            try
            {
                Render(output!);
            }
            catch (Exception ex)
            {
                error = ExceptionDispatchInfo.Capture(ex);
            }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join();
        error?.Throw();
    }

    private static void Render(string output)
    {
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
        // Không đặt cờ này thì app thật sẽ tự khởi động (mở CSDL của người dùng, quét máy) ngay khi dispatcher chạy.
        var app = new SlApp { ResourcesOnly = true };
        app.InitializeComponent();

        var root = Path.Combine(Path.GetTempPath(), "sl-demo-" + Guid.NewGuid().ToString("N"));
        var paths = new AppPaths(root);
        paths.EnsureCreated();
        try
        {
            var db = new SqliteDatabase(paths.DatabaseFile);
            Task.Run(() => db.InitializeAsync()).GetAwaiter().GetResult();
            using var services = AppServices.Build(new AppInfo("1.0.0", paths, Catalog(), null), db, NullLoggerFactory.Instance);
            var main = services.GetRequiredService<MainViewModel>();
            var window = new SlMainWindow
            {
                DataContext = main,
                WindowStyle = WindowStyle.None,
                ResizeMode = ResizeMode.NoResize,
                WindowStartupLocation = WindowStartupLocation.Manual,
                Left = -20_000,
                Top = 0,
                Width = Width,
                Height = Height,
                ShowInTaskbar = false,
                ShowActivated = false,
            };
            window.Show();
            Fill(services.GetRequiredService<AppState>());
            Pump();

            Go(AppPage.Dashboard);
            // Thẻ RAM/CPU đo chính tiến trình đang chạy – ở đây là trình chạy test, không phải app → không đưa số vào ảnh.
            var dashboard = services.GetRequiredService<DashboardViewModel>();
            dashboard.Dispose();
            dashboard.SelfRam = dashboard.SelfCpu = "—";
            Save("dashboard.png");

            Go(AppPage.Processes);
            var processes = services.GetRequiredService<ProcessesViewModel>();
            processes.Selected = processes.Rows[0];
            Save("tien-trinh.png");

            Go(AppPage.Vulnerabilities);
            Save("lo-hong.png");

            Go(AppPage.Network);
            Save("cong-mang.png");
            window.Close();

            void Go(AppPage page)
            {
                main.SelectedPage = main.Pages.First(p => p.Page == page);
                Pump();
            }

            void Save(string name)
            {
                Pump();
                var content = (FrameworkElement)window.Content;
                var visual = new DrawingVisual();
                using (var dc = visual.RenderOpen())
                {
                    var rect = new Rect(0, 0, content.ActualWidth, content.ActualHeight);
                    dc.DrawRectangle(window.Background, null, rect);
                    dc.DrawRectangle(new VisualBrush(content) { Stretch = Stretch.None }, null, rect);
                }

                const double scale = 1.5;
                var bitmap = new RenderTargetBitmap((int)(content.ActualWidth * scale), (int)(content.ActualHeight * scale), 96 * scale, 96 * scale, PixelFormats.Pbgra32);
                bitmap.Render(visual);
                var encoder = new PngBitmapEncoder();
                encoder.Frames.Add(BitmapFrame.Create(bitmap));
                using var file = File.Create(Path.Combine(output, name));
                encoder.Save(file);
            }
        }
        finally
        {
            app.Shutdown();
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>Chạy hàng đợi dispatcher tới khi rảnh (binding, tác vụ async, dàn trang).</summary>
    private static void Pump()
    {
        for (var i = 0; i < 8; i++)
        {
            Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
            Thread.Sleep(40);
        }
    }

    // ───────────── Dữ liệu hư cấu ─────────────
    private static CatalogProduct Product(string id, string name, string vendor, string? packageId) => new()
    {
        Id = id,
        Name = name,
        DisplayNamePattern = "^" + name,
        Cpe = $"cpe:2.3:a:{vendor}:{id}:*:*:*:*:*:*:*:*",
        PackageIds = packageId is null ? null : new Dictionary<string, string> { ["winget"] = packageId },
        OfficialUrl = $"https://{vendor}.example/download",
        Verification = new CatalogVerification
        {
            Status = "verified",
            Cpe = new FieldVerification { Verified = true, Source = "demo" },
            Packages = new Dictionary<string, FieldVerification> { ["winget"] = new() { Verified = packageId is not null, Source = "demo" } },
            Url = new FieldVerification { Verified = true, Source = "demo" },
        },
    };

    private static readonly CatalogProduct Browser = Product("contoso-browser", "Contoso Browser", "contoso", "Contoso.Browser");
    private static readonly CatalogProduct Pdf = Product("fabrikam-pdf", "Fabrikam PDF Reader", "fabrikam", "Fabrikam.PDFReader");
    private static readonly CatalogProduct Zip = Product("northwind-zip", "Northwind Zip", "northwind", "Northwind.Zip");
    private static readonly CatalogProduct Remote = Product("tailspin-remote", "Tailspin Remote", "tailspin", null);

    private static ProductCatalog Catalog() => new()
    {
        SchemaVersion = 1,
        CatalogVersion = "2026.12 (dữ liệu mẫu)",
        ReleaseDate = new DateOnly(2026, 12, 16),
        Products = [Browser, Pdf, Zip, Remote],
    };

    private static SignatureInfo Signed(string org) => new(SignatureStatus.ValidEmbedded, $"CN={org}, O={org}", false, null);

    private static SignatureInfo Os => new(SignatureStatus.ValidCatalog, "CN=Microsoft Windows, O=Microsoft Corporation", true, null);

    private static SignatureInfo NoSignature => new(SignatureStatus.Unsigned, null, false, null);

    private static Finding Item(
        AutorunKind kind, string name, string path, SignatureInfo signature, int? pid = null, bool background = true,
        string? commandLine = null, string runAs = @"DEMO-PC\demo", string? displayName = null, string? mechanism = null)
    {
        var item = new AutorunItem
        {
            Kind = kind,
            Name = name,
            DisplayName = displayName,
            Mechanism = mechanism ?? (background ? "Tiến trình chạy ngầm" : "Tiến trình có cửa sổ"),
            ExecutablePath = path,
            CommandLineMasked = commandLine ?? $"\"{path}\"",
            RunAs = runAs,
            ProcessId = pid,
            ParentProcessId = pid is null ? null : 4120,
            StartTime = pid is null ? null : Now.AddMinutes(-95),
            State = kind is AutorunKind.Process or AutorunKind.Service ? "Running" : "Bật",
            IsBackground = background,
        };
        return new Finding(item, new FileIdentity(path, 1_482_752, Now.AddDays(-40), string.Concat(Enumerable.Repeat("5e9a71c4", 8))),
            signature, new RiskEngine(Profile).Assess(item, signature), false, null);
    }

    private static void Fill(AppState state)
    {
        const string system = @"NT AUTHORITY\SYSTEM";
        const string run = @"Registry Run (HKCU)";
        Finding[] findings =
        [
            Item(AutorunKind.Process, "svchost.exe", @"C:\Users\demo\AppData\Roaming\Updater\svchost.exe", NoSignature, 7312),
            Item(AutorunKind.StartupEntry, "QuickHelper", @"C:\Users\demo\AppData\Local\Temp\qh\helper.exe", NoSignature, mechanism: run),
            Item(AutorunKind.Process, "sync-tool.exe", @"C:\Tools\SyncTool\sync-tool.exe", NoSignature, 9044),
            Item(AutorunKind.ScheduledTask, "Fabrikam Update", @"C:\Program Files\Fabrikam\PDF\updater.exe", Signed("Fabrikam, Inc."), runAs: system, mechanism: "Tác vụ theo lịch"),
            Item(AutorunKind.Process, "browser.exe", @"C:\Program Files\Contoso\Browser\browser.exe", Signed("Contoso Ltd"), 5120, background: false),
            Item(AutorunKind.Process, "browser.exe", @"C:\Program Files\Contoso\Browser\browser.exe", Signed("Contoso Ltd"), 5188),
            Item(AutorunKind.Process, "browser.exe", @"C:\Program Files\Contoso\Browser\browser.exe", Signed("Contoso Ltd"), 5236),
            Item(AutorunKind.Process, "chat.exe", @"C:\Users\demo\AppData\Roaming\Wingtip\chat.exe", Signed("Wingtip Toys"), 6480, background: false),
            Item(AutorunKind.Service, "TailspinRemote", @"C:\Program Files\Tailspin\Remote\service.exe", Signed("Tailspin Toys"), 3364, runAs: system, displayName: "Tailspin Remote Service", mechanism: "Dịch vụ Windows"),
            Item(AutorunKind.Service, "NorthwindBackup", @"C:\Program Files\Northwind\Backup\agent.exe", Signed("Northwind Traders"), 2876, runAs: system, displayName: "Northwind Backup Agent", mechanism: "Dịch vụ Windows"),
            Item(AutorunKind.StartupEntry, "ContosoLauncher", @"C:\Program Files\Contoso\Browser\launcher.exe", Signed("Contoso Ltd"), mechanism: run),
            Item(AutorunKind.Process, "explorer.exe", @"C:\Windows\explorer.exe", Os, 4120, background: false),
            Item(AutorunKind.Process, "svchost.exe", @"C:\Windows\System32\svchost.exe", Os, 1188, runAs: system),
            Item(AutorunKind.Process, "svchost.exe", @"C:\Windows\System32\svchost.exe", Os, 1240, runAs: system),
            Item(AutorunKind.Process, "taskhostw.exe", @"C:\Windows\System32\taskhostw.exe", Os, 4704),
            Item(AutorunKind.Service, "Spooler", @"C:\Windows\System32\spoolsv.exe", Os, 2312, runAs: system, displayName: "Print Spooler", mechanism: "Dịch vụ Windows"),
        ];

        NetworkEndpoint Tcp(string local, int port, string? remote, int? remotePort, int pid)
        {
            var f = findings.First(x => x.Item.ProcessId == pid).Item;
            return new(NetProtocol.Tcp, false, local, port, remote, remotePort, remote is null ? "LISTENING" : "ESTABLISHED", pid, f.Name, f.ExecutablePath);
        }

        NetworkEndpoint[] endpoints =
        [
            Tcp("192.168.1.20", 50112, "203.0.113.45", 443, 7312),
            Tcp("0.0.0.0", 8384, null, null, 9044),
            Tcp("192.168.1.20", 50230, "198.51.100.17", 443, 5120),
            Tcp("192.168.1.20", 50231, "198.51.100.23", 443, 5188),
            Tcp("192.168.1.20", 50377, "198.51.100.88", 5222, 6480),
            Tcp("0.0.0.0", 7070, null, null, 3364),
            Tcp("0.0.0.0", 135, null, null, 1188),
            Tcp("127.0.0.1", 49670, null, null, 2876),
            Tcp("192.168.1.20", 50410, "192.168.1.5", 445, 2876),
        ];
        var network = NetworkRiskEvaluator.Evaluate(endpoints, findings.Where(f => f.Item.ProcessId is not null).ToDictionary(f => f.Item.ProcessId!.Value), Profile.IsReservedProcessId);

        HardeningCheckResult[] hardening =
        [
            new("WindowsUpdate", "Phiên bản Windows & Windows Update", HardeningStatus.Pass, "Lần cài bản cập nhật thành công gần nhất: 3 ngày trước.", "Tiếp tục bật Windows Update.", false, null),
            new("Defender", "Chống mã độc (Microsoft Defender / AV khác)", HardeningStatus.Pass, "Microsoft Defender: bật, bảo vệ thời gian thực: bật.", "Giữ định nghĩa virus luôn mới.", false, null),
            new("Firewall", "Windows Firewall (Domain / Private / Public)", HardeningStatus.Pass, "Domain: bật, Private: bật, Public: bật.", "Giữ tường lửa bật cho cả 3 profile.", false, null),
            new("Uac", "Kiểm soát tài khoản người dùng (UAC)", HardeningStatus.Pass, "Mặc định (thông báo khi ứng dụng thay đổi máy, làm mờ màn hình).", "Giữ UAC ở mức mặc định.", false, null),
            new("SmbV1", "Giao thức SMBv1", HardeningStatus.Fail, "SMBv1 client: driver mrxsmb10 có, Start=2.", "Tắt SMBv1 (giao thức cũ, bị WannaCry khai thác). Cần khởi động lại máy để có hiệu lực.", false, "DisableSmbV1", true),
            new("BitLocker", "Mã hóa ổ đĩa hệ thống (BitLocker)", HardeningStatus.Undetermined, "Không đủ quyền đọc trạng thái BitLocker.", "Kiểm tra trong Settings → Privacy & security → Device encryption.", false, null),
        ];

        SoftwareMatch Match(CatalogProduct p, string publisher, string version) =>
            new(new InstalledSoftware(p.Name, publisher, version, new DateOnly(2026, 3, 14), null, "HKLM 64-bit", false), p, MatchConfidence.Confirmed, null, null);

        CveMatch Cve(string id, CatalogProduct p, string version, double cvss, string severity, string fix, bool kev = false) =>
            new(id, p.Id, version, MatchConfidence.Confirmed, cvss, severity, kev, fix, "Dữ liệu mẫu.", Now);

        SoftwareMatch[] matches =
        [
            Match(Browser, "Contoso Ltd", "118.0.2"), Match(Pdf, "Fabrikam, Inc.", "11.4.0"),
            Match(Zip, "Northwind Traders", "24.05"), Match(Remote, "Tailspin Toys", "7.1.3"),
        ];
        CveMatch[] cves =
        [
            Cve("CVE-2099-10234", Browser, "118.0.2", 8.8, "HIGH", "118.0.9", kev: true),
            Cve("CVE-2099-20417", Pdf, "11.4.0", 7.8, "HIGH", "11.4.2"),
            Cve("CVE-2099-31802", Zip, "24.05", 5.5, "MEDIUM", "24.07"),
            Cve("CVE-2099-40056", Remote, "7.1.3", 4.3, "MEDIUM", "7.2.0"),
        ];

        state.FeedStatus = new Dictionary<DataSourceKind, FeedSyncStatus?>
        {
            [DataSourceKind.CisaKev] = new(DataSourceKind.CisaKev, true, Now, Now, null, false),
            [DataSourceKind.Nvd] = new(DataSourceKind.Nvd, true, Now, Now, null, false),
        };
        state.LastScan = new ScanResult
        {
            Mode = ScanMode.Quick,
            StartedUtc = Now,
            CompletedUtc = Now.AddSeconds(5.4),
            Findings = findings,
            Software = matches.Select(m => m.Software).ToList(),
            Hardening = hardening,
            Network = network,
            Errors = [],
            SignatureCacheHits = 11,
            SignaturesVerified = 2,
        };
        state.SoftwareMatches = matches;
        state.Cves = cves;
        state.Score = SecurityScoreCalculator.Calculate(findings, cves, hardening);
        state.StatusText = "Dữ liệu mẫu để minh họa – không phải kết quả quét máy thật.";
        state.RaiseResultsChanged();
    }
}
