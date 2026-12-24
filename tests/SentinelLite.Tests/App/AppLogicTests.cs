using SlApp = SentinelLite.App.App;
using SentinelLite.App.Services;
using SentinelLite.App.Ui;
using SentinelLite.App.ViewModels;
using SentinelLite.Core.Model;
using SentinelLite.Core.Scoring;
using SentinelLite.Data;
using SentinelLite.Infrastructure.Windows.Platform;
using static SentinelLite.Tests.AppLayer.AppTestData;

namespace SentinelLite.Tests.AppLayer;

public sealed class DisplayTests
{
    [Fact]
    public void Signature_error_is_unknown_never_unsigned_and_access_denied_is_not_risk()
    {
        Assert.Equal("Không đủ quyền đọc", Display.Signature(SignatureInfo.Inaccessible("denied")));
        Assert.Equal("Không xác định", Display.Signature(SignatureInfo.Error("timeout")));
        Assert.Equal("Chưa ký", Display.Signature(Unsigned));
        Assert.Equal("Hợp lệ (Contoso Ltd)", Display.Signature(Valid()));
    }

    [Theory]
    [InlineData("CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond", "Microsoft Corporation")]
    [InlineData("CN=Foo", "Foo")]
    [InlineData("O=\"Acme, Inc.\", C=US", "Acme, Inc.")]
    [InlineData(null, "?")]
    public void ShortSigner(string? subject, string expected) => Assert.Equal(expected, Display.ShortSigner(subject));

    [Fact]
    public void Endpoint_brackets_ipv6()
    {
        Assert.Equal("[::1]:443", Display.Endpoint("::1", 443, ipv6: true));
        Assert.Equal("10.0.0.1:80", Display.Endpoint("10.0.0.1", 80, ipv6: false));
    }
}

public sealed class BrowserAndSettingsTests
{
    [Theory]
    [InlineData("https://nvd.nist.gov/vuln/detail/CVE-2024-1", true)]
    [InlineData("http://example.com", false)]
    [InlineData("file:///C:/Windows/System32/calc.exe", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("https://user:pass@example.com/", false)]
    [InlineData("calc.exe", false)]
    [InlineData(null, false)]
    public void Only_plain_https_urls_are_opened(string? url, bool expected) => Assert.Equal(expected, Browser.IsSafeHttps(url));

    [Fact]
    public void Feed_url_validation()
    {
        Assert.Null(SettingsViewModel.ValidateFeedUrl("  ", out var n0));
        Assert.Null(n0);
        Assert.NotNull(SettingsViewModel.ValidateFeedUrl("http://feed.example/rss", out _));
        Assert.NotNull(SettingsViewModel.ValidateFeedUrl("https://a:b@feed.example/rss", out _));
        Assert.Null(SettingsViewModel.ValidateFeedUrl(" https://feed.example/rss ", out var n1));
        Assert.Equal("https://feed.example/rss", n1);
    }

    [Theory]
    [InlineData(22631, "Client", true, SupportLevel.Supported)]
    [InlineData(19045, "Client", true, SupportLevel.Supported)]
    [InlineData(19044, "Client", true, SupportLevel.Untested)]
    [InlineData(20348, "Server", true, SupportLevel.Unsupported)]
    [InlineData(22631, "Client", false, SupportLevel.Unsupported)]
    public void Windows_support_check(int build, string type, bool x64, SupportLevel expected) =>
        Assert.Equal(expected, WindowsSupportCheck.Evaluate(build, type, x64).Level);

    [Fact]
    public void Catalog_older_than_90_days_warns()
    {
        var info = Info();
        Assert.Null(SlApp.CatalogWarning(info, new DateTimeOffset(2027, 2, 1, 0, 0, 0, TimeSpan.Zero)));
        Assert.Contains("90 ngày", SlApp.CatalogWarning(info, new DateTimeOffset(2027, 4, 1, 0, 0, 0, TimeSpan.Zero)), StringComparison.Ordinal);
        Assert.Contains("Không nạp được", SlApp.CatalogWarning(info with { CatalogError = "hỏng" }, T0), StringComparison.Ordinal);
    }

    [Fact]
    public void Startup_notice_reports_db_recovery()
    {
        var ok = new SupportVerdict(SupportLevel.Supported, string.Empty);
        Assert.Null(SlApp.StartupNotice(new DatabaseInitResult(1, false, null), ok));
        var notice = SlApp.StartupNotice(new DatabaseInitResult(1, true, @"C:\x\sentinellite.db.bak-20261216101010"), ok);
        Assert.Contains("sentinellite.db.bak-20261216101010", notice, StringComparison.Ordinal);
    }
}

public sealed class AutoSyncTests
{
    private static FeedSyncStatus S(DataSourceKind k, DateTimeOffset? ok, DateTimeOffset? attempt) => new(k, true, ok, attempt, null, false);

    [Fact]
    public void Due_when_never_synced_and_never_attempted() => Assert.True(IntelCoordinator.IsAutoSyncDue(null, null, T0));

    [Fact]
    public void Not_due_when_both_fresh() =>
        Assert.False(IntelCoordinator.IsAutoSyncDue(S(DataSourceKind.CisaKev, T0, T0), S(DataSourceKind.Nvd, T0, T0), T0.AddHours(11)));

    [Fact]
    public void Failing_source_is_retried_at_most_hourly()
    {
        var kev = S(DataSourceKind.CisaKev, null, T0);
        var nvd = S(DataSourceKind.Nvd, T0, T0);
        Assert.False(IntelCoordinator.IsAutoSyncDue(kev, nvd, T0.AddMinutes(30)));
        Assert.True(IntelCoordinator.IsAutoSyncDue(kev, nvd, T0.AddMinutes(61)));
    }

    [Fact]
    public void Stale_by_older_source()
    {
        var kev = S(DataSourceKind.CisaKev, T0.AddHours(-13), T0.AddHours(-13));
        var nvd = S(DataSourceKind.Nvd, T0, T0.AddHours(-13));
        Assert.True(IntelCoordinator.IsAutoSyncDue(kev, nvd, T0.AddHours(2)));
    }
}

public sealed class ProcessRowTests
{
    [Fact]
    public void Processes_with_same_file_are_grouped_services_are_not()
    {
        var rows = ProcessRow.Build(
        [
            F(AutorunKind.Process, "chrome.exe", @"C:\App\chrome.exe", 5, pid: 10),
            F(AutorunKind.Process, "chrome.exe", @"C:\APP\CHROME.EXE", 35, pid: 11),
            F(AutorunKind.Process, "chrome.exe", @"C:\App\chrome.exe", 5, pid: 12),
            F(AutorunKind.Service, "svcA", @"C:\svc.exe", 0),
            F(AutorunKind.Service, "svcB", @"C:\svc.exe", 0),
        ]);

        Assert.Equal(3, rows.Count);
        var chrome = Assert.Single(rows, r => r.Name == "chrome.exe");
        Assert.Equal(3, chrome.Instances.Count);
        Assert.Equal(11, chrome.Primary.Item.ProcessId);
        Assert.Equal(35, chrome.Score);
        Assert.Equal("10, 11, 12", chrome.PidText);
        Assert.Same(chrome, rows[0]);
    }

    [Fact]
    public void Filters_and_search()
    {
        var bg = F(AutorunKind.ScheduledTask, "Updater", @"C:\Users\u\AppData\upd.exe", 65, background: true);
        var wl = F(AutorunKind.Process, "tool.exe", @"C:\tool.exe", 0, pid: 77, whitelisted: true, sig: Valid("CN=Tool Signer"));
        var noAccess = F(AutorunKind.Process, "prot.exe", @"C:\p.exe", 0, pid: 5, sig: SignatureInfo.Inaccessible("denied"));
        var rows = ProcessRow.Build([bg, wl, noAccess]).ToDictionary(r => r.Item.Name);

        Assert.True(rows["Updater"].Matches(ProcessFilter.Background));
        Assert.True(rows["Updater"].Matches(ProcessFilter.HighRisk));
        Assert.True(rows["Updater"].Matches(ProcessFilter.Unverified));
        Assert.False(rows["prot.exe"].Matches(ProcessFilter.Unverified)); // không đủ quyền ≠ chưa xác minh
        Assert.True(rows["tool.exe"].Matches(ProcessFilter.Whitelisted));
        Assert.True(rows["tool.exe"].MatchesSearch("77"));
        Assert.False(rows["tool.exe"].MatchesSearch("7"));
        Assert.True(rows["tool.exe"].MatchesSearch("tool signer"));
        Assert.True(rows["Updater"].MatchesSearch("appdata"));
    }

    [Fact]
    public void ViewModel_reloads_counts_filters_and_shows_process_by_pid()
    {
        var state = new AppState();
        var vm = new ProcessesViewModel(state, null!);
        state.LastScan = Scan(
        [
            F(AutorunKind.Process, "a.exe", @"C:\a.exe", 95, pid: 100, background: true),
            F(AutorunKind.Process, "b.exe", @"C:\b.exe", 0, pid: 200, sig: Valid()),
            F(AutorunKind.Service, "svc", @"C:\s.exe", 40, background: true),
        ]);
        state.RaiseResultsChanged();

        Assert.Equal(3, vm.Rows.Count);
        Assert.Equal("Tất cả (3)", vm.AllLabel);
        Assert.Equal("Chạy ngầm (2)", vm.BackgroundLabel);
        Assert.Equal("Rủi ro cao (1)", vm.HighRiskLabel);

        vm.Filter = ProcessFilter.HighRisk;
        Assert.Equal("a.exe", Assert.Single(vm.Rows).Name);

        vm.ShowProcess(200);
        Assert.Equal(ProcessFilter.All, vm.Filter);
        Assert.Equal("b.exe", vm.Selected?.Name);
        Assert.True(vm.CanKill);
        Assert.False(vm.IsService);
        Assert.Contains(vm.Details, d => d.Label == "Chữ ký");
    }

    [Fact]
    public void Details_show_masked_command_line_and_unavailable_reason()
    {
        var f = F(AutorunKind.Process, "x.exe", @"C:\x.exe", 0, pid: 1, commandLine: "x.exe --password=***");
        var lines = ProcessesViewModel.BuildDetails(f);
        Assert.Contains(lines, l => l.Label == "Command-line" && l.Value == "x.exe --password=***");

        var g = F(AutorunKind.Process, "y.exe", @"C:\y.exe", 0, pid: 2) with
        {
            Item = new AutorunItem { Kind = AutorunKind.Process, Name = "y.exe", CommandLineUnavailableReason = "Không đủ quyền đọc" },
        };
        Assert.Contains(ProcessesViewModel.BuildDetails(g), l => l.Label == "Command-line" && l.Value.Contains("Không đủ quyền đọc", StringComparison.Ordinal));
    }
}

public sealed class NetworkRowTests
{
    [Fact]
    public void Close_only_for_tcp_ipv4_established()
    {
        Assert.True(new NetworkRow(Net(NetProtocol.Tcp, "10.0.0.2", 5000, "1.2.3.4", 443, "ESTABLISHED", 1)).CanClose);
        Assert.False(new NetworkRow(Net(NetProtocol.Tcp, "::1", 5000, "::2", 443, "ESTABLISHED", 1, v6: true)).CanClose);
        Assert.False(new NetworkRow(Net(NetProtocol.Tcp, "0.0.0.0", 80, null, null, "LISTENING", 1)).CanClose);
        Assert.False(new NetworkRow(Net(NetProtocol.Udp, "0.0.0.0", 53, null, null, "LISTENING", 1)).CanClose);
    }

    [Fact]
    public void Filters_and_port_search()
    {
        var est = new NetworkRow(Net(NetProtocol.Tcp, "10.0.0.2", 5000, "1.2.3.4", 443, "ESTABLISHED", 9, outbound: true));
        var udp = new NetworkRow(Net(NetProtocol.Udp, "0.0.0.0", 53, null, null, "LISTENING", 8));

        Assert.True(est.Matches(NetworkProtocolFilter.Tcp, NetworkStateFilter.Established, outboundOnly: true, "443"));
        Assert.True(est.Matches(NetworkProtocolFilter.All, NetworkStateFilter.All, false, "1.2.3"));
        Assert.False(est.Matches(NetworkProtocolFilter.Udp, NetworkStateFilter.All, false, null));
        Assert.False(udp.Matches(NetworkProtocolFilter.All, NetworkStateFilter.All, outboundOnly: true, null));
        Assert.True(udp.Matches(NetworkProtocolFilter.Udp, NetworkStateFilter.Listening, false, "53"));
        Assert.True(udp.Matches(NetworkProtocolFilter.All, NetworkStateFilter.All, false, "8"));
    }

    [Fact]
    public void Open_ports_are_distinct_listeners_excluding_loopback()
    {
        var n = NetworkRow.CountOpenPorts(
        [
            Net(NetProtocol.Tcp, "0.0.0.0", 445, null, null, "LISTENING", 4),
            Net(NetProtocol.Tcp, "::", 445, null, null, "LISTENING", 4, v6: true),
            Net(NetProtocol.Tcp, "127.0.0.1", 9000, null, null, "LISTENING", 5),
            Net(NetProtocol.Udp, "0.0.0.0", 445, null, null, "LISTENING", 6),
            Net(NetProtocol.Tcp, "10.0.0.2", 5000, "1.2.3.4", 443, "ESTABLISHED", 7),
        ]);
        Assert.Equal(2, n);
    }

    [Fact]
    public void ShowProcess_navigates_to_processes()
    {
        var state = new AppState();
        var processes = new ProcessesViewModel(state, null!);
        var nav = new Navigator();
        AppPage? went = null;
        nav.Requested += (_, p) => went = p;
        var vm = new NetworkViewModel(state, null!, processes, nav, null!);
        state.LastScan = Scan(
            [F(AutorunKind.Process, "app.exe", @"C:\Apps\app.exe", 0, pid: 9)],
            network: [Net(NetProtocol.Tcp, "10.0.0.2", 5000, "1.2.3.4", 443, "ESTABLISHED", 9, outbound: true)]);
        state.RaiseResultsChanged();

        vm.ShowProcessCommand.Execute(vm.Rows[0]);

        Assert.Equal(AppPage.Processes, went);
        Assert.Equal("app.exe", processes.Selected?.Name);
    }
}

public sealed class CveRowTests
{
    [Fact]
    public void Patch_only_confirmed_with_verified_package_otherwise_official_page()
    {
        var p = Product();
        var confirmed = new CveRow(Cve("CVE-1"), Match(p), "Contoso", "Contoso.App");
        Assert.True(confirmed.CanPatch);
        Assert.False(confirmed.ShowOfficialPage);

        var noPackage = new CveRow(Cve("CVE-2"), Match(Product(packageId: null)), "Contoso", null);
        Assert.False(noPackage.CanPatch);
        Assert.True(noPackage.ShowOfficialPage);

        var probable = new CveRow(Cve("CVE-3", c: MatchConfidence.Probable), Match(p), "Contoso", "Contoso.App");
        Assert.False(probable.CanPatch);

        var httpUrl = new CveRow(Cve("CVE-4"), Match(Product(packageId: null, url: "http://insecure.example")), "Contoso", null);
        Assert.Null(httpUrl.OfficialUrl);
        Assert.False(httpUrl.ShowOfficialPage);
    }

    [Fact]
    public void Urgent_targets_are_kev_or_cvss7_confirmed_patchable_deduplicated()
    {
        var p = Product();
        var m = Match(p);
        var rows = new[]
        {
            new CveRow(Cve("CVE-A", cvss: 5.0, kev: true), m, "C", "Contoso.App"),
            new CveRow(Cve("CVE-B", cvss: 9.8), m, "C", "Contoso.App"),
            new CveRow(Cve("CVE-C", cvss: 4.0), m, "C", "Contoso.App"),
            new CveRow(Cve("CVE-D", cvss: 9.8, c: MatchConfidence.Probable), m, "C", "Contoso.App"),
        };
        var targets = CveRow.UrgentTargets(rows);
        Assert.Single(targets);
        Assert.False(rows[2].IsUrgent);
        Assert.False(rows[3].IsUrgent);
    }

    [Fact]
    public void FindMatch_prefers_same_version()
    {
        var p = Product();
        var m1 = Match(p, "1.0.0");
        var m2 = Match(p, "2.0.0");
        Assert.Same(m2, CveRow.FindMatch(Cve("CVE-1", version: "2.0.0"), [m1, m2]));
        Assert.Same(m1, CveRow.FindMatch(Cve("CVE-1", version: "9.9"), [m1, m2]));
        Assert.Null(CveRow.FindMatch(Cve("CVE-1", product: "other"), [m1, m2]));
    }
}

public sealed class DashboardViewModelTests
{
    [Fact]
    public void Refresh_computes_cards_and_kev_alerts()
    {
        var state = new AppState();
        using var vm = new DashboardViewModel(state, null!, null!, null!, new Navigator(), Info());
        var findings = new[]
        {
            F(AutorunKind.Service, "bad", @"C:\Temp\bad.exe", 95, background: true),
            F(AutorunKind.ScheduledTask, "bad-task", @"C:\temp\BAD.exe", 70, background: true),
            F(AutorunKind.Process, "fg", @"C:\fg.exe", 95),
            F(AutorunKind.Service, "ok", @"C:\ok.exe", 95, background: true, whitelisted: true),
        };
        var cves = new[] { Cve("CVE-K", kev: true), Cve("CVE-N", cvss: 5), Cve("CVE-P", c: MatchConfidence.Probable) };
        state.LastScan = Scan(findings, network: [Net(NetProtocol.Tcp, "0.0.0.0", 3389, null, null, "LISTENING", 4)]);
        state.Cves = cves;
        state.Score = SecurityScoreCalculator.Calculate(findings, cves, []);
        state.RaiseResultsChanged();

        Assert.Equal(1, vm.HighRiskBackground); // cùng file, khác hoa thường; whitelist và tiến trình nền trước không tính
        Assert.Equal(2, vm.ConfirmedCves);
        Assert.Equal(1, vm.KevCount);
        Assert.Equal(1, vm.ProbableCves);
        Assert.Equal(1, vm.OpenPorts);
        var alert = Assert.Single(vm.KevAlerts);
        Assert.Equal("Contoso App", alert.Product);
        Assert.True(vm.HasKev);
        Assert.Equal(state.Score.Score, vm.ScoreValue);
        Assert.NotEmpty(vm.Deductions);
    }
}
