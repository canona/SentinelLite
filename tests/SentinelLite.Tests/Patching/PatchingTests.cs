using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Catalog;
using SentinelLite.Core.Model;
using SentinelLite.Core.Patching;
using SentinelLite.Core.Vulnerabilities;
using SentinelLite.Infrastructure.Windows.Patching;
using SentinelLite.Tests.Core;

namespace SentinelLite.Tests.Patching;

/// <summary>Bộ chạy tiến trình giả: KHÔNG bao giờ gọi winget thật.</summary>
internal sealed class FakeRunner(Func<string, IReadOnlyList<string>, ProcessRunResult> respond) : IProcessRunner
{
    public List<(string File, IReadOnlyList<string> Args)> Calls { get; } = [];
    public Action? OnRun { get; init; }

    public Task<ProcessRunResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, IProgress<string>? output, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Calls.Add((fileName, arguments));
        OnRun?.Invoke();
        return Task.FromResult(respond(fileName, arguments));
    }
}

internal sealed class MutableInventory(params InstalledSoftware[] items) : ISoftwareInventoryProvider
{
    public List<InstalledSoftware> Items { get; } = [.. items];

    public Task<IReadOnlyList<InstalledSoftware>> GetInstalledSoftwareAsync(CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<InstalledSoftware>>(Items.ToList());
}

public sealed class WingetUpdaterTests
{
    [Fact]
    public void Arguments_pin_source_exact_id_and_are_not_shell_strings()
    {
        var args = WingetPackageUpdater.BuildArguments("7zip.7zip");
        Assert.Equal(["upgrade", "--id", "7zip.7zip", "--exact", "--source", "winget", "--silent",
            "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity"], args);
    }

    [Theory]
    [InlineData("7zip.7zip", true)]
    [InlineData("Notepad++.Notepad++", true)]
    [InlineData("Python.Python.3.12", true)]
    [InlineData("--force", false)]
    [InlineData("a b", false)]
    [InlineData("x;calc", false)]
    [InlineData("x\"y", false)]
    [InlineData("", false)]
    public void Package_id_format(string id, bool ok) => Assert.Equal(ok, WingetPackageUpdater.PackageIdRegex().IsMatch(id));

    [Fact]
    public async Task Invalid_id_is_refused_without_running()
    {
        var runner = new FakeRunner((_, _) => new ProcessRunResult(0, "", false));
        var o = await new WingetPackageUpdater(runner, "winget.exe").UpgradeAsync("--override evil", null, TestContext.Current.CancellationToken);
        Assert.Equal(PatchResult.Refused, o.Result);
        Assert.Empty(runner.Calls);
    }

    [Theory]
    [InlineData(0, PatchResult.Succeeded)]
    [InlineData(unchecked((int)0x8A15002B), PatchResult.AlreadyLatest)]
    [InlineData(unchecked((int)0x8A150101), PatchResult.AppRunning)]
    [InlineData(unchecked((int)0x8A150111), PatchResult.AppRunning)]
    [InlineData(unchecked((int)0x8A150109), PatchResult.RestartRequired)]
    [InlineData(3010, PatchResult.RestartRequired)]
    [InlineData(unchecked((int)0x8A15010C), PatchResult.Cancelled)]
    [InlineData(unchecked((int)0x8A150014), PatchResult.Failed)]
    [InlineData(1603, PatchResult.Failed)]
    public void Exit_codes(int code, PatchResult expected)
    {
        var o = WingetPackageUpdater.Interpret(new ProcessRunResult(code, "log", false));
        Assert.Equal(expected, o.Result);
        Assert.Equal(code, o.ExitCode);
    }

    [Fact]
    public void Timeout_is_failure() => Assert.Equal(PatchResult.Failed, WingetPackageUpdater.Interpret(new ProcessRunResult(-1, "", true)).Result);

    [Theory]
    [InlineData("  ██████████▒▒▒▒  45%", "45%")]
    [InlineData("   \\ ", "")]
    [InlineData("\u001b[0mFound 7-Zip [7zip.7zip]", "[0mFound 7-Zip [7zip.7zip]")]
    [InlineData("old\rSuccessfully installed", "Successfully installed")]
    public void Cleans_progress_output(string raw, string expected) => Assert.Equal(expected, WingetPackageUpdater.CleanLine(raw));
}

public sealed class PatchCoordinatorTests
{
    private static readonly ProductCatalog Catalog =
        ProductCatalogLoader.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "catalog", "product-catalog.json")));

    private static readonly FixedClock Clock = new(new DateTimeOffset(2026, 12, 16, 8, 0, 0, TimeSpan.Zero));

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static InstalledSoftware Zip(string v, string publisher = "Igor Pavlov") => new($"7-Zip {v} (x64)", publisher, v, null, null, "t", false);

    [Fact]
    public async Task Confirmed_product_is_patched_with_catalog_id_and_version_is_verified()
    {
        var inv = new MutableInventory(Zip("23.01"));
        var runner = new FakeRunner((_, _) => new ProcessRunResult(0, "Successfully installed", false)) { OnRun = () => inv.Items[0] = Zip("24.09") };
        var matcher = new SoftwareMatcher(Catalog);
        var target = matcher.Match(Zip("23.01"))!;
        var coord = new PatchCoordinator(new WingetPackageUpdater(runner, "winget.exe"), inv, matcher, Clock);

        Assert.True(coord.CanPatch(target));
        var r = await coord.PatchAsync(target, null, Ct);
        Assert.Equal(PatchResult.Succeeded, r.Outcome.Result);
        Assert.Equal("24.09", r.VerifiedVersion);
        Assert.Equal("23.01", r.FromVersion);
        Assert.Equal(Catalog.Products.Single(p => p.Id == "7zip").PackageIds!["winget"], runner.Calls.Single().Args[2]);
    }

    [Fact]
    public async Task Success_without_version_increase_is_not_verified()
    {
        var inv = new MutableInventory(Zip("23.01"));
        var runner = new FakeRunner((_, _) => new ProcessRunResult(0, "", false));
        var matcher = new SoftwareMatcher(Catalog);
        var coord = new PatchCoordinator(new WingetPackageUpdater(runner, "winget.exe"), inv, matcher, Clock);
        var r = await coord.PatchAsync(matcher.Match(Zip("23.01"))!, null, Ct);
        Assert.Equal(PatchResult.NotVerified, r.Outcome.Result);
    }

    [Fact]
    public async Task Probable_match_is_refused_without_running()
    {
        var runner = new FakeRunner((_, _) => new ProcessRunResult(0, "", false));
        var matcher = new SoftwareMatcher(Catalog);
        var target = matcher.Match(Zip("23.01", "Unknown Publisher"))!;
        Assert.Equal(MatchConfidence.Probable, target.Confidence);
        var coord = new PatchCoordinator(new WingetPackageUpdater(runner, "winget.exe"), new MutableInventory(), matcher, Clock);
        Assert.False(coord.CanPatch(target));
        var r = await coord.PatchAsync(target, null, Ct);
        Assert.Equal(PatchResult.Refused, r.Outcome.Result);
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public async Task Patch_all_runs_sequentially_and_continues_after_failure()
    {
        var order = new List<string>();
        var runner = new FakeRunner((_, a) =>
        {
            order.Add(a[2]);
            return new ProcessRunResult(a[2] == "7zip.7zip" ? 1603 : unchecked((int)0x8A15002B), "", false);
        });
        var matcher = new SoftwareMatcher(Catalog);
        var targets = matcher.Match(
        [
            Zip("23.01"),
            new InstalledSoftware("VLC media player", "VideoLAN", "3.0.18", null, null, "t", false),
        ]);
        var coord = new PatchCoordinator(new WingetPackageUpdater(runner, "winget.exe"), new MutableInventory(), matcher, Clock);
        var reports = await coord.PatchAllAsync(targets, null, Ct);
        Assert.Equal(2, reports.Count);
        Assert.Equal(PatchResult.Failed, reports[0].Outcome.Result);
        Assert.Equal(PatchResult.AlreadyLatest, reports[1].Outcome.Result);
        Assert.Equal(2, order.Count);
    }

    [Fact]
    public async Task Cancelled_batch_does_not_run()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var runner = new FakeRunner((_, _) => new ProcessRunResult(0, "", false));
        var matcher = new SoftwareMatcher(Catalog);
        var coord = new PatchCoordinator(new WingetPackageUpdater(runner, "winget.exe"), new MutableInventory(), matcher, Clock);
        var reports = await coord.PatchAllAsync(matcher.Match([Zip("23.01")]), null, cts.Token);
        Assert.Equal(PatchResult.Cancelled, Assert.Single(reports).Outcome.Result);
        Assert.Empty(runner.Calls);
    }
}
