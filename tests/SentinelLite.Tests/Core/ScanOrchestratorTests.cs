using SentinelLite.Core.Model;
using SentinelLite.Core.Risk;
using SentinelLite.Core.Scanning;
using SentinelLite.Core.Whitelisting;

namespace SentinelLite.Tests.Core;

public sealed class ScanOrchestratorTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 16, 8, 0, 0, TimeSpan.Zero);

    private sealed class Rig
    {
        public FakeFiles Files { get; } = new();
        public FakeVerifier Verifier { get; } = new();
        public MemoryCache Cache { get; } = new();
        public MemoryWhitelist Whitelist { get; } = new();
        public List<FakeAutorunProvider> Providers { get; } = [];
        public bool HardeningThrows { get; set; }
        public ScanOptions Options { get; set; } = new();
        public NetworkEndpoint[] Endpoints { get; set; } = [];

        public ScanOrchestrator Build() => new(
            Providers, Files, Verifier, Cache, new RiskEngine(FakeProfile.Instance), Whitelist,
            new FakeInventory(), new FakeHardening { Throw = HardeningThrows }, new FakeNetwork(Endpoints), new FixedClock(Now), Options);
    }

    private static AutorunItem Proc(string path, int pid = 100) => new() { Kind = AutorunKind.Process, Name = Path.GetFileName(path), ExecutablePath = path, ProcessId = pid };

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Same_file_is_verified_once_even_if_used_by_many_items()
    {
        var rig = new Rig();
        rig.Files.Add("/opt/a", "H1");
        rig.Providers.Add(new FakeAutorunProvider("p", Proc("/opt/a", 1), Proc("/opt/a", 2), Proc("/OPT/A", 3)));

        var result = await rig.Build().RunAsync(ScanMode.Quick, null, Ct);

        Assert.Equal(3, result.Findings.Count);
        Assert.Equal(1, rig.Verifier.Calls.Values.Sum());
        Assert.Equal(1, result.SignaturesVerified);
    }

    [Fact]
    public async Task Quick_scan_uses_cache_by_stat_without_rehash_deep_scan_rehashes_and_reverifies()
    {
        var rig = new Rig();
        rig.Files.Add("/opt/a", "H1");
        rig.Verifier.Results["/opt/a"] = new SignatureInfo(SignatureStatus.ValidEmbedded, "CN=V", false, null);
        rig.Providers.Add(new FakeAutorunProvider("p", Proc("/opt/a")));
        var orch = rig.Build();

        var cold = await orch.RunAsync(ScanMode.Quick, null, Ct);
        Assert.Equal(0, cold.SignatureCacheHits);
        Assert.Equal(1, rig.Files.HashCalls);

        var warm = await orch.RunAsync(ScanMode.Quick, null, Ct);
        Assert.Equal(1, warm.SignatureCacheHits);
        Assert.Equal(1, rig.Files.HashCalls); // không băm lại
        Assert.Equal(1, rig.Verifier.Calls["/opt/a"]);
        Assert.Equal(SignatureStatus.ValidEmbedded, warm.Findings[0].Signature.Status);

        var deep = await orch.RunAsync(ScanMode.Deep, null, Ct);
        Assert.Equal(0, deep.SignatureCacheHits);
        Assert.Equal(2, rig.Files.HashCalls);
        Assert.Equal(2, rig.Verifier.Calls["/opt/a"]);
    }

    [Fact]
    public async Task Unknown_results_are_not_cached()
    {
        var rig = new Rig();
        rig.Files.Add("/opt/a", "H1");
        rig.Verifier.Results["/opt/a"] = SignatureInfo.Error("WinVerifyTrust lỗi");
        rig.Providers.Add(new FakeAutorunProvider("p", Proc("/opt/a")));
        var orch = rig.Build();

        await orch.RunAsync(ScanMode.Quick, null, Ct);
        await orch.RunAsync(ScanMode.Quick, null, Ct);

        Assert.Empty(rig.Cache.Entries);
        Assert.Equal(2, rig.Verifier.Calls["/opt/a"]);
    }

    [Fact]
    public async Task Signature_timeout_becomes_unknown_not_unsigned()
    {
        var rig = new Rig { Options = new ScanOptions { SignatureTimeout = TimeSpan.FromMilliseconds(50) } };
        rig.Files.Add("/opt/a", "H1");
        rig.Verifier.Delay = TimeSpan.FromSeconds(10);
        rig.Providers.Add(new FakeAutorunProvider("p", Proc("/opt/a")));

        var result = await rig.Build().RunAsync(ScanMode.Quick, null, Ct);

        var f = Assert.Single(result.Findings);
        Assert.Equal(SignatureStatus.Unknown, f.Signature.Status);
        Assert.Contains("Quá thời gian", f.Signature.Detail, StringComparison.Ordinal);
        Assert.Empty(rig.Cache.Entries);
    }

    [Fact]
    public async Task Missing_and_inaccessible_files()
    {
        var rig = new Rig();
        rig.Files.Stats["/opt/denied"] = new(SentinelLite.Core.Abstractions.FileAccessOutcome.AccessDenied, null, null);
        rig.Providers.Add(new FakeAutorunProvider("p", Proc("/opt/missing", 1), Proc("/opt/denied", 2)));

        var result = await rig.Build().RunAsync(ScanMode.Quick, null, Ct);

        var missing = result.Findings.Single(f => f.Item.ProcessId == 1);
        Assert.Equal(SignatureStatus.Unknown, missing.Signature.Status);
        Assert.False(missing.Signature.NotAccessible);
        var denied = result.Findings.Single(f => f.Item.ProcessId == 2);
        Assert.True(denied.Signature.NotAccessible);
        Assert.Equal(0, denied.Risk.Score); // thiếu quyền không phải rủi ro
        Assert.Empty(rig.Verifier.Calls);
    }

    [Fact]
    public async Task Failing_source_is_reported_and_others_continue()
    {
        var rig = new Rig { HardeningThrows = true };
        rig.Files.Add("/opt/a", "H1");
        rig.Providers.Add(new FakeAutorunProvider("ok", Proc("/opt/a")));
        rig.Providers.Add(new FakeAutorunProvider("hỏng") { Behavior = () => throw new InvalidOperationException("x") });

        var result = await rig.Build().RunAsync(ScanMode.Quick, null, Ct);

        Assert.Single(result.Findings);
        Assert.Single(result.Software);
        Assert.Empty(result.Hardening);
        Assert.Equal(["Cấu hình bảo mật", "hỏng"], result.Errors.Select(e => e.Source).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Whitelist_applies_and_hash_change_invalidates()
    {
        var rig = new Rig();
        rig.Files.Add("/opt/a", "H1");
        rig.Providers.Add(new FakeAutorunProvider("p", Proc("/opt/a")));
        rig.Whitelist.Entries.Add(new WhitelistEntry(1, "/opt/a", "H1", string.Empty, "ok", Now, null));
        var orch = rig.Build();

        Assert.True((await orch.RunAsync(ScanMode.Deep, null, Ct)).Findings[0].IsWhitelisted);

        rig.Files.Add("/opt/a", "H2", size: 200);
        var after = await orch.RunAsync(ScanMode.Deep, null, Ct);
        Assert.False(after.Findings[0].IsWhitelisted);
        Assert.NotNull(after.Findings[0].WhitelistNote);
    }

    [Fact]
    public async Task Cancellation_propagates()
    {
        var rig = new Rig();
        rig.Files.Add("/opt/a", "H1");
        rig.Verifier.Delay = TimeSpan.FromSeconds(30);
        rig.Options = new ScanOptions { SignatureTimeout = TimeSpan.FromMinutes(1) };
        rig.Providers.Add(new FakeAutorunProvider("p", Proc("/opt/a")));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => rig.Build().RunAsync(ScanMode.Quick, null, cts.Token));
    }

    [Fact]
    public async Task Network_flags_use_process_findings()
    {
        var rig = new Rig
        {
            Endpoints = [new NetworkEndpoint(NetProtocol.Tcp, false, "10.0.0.2", 50000, "8.8.8.8", 443, "ESTABLISHED", 100, "a", "/opt/a")],
        };
        rig.Files.Add("/opt/a", "H1");
        rig.Providers.Add(new FakeAutorunProvider("p", Proc("/opt/a", 100)));

        var result = await rig.Build().RunAsync(ScanMode.Quick, null, Ct);

        var n = Assert.Single(result.Network);
        Assert.Equal("NET_RISKY_OUTBOUND", Assert.Single(n.Flags).Code);
    }

    [Fact]
    public async Task Progress_reaches_100()
    {
        var rig = new Rig();
        rig.Providers.Add(new FakeAutorunProvider("p"));
        var reports = new List<double?>();
        await rig.Build().RunAsync(ScanMode.Quick, new SyncProgress(p => reports.Add(p.Percent)), Ct);
        Assert.Equal(100, reports[^1]);
    }

    private sealed class SyncProgress(Action<SentinelLite.Core.Abstractions.ScanProgress> a) : IProgress<SentinelLite.Core.Abstractions.ScanProgress>
    {
        public void Report(SentinelLite.Core.Abstractions.ScanProgress value) => a(value);
    }
}
