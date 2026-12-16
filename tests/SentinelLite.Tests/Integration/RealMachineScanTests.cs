using System.Diagnostics;
using Microsoft.Data.Sqlite;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Risk;
using SentinelLite.Core.Scanning;
using SentinelLite.Data;
using SentinelLite.Infrastructure.Windows.Autoruns;
using SentinelLite.Infrastructure.Windows.Hardening;
using SentinelLite.Infrastructure.Windows.Inventory;
using SentinelLite.Infrastructure.Windows.Network;
using SentinelLite.Infrastructure.Windows.Platform;
using SentinelLite.Infrastructure.Windows.Signatures;

namespace SentinelLite.Tests.Integration;

/// <summary>
/// Test tích hợp trên máy thật – CHỈ ĐỌC, không thay đổi hệ thống. Chạy khi đặt SENTINELLITE_INTEGRATION=1.
/// </summary>
public sealed class RealMachineScanTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "SentinelLiteIntegration", Guid.NewGuid().ToString("N"));

    public static bool Enabled => Environment.GetEnvironmentVariable("SENTINELLITE_INTEGRATION") == "1";

    public RealMachineScanTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(_dir, true);
        }
        catch (IOException)
        {
        }
    }

    [Fact]
    public async Task Quick_scan_cold_then_warm_on_real_machine()
    {
        Assert.SkipUnless(Enabled, "Đặt SENTINELLITE_INTEGRATION=1 để chạy.");
        var ct = TestContext.Current.CancellationToken;
        var db = new SqliteDatabase(Path.Combine(_dir, "it.db"));
        await db.InitializeAsync(cancellationToken: ct);
        var clock = new SystemClock();
        var profile = WindowsSecurityProfile.ForCurrentMachine();
        var orchestrator = new ScanOrchestrator(
            [new ProcessAutorunProvider(), new ServiceAutorunProvider(), new ScheduledTaskAutorunProvider(), new RegistryRunAutorunProvider(), new StartupFolderAutorunProvider()],
            new WindowsFileIdentityProvider(profile),
            new AuthenticodeVerifier(),
            new SqliteSignatureCache(db, clock),
            new RiskEngine(profile),
            new SqliteWhitelistStore(db),
            new UninstallInventoryProvider(),
            new WindowsHardeningProvider(),
            new IpHelperNetworkProvider(),
            clock);

        var sw = Stopwatch.StartNew();
        var cold = await orchestrator.RunAsync(ScanMode.Quick, null, ct);
        var coldMs = sw.ElapsedMilliseconds;
        sw.Restart();
        var warm = await orchestrator.RunAsync(ScanMode.Quick, null, ct);
        var warmMs = sw.ElapsedMilliseconds;

        var o = new Out();
        o.WriteLine($"Cold: {coldMs} ms (verified {cold.SignaturesVerified}, cache {cold.SignatureCacheHits}); Warm: {warmMs} ms (verified {warm.SignaturesVerified}, cache {warm.SignatureCacheHits})");
        foreach (var g in warm.Findings.GroupBy(f => f.Item.Kind))
        {
            o.WriteLine($"{g.Key}: {g.Count()} (inaccessible {g.Count(f => f.Signature.NotAccessible)}) – " +
                        string.Join(", ", g.GroupBy(f => f.Signature.Status).Select(x => $"{x.Key}={x.Count()}")));
        }

        foreach (var f in warm.Findings.Where(f => f.Risk.Score >= 30).OrderByDescending(f => f.Risk.Score).Take(15))
        {
            o.WriteLine($"  [{f.Risk.Level} {f.Risk.Score}] {f.Item.Kind} {f.Item.Name} | {f.Item.EffectiveBinaryPath} | {string.Join(" / ", f.Risk.Reasons.Select(r => r.Code))}");
        }

        foreach (var f in warm.Findings.Where(f => f.Item.Kind != AutorunKind.Process && f.Signature.Status is SignatureStatus.Unsigned or SignatureStatus.Unknown))
        {
            o.WriteLine($"  SIG {f.Signature.Status} {f.Item.Kind} {f.Item.Name} | {f.Item.EffectiveBinaryPath} | {f.Signature.Detail} | note={f.Item.AccessNote}");
        }

        foreach (var n in warm.Network.Where(n => n.Flags.Count > 0))
        {
            o.WriteLine($"  NET {n.Endpoint.Protocol} {n.Endpoint.LocalAddress}:{n.Endpoint.LocalPort} -> {n.Endpoint.RemoteAddress}:{n.Endpoint.RemotePort} {n.Endpoint.State} pid={n.Endpoint.ProcessId} {n.Endpoint.ProcessName} | {string.Join("; ", n.Flags.Select(x => x.Code))}");
        }

        o.WriteLine($"Software: {warm.Software.Count} (non-system {warm.Software.Count(s => !s.IsSystemComponent)})");
        foreach (var h in warm.Hardening)
        {
            o.WriteLine($"  HARDEN {h.Code}: {h.Status} | {h.Evidence} | fix={h.FixCode} policy={h.ManagedByPolicy}");
        }

        o.WriteLine($"Network: {warm.Network.Count} endpoints, flagged {warm.Network.Count(n => n.Flags.Count > 0)}");
        foreach (var e in warm.Errors)
        {
            o.WriteLine($"  ERROR {e.Source}: {e.Message}");
        }

        o.Flush();
        Assert.Empty(warm.Errors);
        Assert.Contains(warm.Findings, f => f.Item.Kind == AutorunKind.Process);
        Assert.Contains(warm.Findings, f => f.Item.Kind == AutorunKind.Service);
        Assert.Contains(warm.Findings, f => f.Item.Kind == AutorunKind.ScheduledTask);
        Assert.Equal(8, warm.Hardening.Count);
        Assert.True(warm.SignatureCacheHits >= cold.SignaturesVerified * 0.9, "Lần quét thứ hai phải dùng cache.");
        // Không có file nào bị gộp lỗi thành Unsigned: mọi Unsigned phải có file tồn tại.
        Assert.All(warm.Findings.Where(f => f.Signature.Status == SignatureStatus.Unsigned), f => Assert.NotNull(f.File));
    }

    private sealed class Out
    {
        private readonly System.Text.StringBuilder _sb = new();

        public void WriteLine(string s)
        {
            _sb.AppendLine(s);
            TestContext.Current.TestOutputHelper?.WriteLine(s);
        }

        public void Flush()
        {
            if (Environment.GetEnvironmentVariable("SENTINELLITE_IT_OUT") is { Length: > 0 } path)
            {
                File.WriteAllText(path, _sb.ToString());
            }
        }
    }
}
