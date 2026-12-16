using Microsoft.Data.Sqlite;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Scanning;
using SentinelLite.Core.Whitelisting;
using SentinelLite.Data;
using SentinelLite.Tests.Core;

namespace SentinelLite.Tests.Data;

public sealed class RepositoriesTests : IAsyncLifetime
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 16, 8, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "SentinelLiteTests", Guid.NewGuid().ToString("N"));
    private readonly FixedClock _clock = new(T0);
    private SqliteDatabase _db = null!;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        _db = new SqliteDatabase(Path.Combine(_dir, "t.db"));
        await _db.InitializeAsync(cancellationToken: Ct);
    }

    public ValueTask DisposeAsync()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
        }

        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task Signature_cache_round_trip_by_stat_and_identity()
    {
        var cache = new SqliteSignatureCache(_db, _clock);
        var id = new FileIdentity(@"C:\A.EXE", 123, T0.AddDays(-3), "ABCD");
        var sig = new SignatureInfo(SignatureStatus.ValidCatalog, "CN=Microsoft Windows", true, "catalog x.cat");
        await cache.StoreAsync(id, sig, Ct);

        var byStat = await cache.TryGetByStatAsync(new FileStat(id.NormalizedPath, id.Size, id.LastWriteUtc), Ct);
        Assert.NotNull(byStat);
        Assert.Equal(id, byStat.Value.Identity);
        Assert.Equal(sig, byStat.Value.Signature);
        Assert.Equal(sig, await cache.TryGetAsync(id, Ct));

        // Đổi kích thước/thời gian/hash → không trúng cache.
        Assert.Null(await cache.TryGetByStatAsync(new FileStat(id.NormalizedPath, 124, id.LastWriteUtc), Ct));
        Assert.Null(await cache.TryGetByStatAsync(new FileStat(id.NormalizedPath, id.Size, id.LastWriteUtc.AddSeconds(1)), Ct));
        Assert.Null(await cache.TryGetAsync(id with { Sha256 = "FFFF" }, Ct));
    }

    [Fact]
    public async Task Signature_cache_never_stores_unknown_and_can_be_cleared()
    {
        var cache = new SqliteSignatureCache(_db, _clock);
        var id = new FileIdentity(@"C:\B.EXE", 1, T0, "01");
        await cache.StoreAsync(id, SignatureInfo.Error("lỗi tạm thời"), Ct);
        Assert.Null(await cache.TryGetAsync(id, Ct));

        await cache.StoreAsync(id, new SignatureInfo(SignatureStatus.Unsigned, null, false, null), Ct);
        await cache.StoreAsync(id, new SignatureInfo(SignatureStatus.Invalid, "CN=X", false, "bad digest"), Ct); // upsert
        Assert.Equal(SignatureStatus.Invalid, (await cache.TryGetAsync(id, Ct))!.Status);

        Assert.Equal(1, await cache.ClearAsync(Ct));
        Assert.Null(await cache.TryGetAsync(id, Ct));
    }

    [Fact]
    public async Task Whitelist_store_add_upsert_remove_and_match_after_reload()
    {
        var store = new SqliteWhitelistStore(_db);
        var id1 = await store.AddAsync(new WhitelistEntry(0, @"C:\A.EXE", "abcd", "CN=V", "đã kiểm tra", T0, null), Ct);
        var id2 = await store.AddAsync(new WhitelistEntry(0, @"C:\A.EXE", "ABCD", "CN=V", "lý do mới", T0, T0.AddDays(30)), Ct);
        Assert.Equal(id1, id2);

        var all = await store.GetAllAsync(Ct);
        var e = Assert.Single(all);
        Assert.Equal("lý do mới", e.Reason);
        Assert.Equal(T0.AddDays(30), e.ExpiresUtc);

        var file = new FileIdentity(@"C:\A.EXE", 1, T0, "abcd");
        Assert.Equal(WhitelistMatchKind.Match, WhitelistMatcher.Evaluate(all, file, "CN=V", T0).Kind);
        Assert.Equal(WhitelistMatchKind.FileChanged, WhitelistMatcher.Evaluate(all, file with { Sha256 = "eeee" }, "CN=V", T0).Kind);

        await store.RemoveAsync(id1, Ct);
        Assert.Empty(await store.GetAllAsync(Ct));
    }

    [Fact]
    public async Task Audit_log_masks_secrets_in_details()
    {
        var audit = new AuditLogRepository(_db);
        await audit.AddAsync(new AuditEntry(T0, "KillProcess", "evil.exe (PID 42)", "Success", 0, null, true, "cmd: evil.exe --password=hunter2"), Ct);

        var e = Assert.Single(await audit.RecentAsync(10, Ct));
        Assert.Equal("KillProcess", e.Action);
        Assert.True(e.Elevated);
        Assert.DoesNotContain("hunter2", e.Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Settings_round_trip()
    {
        var s = new SettingsRepository(_db, _clock);
        Assert.True(await s.GetBoolAsync("x", true, Ct));
        await s.SetBoolAsync("x", false, Ct);
        Assert.False(await s.GetBoolAsync("x", true, Ct));
        await s.SetAsync("k", "v1", Ct);
        await s.SetAsync("k", "v2", Ct);
        Assert.Equal("v2", await s.GetAsync("k", Ct));
    }

    [Fact]
    public async Task Scan_runs_keep_only_latest_30_with_cascade()
    {
        var repo = new ScanRunRepository(_db);
        for (var i = 0; i < 33; i++)
        {
            await repo.SaveAsync(Result(T0.AddMinutes(i)), "1.0.0", 80 + (i % 10), null, Ct);
        }

        Assert.Equal(ScanRunRepository.DefaultRetention, await repo.CountAsync(Ct));
        var latest = await repo.GetLatestAsync(Ct);
        Assert.Equal(T0.AddMinutes(32), latest!.Value.StartedUtc);
        Assert.Equal(ScanMode.Quick, latest.Value.Mode);

        await using var c = await _db.OpenConnectionAsync(Ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT (SELECT COUNT(*) FROM Findings), (SELECT COUNT(*) FROM SoftwareInventory), (SELECT COUNT(*) FROM Findings WHERE ScanRunId NOT IN (SELECT Id FROM ScanRuns))";
        await using var r = await cmd.ExecuteReaderAsync(Ct);
        Assert.True(await r.ReadAsync(Ct));
        Assert.Equal(60, r.GetInt32(0));
        Assert.Equal(30, r.GetInt32(1));
        Assert.Equal(0, r.GetInt32(2));
    }

    [Fact]
    public async Task Scan_run_findings_are_persisted_with_values()
    {
        var repo = new ScanRunRepository(_db);
        var runId = await repo.SaveAsync(Result(T0), "1.0.0", 90, "{}", Ct);

        await using var c = await _db.OpenConnectionAsync(Ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT Name, ProcessId, SignatureStatus, RiskScore, RiskLevel, IsWhitelisted, typeof(ProcessId) FROM Findings WHERE ScanRunId=$r ORDER BY Name";
        cmd.Parameters.AddWithValue("$r", runId);
        await using var r = await cmd.ExecuteReaderAsync(Ct);
        Assert.True(await r.ReadAsync(Ct));
        Assert.Equal("a.exe", r.GetString(0));
        Assert.Equal(42, r.GetInt32(1));
        Assert.Equal((int)SignatureStatus.Unsigned, r.GetInt32(2));
        Assert.Equal(30, r.GetInt32(3));
        Assert.Equal((int)RiskLevel.Medium, r.GetInt32(4));
        Assert.Equal(0, r.GetInt32(5));
        Assert.Equal("integer", r.GetString(6));
    }

    private static ScanResult Result(DateTimeOffset started)
    {
        Finding F(string name, int? pid) => new(
            new AutorunItem { Kind = AutorunKind.Process, Name = name, ExecutablePath = @"C:\" + name, ProcessId = pid },
            new FileIdentity(@"C:\" + name.ToUpperInvariant(), 1, started, "AA"),
            new SignatureInfo(SignatureStatus.Unsigned, null, false, null),
            new RiskAssessment(30, RiskLevel.Medium, [new RiskReason("SIG_UNSIGNED", 30, "x")], false),
            false,
            null);

        return new ScanResult
        {
            Mode = ScanMode.Quick,
            StartedUtc = started,
            CompletedUtc = started.AddSeconds(5),
            Findings = [F("a.exe", 42), F("b.exe", null)],
            Software = [new InstalledSoftware("App", "V", "1.0", new DateOnly(2026, 1, 2), null, "HKLM", false)],
            Hardening = [],
            Network = [],
            Errors = [],
        };
    }
}
