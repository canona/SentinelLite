using Microsoft.Data.Sqlite;
using SentinelLite.Core.Model;
using SentinelLite.Core.Patching;
using SentinelLite.Core.ThreatIntel;
using SentinelLite.Core.Vulnerabilities;
using SentinelLite.Data;

namespace SentinelLite.Tests.Data;

public sealed class ThreatIntelRepositoriesTests : IAsyncLifetime
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 16, 8, 0, 0, TimeSpan.Zero);
    private const string Cpe = "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "SentinelLiteTests", Guid.NewGuid().ToString("N"));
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

    private static NvdCveRecord Rec(string id, double? score = 7.5, string summary = "s") =>
        new(id, T0.AddDays(-10), T0.AddDays(-1), "Analyzed", score, "HIGH", "CVSS:3.1/x", "3.1", summary, "[]", null);

    [Fact]
    public async Task Nvd_upsert_link_and_sync_state()
    {
        var store = new SqliteThreatIntelStore(_db);
        Assert.Null(await store.GetCpeLastSyncAsync(Cpe, Ct));

        await store.SaveNvdCvesAsync(Cpe, [Rec("CVE-2099-0001"), Rec("CVE-2099-0002", null)], T0, Ct);
        await store.SaveNvdCvesAsync(Cpe, [Rec("CVE-2099-0001", 9.1, "updated")], T0, Ct);
        await store.SaveNvdCvesAsync("cpe:2.3:a:other:x:*:*:*:*:*:*:*:*", [Rec("CVE-2099-0001", 9.1, "updated")], T0, Ct);
        await store.MarkCpeSyncedAsync(Cpe, T0, full: true, 2, Ct);
        await store.MarkCpeSyncedAsync(Cpe, T0.AddHours(13), full: false, 1, Ct);

        var list = await store.GetCvesForCpeAsync(Cpe, Ct);
        Assert.Equal(2, list.Count);
        var c1 = list.Single(c => c.CveId == "CVE-2099-0001");
        Assert.Equal(9.1, c1.CvssScore);
        Assert.Equal("updated", c1.Summary);
        Assert.Null(list.Single(c => c.CveId == "CVE-2099-0002").CvssScore);
        Assert.Equal(T0.AddHours(13), await store.GetCpeLastSyncAsync(Cpe, Ct));
    }

    [Fact]
    public async Task Kev_replace_feed_and_status()
    {
        var store = new SqliteThreatIntelStore(_db);
        await store.ReplaceKevAsync(new KevCatalog("v1", T0, [new KevEntry("CVE-2099-0001", "v", "p", "n", new DateOnly(2099, 1, 1), "d", "a", new DateOnly(2099, 1, 22), "Known")]), Ct);
        await store.ReplaceKevAsync(new KevCatalog("v2", T0, [new KevEntry("CVE-2099-0002", null, null, null, null, null, null, null, null)]), Ct);
        var kev = await store.GetKevAsync(Ct);
        Assert.Equal(["CVE-2099-0002"], kev.Keys);

        await store.SaveFeedItemsAsync([new FeedItem("1", "A", "https://x.invalid/1", T0, "s"), new FeedItem("2", "B", null, null, null)], T0, Ct);
        await store.SaveFeedItemsAsync([new FeedItem("1", "A2", "https://x.invalid/1", T0, "s")], T0, Ct);
        var feed = await store.GetFeedItemsAsync(10, Ct);
        Assert.Equal(2, feed.Count);
        Assert.Contains(feed, f => f.Title == "A2");

        Assert.Null(await store.GetFeedStatusAsync(DataSourceKind.Nvd, Ct));
        await store.RecordFeedAttemptAsync(DataSourceKind.Nvd, T0, true, null, 5, Ct);
        await store.RecordFeedAttemptAsync(DataSourceKind.Nvd, T0.AddHours(1), false, "HTTP 503", null, Ct);
        var st = (await store.GetFeedStatusAsync(DataSourceKind.Nvd, Ct))!;
        Assert.Equal(T0, st.LastSuccessUtc);
        Assert.Equal(T0.AddHours(1), st.LastAttemptUtc);
        Assert.Equal("HTTP 503", st.LastError);
        Assert.True(st.UsingStaleCache);

        await store.ClearAsync(Ct);
        Assert.Empty(await store.GetKevAsync(Ct));
        Assert.Null(await store.GetFeedStatusAsync(DataSourceKind.Nvd, Ct));
    }

    [Fact]
    public async Task Cve_matches_patch_and_backup_history()
    {
        var cves = new CveMatchRepository(_db);
        await cves.SaveAsync(null, [new CveMatch("CVE-2099-0001", "7zip", "23.01", MatchConfidence.Confirmed, 7.8, "HIGH", true, "x", "s", T0)], T0, Ct);

        var patches = new PatchHistoryRepository(_db);
        var report = new PatchReport("7zip", "7-Zip", "7zip.7zip", "23.01", "24.09",
            new PatchOutcome(PatchResult.Succeeded, 0, "ok", "log --token=abc123secret"), T0, T0.AddMinutes(1));
        await patches.AddAsync(PatchHistoryRepository.FromReport("winget", report), Ct);
        var h = Assert.Single(await patches.RecentAsync(10, Ct));
        Assert.Equal("Succeeded", h.Result);
        Assert.Equal("24.09", h.VerifiedVersion);
        Assert.DoesNotContain("abc123secret", h.LogExcerpt, StringComparison.Ordinal);

        var backups = new BackupHistoryRepository(_db);
        var id = await backups.AddAsync(T0, "DisableSmbV1", null, @"C:\b\hardening-DisableSmbV1-x.json", "{}", Ct);
        Assert.Single(await backups.GetAsync(activeOnly: true, Ct));
        await backups.MarkRolledBackAsync(id, T0.AddDays(1), "OK", Ct);
        Assert.Empty(await backups.GetAsync(activeOnly: true, Ct));
        Assert.Equal("OK", Assert.Single(await backups.GetAsync(activeOnly: false, Ct)).RollbackResult);
    }
}
