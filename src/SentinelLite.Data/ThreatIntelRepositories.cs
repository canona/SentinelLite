using System.Globalization;
using Microsoft.Data.Sqlite;
using SentinelLite.Core.Model;
using SentinelLite.Core.Patching;
using SentinelLite.Core.ThreatIntel;
using SentinelLite.Core.Vulnerabilities;

namespace SentinelLite.Data;

/// <summary>Cache NVD/KEV/NCSC và trạng thái đồng bộ.</summary>
public sealed class SqliteThreatIntelStore(SqliteDatabase db) : IThreatIntelStore
{
    public async Task<DateTimeOffset?> GetCpeLastSyncAsync(string cpe, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "SELECT LastSyncUtc FROM NvdCpeSync WHERE Cpe=$c", ("$c", cpe));
            return await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) is string s ? Db.ParseIso(s) : null;
        }
    }

    public async Task SaveNvdCvesAsync(string cpe, IReadOnlyList<NvdCveRecord> cves, DateTimeOffset fetchedUtc, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(cves);
        if (cves.Count == 0)
        {
            return;
        }

        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            var tx = (SqliteTransaction)await c.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await using (tx.ConfigureAwait(false))
            {
                await using var up = Db.Cmd(c,
                    "INSERT INTO NvdCves (CveId, PublishedUtc, LastModifiedUtc, VulnStatus, CvssScore, CvssSeverity, CvssVector, CvssVersion, Summary, ConfigurationsJson, ReferencesJson, FetchedUtc) " +
                    "VALUES ($id,$p,$m,$st,$cs,$sv,$vc,$vv,$su,$cf,$rf,$f) ON CONFLICT (CveId) DO UPDATE SET PublishedUtc=$p, LastModifiedUtc=$m, VulnStatus=$st, " +
                    "CvssScore=$cs, CvssSeverity=$sv, CvssVector=$vc, CvssVersion=$vv, Summary=$su, ConfigurationsJson=$cf, ReferencesJson=$rf, FetchedUtc=$f");
                up.Transaction = tx;
                await using var link = Db.Cmd(c, "INSERT OR IGNORE INTO NvdCpeCves (Cpe, CveId) VALUES ($c,$id)");
                link.Transaction = tx;
                foreach (var v in cves)
                {
                    up.Parameters.Clear();
                    foreach (var (n, val) in new (string, object?)[]
                             {
                                 ("$id", v.CveId), ("$p", v.PublishedUtc is { } p ? Db.Iso(p) : null), ("$m", Db.Iso(v.LastModifiedUtc)), ("$st", v.VulnStatus),
                                 ("$cs", v.CvssScore), ("$sv", v.CvssSeverity), ("$vc", v.CvssVector), ("$vv", v.CvssVersion), ("$su", v.Summary),
                                 ("$cf", v.ConfigurationsJson), ("$rf", v.ReferencesJson), ("$f", Db.Iso(fetchedUtc)),
                             })
                    {
                        up.Parameters.AddWithValue(n, val ?? DBNull.Value);
                    }

                    await up.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                    link.Parameters.Clear();
                    link.Parameters.AddWithValue("$c", cpe);
                    link.Parameters.AddWithValue("$id", v.CveId);
                    await link.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }

                await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }

    public async Task MarkCpeSyncedAsync(string cpe, DateTimeOffset syncedUtc, bool full, int totalResults, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "INSERT INTO NvdCpeSync (Cpe, LastFullSyncUtc, LastSyncUtc, TotalResults) VALUES ($c,$fu,$s,$t) " +
                "ON CONFLICT (Cpe) DO UPDATE SET LastSyncUtc=$s, LastFullSyncUtc=COALESCE($fu, LastFullSyncUtc), TotalResults=CASE WHEN $full=1 THEN $t ELSE TotalResults END",
                ("$c", cpe), ("$fu", full ? Db.Iso(syncedUtc) : null), ("$s", Db.Iso(syncedUtc)), ("$t", totalResults), ("$full", full ? 1 : 0));
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<IReadOnlyList<NvdCveRecord>> GetCvesForCpeAsync(string cpe, CancellationToken cancellationToken)
    {
        var list = new List<NvdCveRecord>();
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "SELECT v.CveId, v.PublishedUtc, v.LastModifiedUtc, v.VulnStatus, v.CvssScore, v.CvssSeverity, v.CvssVector, v.CvssVersion, v.Summary, v.ConfigurationsJson, v.ReferencesJson " +
                "FROM NvdCpeCves l JOIN NvdCves v ON v.CveId=l.CveId WHERE l.Cpe=$c ORDER BY v.CveId", ("$c", cpe));
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                list.Add(new NvdCveRecord(r.GetString(0), r.IsDBNull(1) ? null : Db.ParseIso(r.GetString(1)), Db.ParseIso(r.GetString(2)),
                    Str(r, 3), r.IsDBNull(4) ? null : r.GetDouble(4), Str(r, 5), Str(r, 6), Str(r, 7), Str(r, 8), r.GetString(9), Str(r, 10)));
            }
        }

        return list;
    }

    public async Task ReplaceKevAsync(KevCatalog catalog, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            var tx = (SqliteTransaction)await c.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await using (tx.ConfigureAwait(false))
            {
                await using (var del = Db.Cmd(c, "DELETE FROM KevEntries"))
                {
                    del.Transaction = tx;
                    await del.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }

                await using var ins = Db.Cmd(c,
                    "INSERT OR REPLACE INTO KevEntries (CveId, VendorProject, Product, VulnerabilityName, DateAdded, ShortDescription, RequiredAction, DueDate, KnownRansomwareCampaignUse, CatalogVersion) " +
                    "VALUES ($id,$vp,$p,$n,$da,$sd,$ra,$dd,$kr,$cv)");
                ins.Transaction = tx;
                foreach (var e in catalog.Entries)
                {
                    ins.Parameters.Clear();
                    foreach (var (n, val) in new (string, object?)[]
                             {
                                 ("$id", e.CveId), ("$vp", e.VendorProject), ("$p", e.Product), ("$n", e.VulnerabilityName), ("$da", Date(e.DateAdded)),
                                 ("$sd", e.ShortDescription), ("$ra", e.RequiredAction), ("$dd", Date(e.DueDate)), ("$kr", e.KnownRansomwareCampaignUse),
                                 ("$cv", catalog.CatalogVersion),
                             })
                    {
                        ins.Parameters.AddWithValue(n, val ?? DBNull.Value);
                    }

                    await ins.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }

                await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }

    public async Task<IReadOnlyDictionary<string, KevEntry>> GetKevAsync(CancellationToken cancellationToken)
    {
        var map = new Dictionary<string, KevEntry>(StringComparer.OrdinalIgnoreCase);
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "SELECT CveId, VendorProject, Product, VulnerabilityName, DateAdded, ShortDescription, RequiredAction, DueDate, KnownRansomwareCampaignUse FROM KevEntries");
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                var e = new KevEntry(r.GetString(0), Str(r, 1), Str(r, 2), Str(r, 3), ParseDate(Str(r, 4)), Str(r, 5), Str(r, 6), ParseDate(Str(r, 7)), Str(r, 8));
                map[e.CveId] = e;
            }
        }

        return map;
    }

    public async Task SaveFeedItemsAsync(IReadOnlyList<FeedItem> items, DateTimeOffset fetchedUtc, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(items);
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            var tx = (SqliteTransaction)await c.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await using (tx.ConfigureAwait(false))
            {
                await using var ins = Db.Cmd(c,
                    "INSERT INTO NcscFeedItems (Id, Title, Link, PublishedUtc, Summary, FetchedUtc) VALUES ($id,$t,$l,$p,$s,$f) " +
                    "ON CONFLICT (Id) DO UPDATE SET Title=$t, Link=$l, PublishedUtc=$p, Summary=$s, FetchedUtc=$f");
                ins.Transaction = tx;
                foreach (var i in items)
                {
                    ins.Parameters.Clear();
                    foreach (var (n, val) in new (string, object?)[]
                             {
                                 ("$id", i.Id), ("$t", i.Title), ("$l", i.Link), ("$p", i.PublishedUtc is { } p ? Db.Iso(p) : null), ("$s", i.Summary), ("$f", Db.Iso(fetchedUtc)),
                             })
                    {
                        ins.Parameters.AddWithValue(n, val ?? DBNull.Value);
                    }

                    await ins.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }

                // Giữ tối đa 500 tin mới nhất.
                await using (var trim = Db.Cmd(c,
                                 "DELETE FROM NcscFeedItems WHERE Id NOT IN (SELECT Id FROM NcscFeedItems ORDER BY COALESCE(PublishedUtc, FetchedUtc) DESC LIMIT 500)"))
                {
                    trim.Transaction = tx;
                    await trim.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }

                await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }

    public async Task<IReadOnlyList<FeedItem>> GetFeedItemsAsync(int limit, CancellationToken cancellationToken)
    {
        var list = new List<FeedItem>();
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "SELECT Id, Title, Link, PublishedUtc, Summary FROM NcscFeedItems ORDER BY COALESCE(PublishedUtc, FetchedUtc) DESC LIMIT $n", ("$n", limit));
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                list.Add(new FeedItem(r.GetString(0), r.GetString(1), Str(r, 2), r.IsDBNull(3) ? null : Db.ParseIso(r.GetString(3)), Str(r, 4)));
            }
        }

        return list;
    }

    public async Task<FeedSyncStatus?> GetFeedStatusAsync(DataSourceKind source, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "SELECT Enabled, LastSuccessUtc, LastAttemptUtc, LastError FROM FeedSyncState WHERE Source=$s", ("$s", (int)source));
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                return null;
            }

            var err = Str(r, 3);
            return new FeedSyncStatus(source, r.GetInt32(0) == 1, r.IsDBNull(1) ? null : Db.ParseIso(r.GetString(1)),
                r.IsDBNull(2) ? null : Db.ParseIso(r.GetString(2)), err, err is not null);
        }
    }

    public async Task RecordFeedAttemptAsync(DataSourceKind source, DateTimeOffset attemptUtc, bool success, string? failureMessage, int? itemCount, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            var t = Db.Iso(attemptUtc);
            await using var cmd = Db.Cmd(c,
                "INSERT INTO FeedSyncState (Source, Enabled, LastAttemptUtc, LastSuccessUtc, LastError, ItemCount) VALUES ($s,1,$t,$ok,$e,$n) " +
                "ON CONFLICT (Source) DO UPDATE SET LastAttemptUtc=$t, LastSuccessUtc=COALESCE($ok, LastSuccessUtc), LastError=$e, ItemCount=COALESCE($n, ItemCount)",
                ("$s", (int)source), ("$t", t), ("$ok", success ? t : null), ("$e", failureMessage), ("$n", itemCount));
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Xóa cache dữ liệu cảnh báo (Cài đặt → Xóa cache). Lần đồng bộ sau tải lại toàn bộ.</summary>
    public async Task ClearAsync(CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "DELETE FROM NvdCpeCves; DELETE FROM NvdCves; DELETE FROM NvdCpeSync; DELETE FROM KevEntries; DELETE FROM NcscFeedItems; DELETE FROM FeedSyncState;");
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static string? Str(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);

    private static string? Date(DateOnly? d) => d?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static DateOnly? ParseDate(string? s) =>
        DateOnly.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;
}

/// <summary>Kết quả đối chiếu CVE gắn với lần quét.</summary>
public sealed class CveMatchRepository(SqliteDatabase db)
{
    public async Task SaveAsync(long? scanRunId, IReadOnlyList<CveMatch> matches, DateTimeOffset matchedUtc, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(matches);
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            var tx = (SqliteTransaction)await c.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await using (tx.ConfigureAwait(false))
            {
                // Đối chiếu lại (sau khi đồng bộ) thay thế kết quả cũ của cùng lần quét.
                if (scanRunId is not null)
                {
                    await using var del = Db.Cmd(c, "DELETE FROM CveMatches WHERE ScanRunId=$r", ("$r", scanRunId));
                    del.Transaction = tx;
                    await del.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }

                await using var ins = Db.Cmd(c,
                    "INSERT INTO CveMatches (ScanRunId, ProductId, InstalledVersion, CveId, Confidence, CvssScore, CvssSeverity, InCisaKev, FixedVersionHint, DataAsOfUtc, MatchedUtc) " +
                    "VALUES ($r,$p,$v,$id,$cf,$cs,$sv,$k,$fx,$d,$m)");
                ins.Transaction = tx;
                foreach (var m in matches)
                {
                    ins.Parameters.Clear();
                    foreach (var (n, val) in new (string, object?)[]
                             {
                                 ("$r", scanRunId), ("$p", m.ProductId), ("$v", m.InstalledVersion), ("$id", m.CveId), ("$cf", (int)m.Confidence),
                                 ("$cs", m.CvssScore), ("$sv", m.CvssSeverity), ("$k", m.InCisaKev ? 1 : 0), ("$fx", m.FixedVersionHint),
                                 ("$d", Db.Iso(m.DataAsOfUtc)), ("$m", Db.Iso(matchedUtc)),
                             })
                    {
                        ins.Parameters.AddWithValue(n, val ?? DBNull.Value);
                    }

                    await ins.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }

                await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }

    public async Task<int> CountForRunAsync(long scanRunId, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "SELECT COUNT(*) FROM CveMatches WHERE ScanRunId=$r", ("$r", scanRunId));
            return Convert.ToInt32(await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), CultureInfo.InvariantCulture);
        }
    }
}

public sealed record PatchHistoryEntry(
    DateTimeOffset StartedUtc,
    DateTimeOffset? CompletedUtc,
    string Channel,
    string? ProductId,
    string PackageOrKb,
    string? FromVersion,
    string? ToVersion,
    string? VerifiedVersion,
    int? ExitCode,
    string Result,
    bool RestartRequired,
    string? LogExcerpt);

public sealed class PatchHistoryRepository(SqliteDatabase db)
{
    public static PatchHistoryEntry FromReport(string channel, PatchReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        return new PatchHistoryEntry(report.StartedUtc, report.CompletedUtc, channel, report.ProductId, report.PackageId ?? "(không có)",
            report.FromVersion, null, report.VerifiedVersion, report.Outcome.ExitCode, report.Outcome.Result.ToString(),
            report.Outcome.Result == PatchResult.RestartRequired, report.Outcome.LogExcerpt);
    }

    public async Task AddAsync(PatchHistoryEntry e, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(e);
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "INSERT INTO PatchHistory (StartedUtc, CompletedUtc, Channel, ProductId, PackageOrKb, FromVersion, ToVersion, VerifiedVersion, ExitCode, Result, RestartRequired, LogExcerpt) " +
                "VALUES ($s,$c,$ch,$p,$k,$f,$t,$v,$x,$r,$rr,$l)",
                ("$s", Db.Iso(e.StartedUtc)), ("$c", e.CompletedUtc is { } cu ? Db.Iso(cu) : null), ("$ch", e.Channel), ("$p", e.ProductId),
                ("$k", e.PackageOrKb), ("$f", e.FromVersion), ("$t", e.ToVersion), ("$v", e.VerifiedVersion), ("$x", e.ExitCode), ("$r", e.Result),
                ("$rr", e.RestartRequired ? 1 : 0), ("$l", Core.Text.SecretMasker.MaskCommandLine(Truncate(e.LogExcerpt, 4000))));
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<IReadOnlyList<PatchHistoryEntry>> RecentAsync(int limit, CancellationToken cancellationToken)
    {
        var list = new List<PatchHistoryEntry>();
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "SELECT StartedUtc, CompletedUtc, Channel, ProductId, PackageOrKb, FromVersion, ToVersion, VerifiedVersion, ExitCode, Result, RestartRequired, LogExcerpt " +
                "FROM PatchHistory ORDER BY Id DESC LIMIT $n", ("$n", limit));
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                list.Add(new PatchHistoryEntry(Db.ParseIso(r.GetString(0)), r.IsDBNull(1) ? null : Db.ParseIso(r.GetString(1)), r.GetString(2),
                    S(r, 3), r.GetString(4), S(r, 5), S(r, 6), S(r, 7), r.IsDBNull(8) ? null : r.GetInt32(8), r.GetString(9), r.GetInt32(10) == 1, S(r, 11)));
            }
        }

        return list;
    }

    private static string? S(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);

    private static string? Truncate(string? s, int max) => s is null || s.Length <= max ? s : s[..max] + "…";
}

public sealed record BackupHistoryEntry(long Id, DateTimeOffset CreatedUtc, string Code, string? Target, string BackupPath, string StateJson, DateTimeOffset? RolledBackUtc, string? RollbackResult);

/// <summary>Lịch sử sao lưu trước thay đổi (hardening, start type service) để hoàn tác.</summary>
public sealed class BackupHistoryRepository(SqliteDatabase db)
{
    public async Task<long> AddAsync(DateTimeOffset createdUtc, string code, string? target, string backupPath, string stateJson, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "INSERT INTO BackupHistory (CreatedUtc, Code, Target, BackupPath, StateJson) VALUES ($c,$k,$t,$p,$s) RETURNING Id",
                ("$c", Db.Iso(createdUtc)), ("$k", code), ("$t", target), ("$p", backupPath), ("$s", stateJson));
            return Convert.ToInt64(await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), CultureInfo.InvariantCulture);
        }
    }

    public async Task MarkRolledBackAsync(long id, DateTimeOffset whenUtc, string result, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "UPDATE BackupHistory SET RolledBackUtc=$w, RollbackResult=$r WHERE Id=$id", ("$w", Db.Iso(whenUtc)), ("$r", result), ("$id", id));
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<IReadOnlyList<BackupHistoryEntry>> GetAsync(bool activeOnly, CancellationToken cancellationToken)
    {
        var list = new List<BackupHistoryEntry>();
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "SELECT Id, CreatedUtc, Code, Target, BackupPath, StateJson, RolledBackUtc, RollbackResult FROM BackupHistory " +
                (activeOnly ? "WHERE RolledBackUtc IS NULL " : "") + "ORDER BY Id DESC");
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                list.Add(new BackupHistoryEntry(r.GetInt64(0), Db.ParseIso(r.GetString(1)), r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3),
                    r.GetString(4), r.GetString(5), r.IsDBNull(6) ? null : Db.ParseIso(r.GetString(6)), r.IsDBNull(7) ? null : r.GetString(7)));
            }
        }

        return list;
    }
}
