using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Scanning;
using SentinelLite.Core.Whitelisting;

namespace SentinelLite.Data;

internal static class Db
{
    public static string Iso(DateTimeOffset d) => d.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture);

    public static DateTimeOffset ParseIso(string s) =>
        DateTimeOffset.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);

    public static SqliteCommand Cmd(SqliteConnection c, string sql, params (string Name, object? Value)[] ps)
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (n, v) in ps)
        {
            cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
        }

        return cmd;
    }
}

/// <summary>Cache chữ ký theo danh tính file. Chỉ lưu kết quả dứt khoát (không lưu Unknown).</summary>
public sealed class SqliteSignatureCache(SqliteDatabase db, IClock clock) : ISignatureCache
{
    public async Task<(FileIdentity Identity, SignatureInfo Signature)?> TryGetByStatAsync(FileStat stat, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stat);
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "SELECT Sha256, Status, SignerSubject, IsOsVendorSigner, Detail FROM FileSignatureCache " +
                "WHERE NormalizedPath=$p AND FileSize=$s AND LastWriteUtc=$t ORDER BY CheckedUtc DESC LIMIT 1",
                ("$p", stat.NormalizedPath), ("$s", stat.Size), ("$t", Db.Iso(stat.LastWriteUtc)));
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                return null;
            }

            var id = new FileIdentity(stat.NormalizedPath, stat.Size, stat.LastWriteUtc, r.GetString(0));
            return (id, Read(r, 1));
        }
    }

    public async Task<SignatureInfo?> TryGetAsync(FileIdentity identity, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(identity);
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "SELECT Status, SignerSubject, IsOsVendorSigner, Detail FROM FileSignatureCache " +
                "WHERE NormalizedPath=$p AND FileSize=$s AND LastWriteUtc=$t AND Sha256=$h",
                ("$p", identity.NormalizedPath), ("$s", identity.Size), ("$t", Db.Iso(identity.LastWriteUtc)), ("$h", identity.Sha256));
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            return await r.ReadAsync(cancellationToken).ConfigureAwait(false) ? Read(r, 0) : null;
        }
    }

    public async Task StoreAsync(FileIdentity identity, SignatureInfo info, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(info);
        if (info.Status == SignatureStatus.Unknown)
        {
            return;
        }

        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "INSERT INTO FileSignatureCache (NormalizedPath, FileSize, LastWriteUtc, Sha256, Status, SignerSubject, IsOsVendorSigner, Detail, CheckedUtc) " +
                "VALUES ($p,$s,$t,$h,$st,$sg,$ms,$d,$c) " +
                "ON CONFLICT (NormalizedPath, FileSize, LastWriteUtc, Sha256) DO UPDATE SET Status=$st, SignerSubject=$sg, IsOsVendorSigner=$ms, Detail=$d, CheckedUtc=$c",
                ("$p", identity.NormalizedPath), ("$s", identity.Size), ("$t", Db.Iso(identity.LastWriteUtc)), ("$h", identity.Sha256),
                ("$st", (int)info.Status), ("$sg", info.SignerSubject), ("$ms", info.IsOsVendorSigner ? 1 : 0), ("$d", info.Detail),
                ("$c", Db.Iso(clock.UtcNow)));
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<int> ClearAsync(CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "DELETE FROM FileSignatureCache");
            return await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static SignatureInfo Read(SqliteDataReader r, int o) => new(
        (SignatureStatus)r.GetInt32(o),
        r.IsDBNull(o + 1) ? null : r.GetString(o + 1),
        r.GetInt32(o + 2) == 1,
        r.IsDBNull(o + 3) ? null : r.GetString(o + 3));
}

public sealed class SqliteWhitelistStore(SqliteDatabase db) : IWhitelistStore
{
    public async Task<IReadOnlyList<WhitelistEntry>> GetAllAsync(CancellationToken cancellationToken)
    {
        var list = new List<WhitelistEntry>();
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "SELECT Id, NormalizedPath, Sha256, SignerSubject, Reason, CreatedUtc, ExpiresUtc FROM Whitelist ORDER BY CreatedUtc DESC");
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                list.Add(new WhitelistEntry(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
                    Db.ParseIso(r.GetString(5)), r.IsDBNull(6) ? null : Db.ParseIso(r.GetString(6))));
            }
        }

        return list;
    }

    public async Task<long> AddAsync(WhitelistEntry entry, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "INSERT INTO Whitelist (NormalizedPath, Sha256, SignerSubject, Reason, CreatedUtc, ExpiresUtc) VALUES ($p,$h,$s,$r,$c,$e) " +
                "ON CONFLICT (NormalizedPath, Sha256, SignerSubject) DO UPDATE SET Reason=$r, ExpiresUtc=$e RETURNING Id",
                ("$p", entry.NormalizedPath), ("$h", entry.Sha256.ToUpperInvariant()), ("$s", entry.SignerSubject), ("$r", entry.Reason),
                ("$c", Db.Iso(entry.CreatedUtc)), ("$e", entry.ExpiresUtc is null ? null : Db.Iso(entry.ExpiresUtc.Value)));
            return Convert.ToInt64(await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), CultureInfo.InvariantCulture);
        }
    }

    public async Task RemoveAsync(long id, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "DELETE FROM Whitelist WHERE Id=$id", ("$id", id));
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}

public sealed record AuditEntry(DateTimeOffset TimestampUtc, string Action, string Target, string Result, int? ExitCode, string? BackupPath, bool Elevated, string? Details);

/// <summary>Audit log cục bộ mọi hành động thay đổi hệ thống. Người gọi chịu trách nhiệm không truyền secret.</summary>
public sealed class AuditLogRepository(SqliteDatabase db)
{
    public async Task AddAsync(AuditEntry e, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(e);
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "INSERT INTO AuditLog (TimestampUtc, Action, Target, Result, ExitCode, BackupPath, Elevated, Details) VALUES ($t,$a,$g,$r,$x,$b,$e,$d)",
                ("$t", Db.Iso(e.TimestampUtc)), ("$a", e.Action), ("$g", e.Target), ("$r", e.Result), ("$x", e.ExitCode),
                ("$b", e.BackupPath), ("$e", e.Elevated ? 1 : 0), ("$d", Core.Text.SecretMasker.MaskCommandLine(e.Details)));
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<IReadOnlyList<AuditEntry>> RecentAsync(int limit, CancellationToken cancellationToken)
    {
        var list = new List<AuditEntry>();
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "SELECT TimestampUtc, Action, Target, Result, ExitCode, BackupPath, Elevated, Details FROM AuditLog ORDER BY Id DESC LIMIT $n", ("$n", limit));
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                list.Add(new AuditEntry(Db.ParseIso(r.GetString(0)), r.GetString(1), r.GetString(2), r.GetString(3),
                    r.IsDBNull(4) ? null : r.GetInt32(4), r.IsDBNull(5) ? null : r.GetString(5), r.GetInt32(6) == 1,
                    r.IsDBNull(7) ? null : r.GetString(7)));
            }
        }

        return list;
    }
}

public sealed class SettingsRepository(SqliteDatabase db, IClock clock)
{
    public async Task<string?> GetAsync(string key, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "SELECT Value FROM Settings WHERE Key=$k", ("$k", key));
            return await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as string;
        }
    }

    public async Task SetAsync(string key, string? value, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c,
                "INSERT INTO Settings (Key, Value, UpdatedUtc) VALUES ($k,$v,$t) ON CONFLICT (Key) DO UPDATE SET Value=$v, UpdatedUtc=$t",
                ("$k", key), ("$v", value), ("$t", Db.Iso(clock.UtcNow)));
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<bool> GetBoolAsync(string key, bool defaultValue, CancellationToken cancellationToken) =>
        await GetAsync(key, cancellationToken).ConfigureAwait(false) is { } v ? v == "1" : defaultValue;

    public Task SetBoolAsync(string key, bool value, CancellationToken cancellationToken) => SetAsync(key, value ? "1" : "0", cancellationToken);
}

/// <summary>Lưu kết quả quét; giữ <see cref="DefaultRetention"/> lần gần nhất (cascade Findings/SoftwareInventory/CveMatches).</summary>
public sealed class ScanRunRepository(SqliteDatabase db)
{
    public const int DefaultRetention = 30;

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = false };
    private static readonly string[] FindingParams = ["$r", "$k", "$n", "$dn", "$me", "$ep", "$cl", "$hm", "$ra", "$pid", "$lo", "$ss", "$sg", "$h", "$rs", "$rl", "$rj", "$w", "$an"];
    private static readonly string[] SoftwareParams = ["$r", "$n", "$p", "$v", "$d", "$l", "$s", "$sc"];

    /// <summary>Cập nhật điểm của lần quét sau khi đối chiếu CVE lại (vd sau khi đồng bộ dữ liệu cảnh báo).</summary>
    public async Task UpdateScoreAsync(long runId, int securityScore, string scoreBreakdownJson, CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "UPDATE ScanRuns SET SecurityScore=$sc, ScoreBreakdownJson=$sb WHERE Id=$id",
                ("$sc", securityScore), ("$sb", scoreBreakdownJson), ("$id", runId));
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<long> SaveAsync(ScanResult result, string appVersion, int? securityScore, string? scoreBreakdownJson, CancellationToken cancellationToken, int retention = DefaultRetention)
    {
        ArgumentNullException.ThrowIfNull(result);
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            var tx = (SqliteTransaction)await c.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await using (tx.ConfigureAwait(false))
            {
                long runId;
                await using (var cmd = Db.Cmd(c,
                                 "INSERT INTO ScanRuns (Mode, StartedUtc, CompletedUtc, Status, AppVersion, SecurityScore, ScoreBreakdownJson, ItemCount, DurationMs, Notes) " +
                                 "VALUES ($m,$s,$c,'Completed',$v,$sc,$sb,$n,$d,$no) RETURNING Id",
                                 ("$m", (int)result.Mode), ("$s", Db.Iso(result.StartedUtc)), ("$c", Db.Iso(result.CompletedUtc)), ("$v", appVersion),
                                 ("$sc", securityScore), ("$sb", scoreBreakdownJson), ("$n", result.Findings.Count),
                                 ("$d", (long)result.Duration.TotalMilliseconds),
                                 ("$no", result.Errors.Count == 0 ? null : string.Join("; ", result.Errors.Select(e => $"{e.Source}: {e.Message}")))))
                {
                    cmd.Transaction = tx;
                    runId = Convert.ToInt64(await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), CultureInfo.InvariantCulture);
                }

                await using (var cmd = Db.Cmd(c,
                                 "INSERT INTO Findings (ScanRunId, Kind, Name, DisplayName, Mechanism, ExecutablePath, CommandLineMasked, HostedModulePath, RunAs, ProcessId, Location, " +
                                 "SignatureStatus, SignerSubject, Sha256, RiskScore, RiskLevel, ReasonsJson, IsWhitelisted, AccessNote) " +
                                 "VALUES ($r,$k,$n,$dn,$me,$ep,$cl,$hm,$ra,$pid,$lo,$ss,$sg,$h,$rs,$rl,$rj,$w,$an)"))
                {
                    cmd.Transaction = tx;
                    var ps = FindingParams
                        .Select(n => cmd.Parameters.Add(n, SqliteType.Text)).ToArray();
                    foreach (var f in result.Findings)
                    {
                        object?[] v =
                        [
                            runId, (int)f.Item.Kind, f.Item.Name, f.Item.DisplayName, f.Item.Mechanism, f.Item.ExecutablePath, f.Item.CommandLineMasked,
                            f.Item.HostedModulePath, f.Item.RunAs, f.Item.ProcessId, f.Item.Location, (int)f.Signature.Status, f.Signature.SignerSubject,
                            f.File?.Sha256, f.Risk.Score, (int)f.Risk.Level, JsonSerializer.Serialize(f.Risk.Reasons, Json), f.IsWhitelisted ? 1 : 0, f.Item.AccessNote,
                        ];
                        for (var i = 0; i < ps.Length; i++)
                        {
                            ps[i].Value = v[i] ?? DBNull.Value;
                        }

                        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                    }
                }

                await using (var cmd = Db.Cmd(c,
                                 "INSERT INTO SoftwareInventory (ScanRunId, DisplayName, Publisher, DisplayVersion, InstallDate, InstallLocation, Source, IsSystemComponent) " +
                                 "VALUES ($r,$n,$p,$v,$d,$l,$s,$sc)"))
                {
                    cmd.Transaction = tx;
                    var ps = SoftwareParams.Select(n => cmd.Parameters.Add(n, SqliteType.Text)).ToArray();
                    foreach (var s in result.Software)
                    {
                        object?[] v = [runId, s.DisplayName, s.Publisher, s.DisplayVersion, s.InstallDate?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), s.InstallLocation, s.Source, s.IsSystemComponent ? 1 : 0];
                        for (var i = 0; i < ps.Length; i++)
                        {
                            ps[i].Value = v[i] ?? DBNull.Value;
                        }

                        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                    }
                }

                await using (var cmd = Db.Cmd(c,
                                 "DELETE FROM ScanRuns WHERE Id NOT IN (SELECT Id FROM ScanRuns ORDER BY StartedUtc DESC, Id DESC LIMIT $keep)", ("$keep", Math.Max(1, retention))))
                {
                    cmd.Transaction = tx;
                    await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }

                await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
                return runId;
            }
        }
    }

    public async Task<int> CountAsync(CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "SELECT COUNT(*) FROM ScanRuns");
            return Convert.ToInt32(await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), CultureInfo.InvariantCulture);
        }
    }

    public async Task<(DateTimeOffset StartedUtc, int? Score, ScanMode Mode)?> GetLatestAsync(CancellationToken cancellationToken)
    {
        var c = await db.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (c.ConfigureAwait(false))
        {
            await using var cmd = Db.Cmd(c, "SELECT StartedUtc, SecurityScore, Mode FROM ScanRuns ORDER BY StartedUtc DESC LIMIT 1");
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                return null;
            }

            return (Db.ParseIso(r.GetString(0)), r.IsDBNull(1) ? null : r.GetInt32(1), (ScanMode)r.GetInt32(2));
        }
    }
}
