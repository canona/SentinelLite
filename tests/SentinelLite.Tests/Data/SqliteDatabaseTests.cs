using Microsoft.Data.Sqlite;
using SentinelLite.Data;

namespace SentinelLite.Tests.Data;

public sealed class SqliteDatabaseTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "SentinelLiteTests", Guid.NewGuid().ToString("N"));

    public SqliteDatabaseTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    private static readonly string[] RequiredTables =
    [
        "FileSignatureCache", "ScanRuns", "Findings", "Whitelist", "SoftwareInventory", "ProductCatalogMeta",
        "CveMatches", "KevEntries", "FeedSyncState", "PatchHistory", "BackupHistory", "AuditLog", "Settings",
    ];

    [Fact]
    public async Task Initialize_creates_all_required_tables_with_wal_and_foreign_keys()
    {
        var db = new SqliteDatabase(Path.Combine(_dir, "a.db"));
        var result = await db.InitializeAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(SqliteDatabase.LatestSchemaVersion, result.SchemaVersion);
        Assert.False(result.RecoveredFromCorruption);

        await using var conn = await db.OpenConnectionAsync(TestContext.Current.CancellationToken);
        var tables = new HashSet<string>(StringComparer.Ordinal);
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table'";
            await using var r = await cmd.ExecuteReaderAsync(TestContext.Current.CancellationToken);
            while (await r.ReadAsync(TestContext.Current.CancellationToken))
            {
                tables.Add(r.GetString(0));
            }
        }

        foreach (var t in RequiredTables)
        {
            Assert.Contains(t, tables);
        }

        Assert.Equal("wal", await ScalarString(conn, "PRAGMA journal_mode;"));
        Assert.Equal("1", await ScalarString(conn, "PRAGMA foreign_keys;"));
    }

    [Fact]
    public async Task Initialize_is_idempotent()
    {
        var db = new SqliteDatabase(Path.Combine(_dir, "b.db"));
        var first = await db.InitializeAsync(cancellationToken: TestContext.Current.CancellationToken);
        var second = await db.InitializeAsync(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(first.SchemaVersion, second.SchemaVersion);
        Assert.False(second.RecoveredFromCorruption);
    }

    [Fact]
    public async Task Foreign_key_cascade_removes_findings_with_scan_run()
    {
        var db = new SqliteDatabase(Path.Combine(_dir, "c.db"));
        await db.InitializeAsync(cancellationToken: TestContext.Current.CancellationToken);
        await using var conn = await db.OpenConnectionAsync(TestContext.Current.CancellationToken);
        await Exec(conn, "INSERT INTO ScanRuns (Id, Mode, StartedUtc, Status, AppVersion) VALUES (1, 0, '2026-12-16T00:00:00Z', 'Completed', '1.0.0');");
        await Exec(conn, "INSERT INTO Findings (ScanRunId, Kind, Name, SignatureStatus, RiskScore, RiskLevel, ReasonsJson) VALUES (1, 0, 'x.exe', 3, 30, 2, '[]');");
        await Exec(conn, "DELETE FROM ScanRuns WHERE Id = 1;");
        Assert.Equal("0", await ScalarString(conn, "SELECT COUNT(*) FROM Findings;"));

        await Assert.ThrowsAsync<SqliteException>(() =>
            Exec(conn, "INSERT INTO Findings (ScanRunId, Kind, Name, SignatureStatus, RiskScore, RiskLevel, ReasonsJson) VALUES (999, 0, 'y', 0, 0, 0, '[]');"));
    }

    [Fact]
    public async Task Corrupt_database_is_quarantined_not_deleted_and_recreated()
    {
        var path = Path.Combine(_dir, "corrupt.db");
        var garbage = new byte[8192];
        new Random(42).NextBytes(garbage);
        await File.WriteAllBytesAsync(path, garbage, TestContext.Current.CancellationToken);

        var db = new SqliteDatabase(path);
        var result = await db.InitializeAsync(() => new DateTimeOffset(2026, 12, 16, 10, 20, 30, TimeSpan.Zero), TestContext.Current.CancellationToken);

        Assert.True(result.RecoveredFromCorruption);
        Assert.NotNull(result.CorruptBackupPath);
        Assert.EndsWith(".bak-20261216102030", result.CorruptBackupPath, StringComparison.Ordinal);
        Assert.Equal(garbage, await File.ReadAllBytesAsync(result.CorruptBackupPath!, TestContext.Current.CancellationToken));
        Assert.Equal(SqliteDatabase.LatestSchemaVersion, result.SchemaVersion);
    }

    [Fact]
    public void Migrations_are_numbered_contiguously()
    {
        var m = SqliteDatabase.LoadMigrations();
        Assert.NotEmpty(m);
        Assert.Equal(Enumerable.Range(1, m.Count), m.Select(x => x.Version));
    }

    private static async Task Exec(SqliteConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<string?> ScalarString(SqliteConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToString(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }
}
