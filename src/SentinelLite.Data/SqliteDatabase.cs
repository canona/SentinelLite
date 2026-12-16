using System.Globalization;
using System.Reflection;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace SentinelLite.Data;

/// <summary>Kết quả khởi tạo DB: phiên bản schema và thông tin khôi phục nếu DB cũ bị hỏng.</summary>
public sealed record DatabaseInitResult(int SchemaVersion, bool RecoveredFromCorruption, string? CorruptBackupPath);

/// <summary>
/// Quản lý file SQLite của app: mở kết nối (WAL + foreign_keys), chạy migration theo version
/// (PRAGMA user_version), phát hiện DB hỏng → đổi tên sang .bak-yyyyMMddHHmmss và tạo mới (không xóa thẳng).
/// </summary>
public sealed class SqliteDatabase
{
    private readonly ILogger _logger;

    public SqliteDatabase(string databasePath, ILogger<SqliteDatabase>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        DatabasePath = Path.GetFullPath(databasePath);
        _logger = (ILogger?)logger ?? NullLogger.Instance;
        ConnectionString = new SqliteConnectionStringBuilder
        {
            DataSource = DatabasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            Pooling = true,
            DefaultTimeout = 15,
        }.ToString();
    }

    public string DatabasePath { get; }

    public string ConnectionString { get; }

    /// <summary>Các migration nhúng trong assembly, sắp theo số thứ tự ở đầu tên file (0001_..., 0002_...).</summary>
    public static IReadOnlyList<(int Version, string Name, string Sql)> LoadMigrations()
    {
        var asm = typeof(SqliteDatabase).Assembly;
        var list = new List<(int, string, string)>();
        foreach (var res in asm.GetManifestResourceNames().Where(n => n.EndsWith(".sql", StringComparison.OrdinalIgnoreCase)))
        {
            // Tên resource: SentinelLite.Data.Migrations.0001_initial.sql
            var file = res["SentinelLite.Data.Migrations.".Length..];
            var digits = new string(file.TakeWhile(char.IsAsciiDigit).ToArray());
            if (digits.Length == 0 || !int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var version))
            {
                throw new InvalidOperationException($"Tên migration không hợp lệ: {file}");
            }

            using var stream = asm.GetManifestResourceStream(res)!;
            using var reader = new StreamReader(stream);
            list.Add((version, file, reader.ReadToEnd()));
        }

        list.Sort((a, b) => a.Item1.CompareTo(b.Item1));
        for (var i = 0; i < list.Count; i++)
        {
            if (list[i].Item1 != i + 1)
            {
                throw new InvalidOperationException("Migration phải đánh số liên tục từ 0001.");
            }
        }

        return list;
    }

    public static int LatestSchemaVersion => LoadMigrations().Count;

    public async Task<DatabaseInitResult> InitializeAsync(Func<DateTimeOffset>? clock = null, CancellationToken cancellationToken = default)
    {
        clock ??= () => DateTimeOffset.Now;
        Directory.CreateDirectory(Path.GetDirectoryName(DatabasePath)!);

        string? backup = null;
        if (File.Exists(DatabasePath) && !await IsHealthyAsync(cancellationToken).ConfigureAwait(false))
        {
            backup = QuarantineCorruptFile(clock());
        }

        int version;
        try
        {
            version = await MigrateAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (SqliteException ex) when (backup is null && IsCorruptionError(ex))
        {
            _logger.LogWarning(ex, "DB hỏng khi migrate, khởi tạo lại.");
            backup = QuarantineCorruptFile(clock());
            version = await MigrateAsync(cancellationToken).ConfigureAwait(false);
        }

        return new DatabaseInitResult(version, backup is not null, backup);
    }

    /// <summary>Mở kết nối mới với PRAGMA bắt buộc. Người gọi chịu trách nhiệm Dispose.</summary>
    public async Task<SqliteConnection> OpenConnectionAsync(CancellationToken cancellationToken = default)
    {
        var conn = new SqliteConnection(ConnectionString);
        try
        {
            await conn.OpenAsync(cancellationToken).ConfigureAwait(false);
            await ExecuteAsync(conn, "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;", cancellationToken).ConfigureAwait(false);
            return conn;
        }
        catch
        {
            await conn.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async Task<int> MigrateAsync(CancellationToken cancellationToken)
    {
        var conn = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (conn.ConfigureAwait(false))
        {
            // WAL là thuộc tính bền của file DB.
            await ExecuteAsync(conn, "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;", cancellationToken).ConfigureAwait(false);

            var current = Convert.ToInt32(await ScalarAsync(conn, "PRAGMA user_version;", cancellationToken).ConfigureAwait(false), CultureInfo.InvariantCulture);
            var migrations = LoadMigrations();
            if (current > migrations.Count)
            {
                throw new InvalidOperationException(
                    $"DB có schema v{current} mới hơn bản app hỗ trợ (v{migrations.Count}). Hãy cập nhật SentinelLite.");
            }

            foreach (var (version, name, sql) in migrations.Where(m => m.Version > current))
            {
                var tx = (SqliteTransaction)await conn.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
                await using (tx.ConfigureAwait(false))
                {
                    await ExecuteAsync(conn, sql, cancellationToken, tx).ConfigureAwait(false);
                    // user_version không nhận tham số; version là số nguyên do ta kiểm soát.
                    await ExecuteAsync(conn, $"PRAGMA user_version = {version.ToString(CultureInfo.InvariantCulture)};", cancellationToken, tx).ConfigureAwait(false);
                    await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
                }

                _logger.LogInformation("Đã áp dụng migration {Name}", name);
                current = version;
            }

            return current;
        }
    }

    private async Task<bool> IsHealthyAsync(CancellationToken cancellationToken)
    {
        try
        {
            var conn = new SqliteConnection(ConnectionString);
            await using (conn.ConfigureAwait(false))
            {
                await conn.OpenAsync(cancellationToken).ConfigureAwait(false);
                var result = await ScalarAsync(conn, "PRAGMA quick_check;", cancellationToken).ConfigureAwait(false) as string;
                return string.Equals(result, "ok", StringComparison.OrdinalIgnoreCase);
            }
        }
        catch (SqliteException ex) when (IsCorruptionError(ex))
        {
            _logger.LogWarning(ex, "Phát hiện DB hỏng.");
            return false;
        }
    }

    private string QuarantineCorruptFile(DateTimeOffset now)
    {
        SqliteConnection.ClearAllPools();
        var stamp = now.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture);
        var backup = $"{DatabasePath}.bak-{stamp}";
        var n = 1;
        while (File.Exists(backup))
        {
            backup = $"{DatabasePath}.bak-{stamp}-{n++}";
        }

        File.Move(DatabasePath, backup);
        foreach (var suffix in new[] { "-wal", "-shm" })
        {
            var side = DatabasePath + suffix;
            if (File.Exists(side))
            {
                File.Move(side, backup + suffix);
            }
        }

        _logger.LogWarning("Đã chuyển DB hỏng sang {Backup}", backup);
        return backup;
    }

    // SQLITE_CORRUPT = 11, SQLITE_NOTADB = 26
    private static bool IsCorruptionError(SqliteException ex) => ex.SqliteErrorCode is 11 or 26;

    internal static async Task ExecuteAsync(SqliteConnection conn, string sql, CancellationToken ct, SqliteTransaction? tx = null)
    {
        var cmd = conn.CreateCommand();
        await using (cmd.ConfigureAwait(false))
        {
            cmd.CommandText = sql;
            cmd.Transaction = tx;
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    internal static async Task<object?> ScalarAsync(SqliteConnection conn, string sql, CancellationToken ct)
    {
        var cmd = conn.CreateCommand();
        await using (cmd.ConfigureAwait(false))
        {
            cmd.CommandText = sql;
            return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        }
    }
}
