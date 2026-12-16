namespace SentinelLite.Data;

/// <summary>Vị trí dữ liệu cục bộ: %LocalAppData%\SentinelLite\ (DB, log, backup, tạm cho elevator).</summary>
public sealed class AppPaths
{
    public AppPaths(string? root = null)
    {
        Root = root ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelLite");
    }

    public string Root { get; }

    public string DatabaseFile => Path.Combine(Root, "sentinellite.db");

    public string LogDirectory => Path.Combine(Root, "Logs");

    public string BackupDirectory => Path.Combine(Root, "Backups");

    /// <summary>File lệnh/kết quả trao đổi với tiến trình elevated (không tin cậy, xóa ngay sau khi đọc).</summary>
    public string ElevationDirectory => Path.Combine(Root, "Elevation");

    public string ReportsDirectory => Path.Combine(Root, "Reports");

    public void EnsureCreated()
    {
        foreach (var d in new[] { Root, LogDirectory, BackupDirectory, ElevationDirectory, ReportsDirectory })
        {
            Directory.CreateDirectory(d);
        }
    }
}
