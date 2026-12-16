namespace SentinelLite.Infrastructure.Windows.Elevation;

/// <summary>
/// Allowlist CỐ ĐỊNH các hành động được phép chạy qua tiến trình nâng quyền.
/// Tiến trình elevated từ chối mọi giá trị ngoài enum này. Không có hành động "chạy lệnh tùy ý".
/// </summary>
public enum ElevatedActionKind
{
    KillProcess = 1,
    StopService = 2,
    DisableService = 3,
    RestoreService = 4,
    ApplyHardening = 5,
    RollbackHardening = 6,
    CloseTcpConnection = 7,
    InstallWindowsUpdates = 8,
}

/// <summary>Mã hardening cố định được phép. Không nhận mã khác từ file lệnh.</summary>
public enum HardeningCode
{
    DisableSmbV1 = 1,
    BlockRdpExternal = 2,
    EnableUac = 3,
}

/// <summary>
/// File lệnh JSON gửi cho tiến trình elevated. Nằm ở thư mục user ghi được → KHÔNG tin cậy;
/// tiến trình elevated tự kiểm chứng lại toàn bộ (schema chặt, nonce dùng một lần, hạn 2 phút,
/// kiểm chứng lại đối tượng tại thời điểm thực thi, tự hiện hộp thoại xác nhận cuối).
/// </summary>
public sealed record ElevatedActionRequest
{
    public const int CurrentSchemaVersion = 1;
    public static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(2);

    public required int SchemaVersion { get; init; }
    /// <summary>Nonce ngẫu nhiên 32 byte (base64url), dùng một lần.</summary>
    public required string Nonce { get; init; }
    public required DateTimeOffset CreatedUtc { get; init; }
    public required ElevatedActionKind Action { get; init; }

    // Tham số theo từng loại hành động. Chỉ trường phù hợp với Action được phép khác null.
    public int? ProcessId { get; init; }
    /// <summary>Thời điểm khởi động tiến trình (FILETIME UTC) – chống PID reuse.</summary>
    public long? ProcessStartTimeFileTimeUtc { get; init; }
    public string? ProcessImagePath { get; init; }
    public string? ServiceName { get; init; }
    /// <summary>Start type cần khôi phục (RestoreService): Automatic/Manual/Disabled/AutomaticDelayed.</summary>
    public string? ServiceStartType { get; init; }
    public HardeningCode? Hardening { get; init; }
    /// <summary>Đường dẫn file backup JSON (RollbackHardening) – phải nằm trong thư mục Backups của app.</summary>
    public string? BackupFile { get; init; }
    public string? LocalAddress { get; init; }
    public int? LocalPort { get; init; }
    public string? RemoteAddress { get; init; }
    public int? RemotePort { get; init; }
    /// <summary>Danh sách UpdateID WUA người dùng đã xác nhận (InstallWindowsUpdates).</summary>
    public IReadOnlyList<string>? UpdateIds { get; init; }
}

/// <summary>Kết quả do tiến trình elevated ghi ra; app chính kiểm tra nonce trước khi tin.</summary>
public sealed record ElevatedActionResult
{
    public required string Nonce { get; init; }
    public required ElevatedActionKind Action { get; init; }
    public required bool Success { get; init; }
    public required int ExitCode { get; init; }
    public string? Message { get; init; }
    public string? BackupPath { get; init; }
    public bool RestartRequired { get; init; }
    /// <summary>Trạng thái trước khi đổi (vd. start type cũ của dịch vụ) để hoàn tác.</summary>
    public string? PreviousState { get; init; }
    public DateTimeOffset CompletedUtc { get; init; }
}

/// <summary>Mã thoát của nhánh --elevated-action.</summary>
public static class ElevatedExitCodes
{
    public const int Success = 0;
    public const int Failed = 1;
    public const int InvalidRequest = 2;
    public const int Expired = 3;
    public const int UserCancelled = 4;
    public const int TargetMismatch = 5;
    public const int Blocked = 6;
}
