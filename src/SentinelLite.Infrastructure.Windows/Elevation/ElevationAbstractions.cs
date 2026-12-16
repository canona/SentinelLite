namespace SentinelLite.Infrastructure.Windows.Elevation;

/// <summary>Đọc file lệnh (rồi xóa ngay) và ghi file kết quả trong thư mục Elevation, chống reparse point/hard link.</summary>
public interface IElevationFileSystem
{
    /// <summary>Đọc nội dung file lệnh và xóa file ngay sau khi đọc. Trả null + lý do nếu đường dẫn/file không đạt kiểm tra.</summary>
    byte[]? ReadAndDeleteRequest(string requestPath, out string? failureReason);

    /// <summary>Ghi file kết quả <c>res-{nonce}.json</c> cạnh file lệnh (CREATE_NEW, không đi theo reparse point).</summary>
    bool TryWriteResult(string nonce, byte[] content, out string? failureReason);
}

/// <summary>Sổ nonce đã dùng (mỗi nonce chỉ được thực thi một lần).</summary>
public interface INonceLedger
{
    /// <summary>Ghi nhận nonce; trả false nếu nonce đã được dùng trước đó.</summary>
    bool TryConsume(string nonce, DateTimeOffset utcNow);
}

/// <summary>Hộp thoại xác nhận cuối do CHÍNH tiến trình elevated hiển thị.</summary>
public interface IElevationPrompt
{
    bool Confirm(string title, string message);
}

public sealed record ElevatedProcessInfo(int ProcessId, long StartTimeFileTimeUtc, string ImagePath, string Name);

public sealed record ElevatedServiceInfo(string Name, string DisplayName, string StartType, string State);

/// <summary>Kết quả một thao tác hệ thống trong tiến trình elevated.</summary>
public sealed record OperationOutcome(bool Success, string Message, string? BackupPath = null, bool RestartRequired = false, string? PreviousState = null)
{
    public static OperationOutcome Fail(string message) => new(false, message);
}

/// <summary>
/// Thao tác thay đổi hệ thống thật (chỉ chạy trong tiến trình elevated). Test chỉ dùng bản giả –
/// không bao giờ chạy kill/disable/hardening/patch thật trên máy người dùng.
/// </summary>
public interface IElevatedOperations
{
    ElevatedProcessInfo? GetProcess(int processId);

    /// <summary>Kết thúc tiến trình sau khi kiểm chứng lại (trên cùng handle) PID + start time + path.</summary>
    OperationOutcome KillProcess(int processId, long startTimeFileTimeUtc, string imagePath);

    ElevatedServiceInfo? GetService(string serviceName);

    OperationOutcome StopService(string serviceName);

    /// <summary>Đổi start type; <see cref="OperationOutcome.PreviousState"/> = start type cũ để hoàn tác.</summary>
    OperationOutcome SetServiceStartType(string serviceName, string startType);

    /// <summary>PID sở hữu kết nối TCP IPv4 (null nếu kết nối không còn).</summary>
    int? FindTcpConnectionOwner(string localAddress, int localPort, string remoteAddress, int remotePort);

    OperationOutcome CloseTcpConnection(string localAddress, int localPort, string remoteAddress, int remotePort);

    OperationOutcome ApplyHardening(HardeningCode code);

    OperationOutcome RollbackHardening(HardeningCode code, string backupFile);

    OperationOutcome InstallWindowsUpdates(IReadOnlyList<string> updateIds);
}

/// <summary>Các giá trị start type dịch vụ được phép trong file lệnh.</summary>
public static class ServiceStartTypes
{
    public const string Automatic = "Automatic";
    public const string AutomaticDelayed = "AutomaticDelayed";
    public const string Manual = "Manual";
    public const string Disabled = "Disabled";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { Automatic, AutomaticDelayed, Manual, Disabled };
}
