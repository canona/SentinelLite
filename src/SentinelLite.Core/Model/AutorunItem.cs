namespace SentinelLite.Core.Model;

/// <summary>
/// Một đối tượng chạy ngầm/persistence (tiến trình, service, task, Run key, Startup folder) đã chuẩn hóa
/// để chấm điểm rủi ro thống nhất.
/// </summary>
public sealed record AutorunItem
{
    public required AutorunKind Kind { get; init; }
    /// <summary>Tên hiển thị (tên tiến trình, tên service, đường dẫn task, tên giá trị registry...).</summary>
    public required string Name { get; init; }
    public string? DisplayName { get; init; }
    /// <summary>Đường dẫn file thực thi (đã mở rộng biến môi trường). Null nếu không xác định được.</summary>
    public string? ExecutablePath { get; init; }
    /// <summary>Command-line ĐÃ MASK secret. Không bao giờ lưu bản gốc chưa mask.</summary>
    public string? CommandLineMasked { get; init; }
    /// <summary>Lý do không đọc được command-line (32-bit, protected, không đủ quyền...).</summary>
    public string? CommandLineUnavailableReason { get; init; }
    /// <summary>Với service chạy qua svchost: DLL thật đọc từ Parameters\ServiceDll.</summary>
    public string? ServiceDll { get; init; }
    /// <summary>Tài khoản chạy (LocalSystem, NT AUTHORITY\...) hoặc user sở hữu tiến trình.</summary>
    public string? RunAs { get; init; }
    public int? ProcessId { get; init; }
    public int? ParentProcessId { get; init; }
    public DateTimeOffset? StartTime { get; init; }
    /// <summary>Trạng thái (Running/Stopped...) với service/task.</summary>
    public string? State { get; init; }
    /// <summary>Start type service (Auto/Manual/Disabled...) hoặc trigger task.</summary>
    public string? StartMode { get; init; }
    /// <summary>Vị trí persistence (khóa registry, thư mục startup, đường dẫn task).</summary>
    public string? Location { get; init; }
    /// <summary>Ghi chú khi không đủ quyền đọc. Không coi là rủi ro.</summary>
    public string? AccessNote { get; init; }
}
