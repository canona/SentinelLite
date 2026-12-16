namespace SentinelLite.Core.Model;

/// <summary>
/// Một đối tượng chạy ngầm/persistence đã chuẩn hóa để chấm điểm rủi ro thống nhất trên mọi nền tảng.
/// </summary>
public sealed record AutorunItem
{
    public required AutorunKind Kind { get; init; }
    /// <summary>Tên (tên tiến trình, tên service, đường dẫn task, tên mục khởi động...).</summary>
    public required string Name { get; init; }
    public string? DisplayName { get; init; }
    /// <summary>Cơ chế cụ thể của nền tảng, hiển thị cho người dùng (vd "Registry Run – HKLM (64-bit)").</summary>
    public string? Mechanism { get; init; }
    /// <summary>Đường dẫn file thực thi (đã mở rộng biến môi trường). Null nếu không xác định được.</summary>
    public string? ExecutablePath { get; init; }
    /// <summary>Module thực sự được nạp khi host là tiến trình dùng chung (Windows: ServiceDll của svchost).</summary>
    public string? HostedModulePath { get; init; }
    /// <summary>Command-line ĐÃ MASK secret. Không bao giờ lưu bản gốc chưa mask.</summary>
    public string? CommandLineMasked { get; init; }
    /// <summary>Lý do không đọc được command-line (protected, không đủ quyền...). Khi có, không suy diễn rủi ro từ command-line.</summary>
    public string? CommandLineUnavailableReason { get; init; }
    /// <summary>Tài khoản chạy hoặc user sở hữu tiến trình.</summary>
    public string? RunAs { get; init; }
    public int? ProcessId { get; init; }
    public int? ParentProcessId { get; init; }
    public DateTimeOffset? StartTime { get; init; }
    /// <summary>Trạng thái (Running/Stopped/Ready/Disabled...).</summary>
    public string? State { get; init; }
    /// <summary>Kiểu khởi động service hoặc trigger task.</summary>
    public string? StartMode { get; init; }
    /// <summary>Vị trí persistence (khóa registry, thư mục, đường dẫn task...).</summary>
    public string? Location { get; init; }
    /// <summary>Chạy ngầm: service/task/mục khởi động, hoặc tiến trình không có cửa sổ hiển thị.</summary>
    public bool IsBackground { get; init; }
    /// <summary>Ghi chú khi không đủ quyền đọc. Không coi là rủi ro.</summary>
    public string? AccessNote { get; init; }

    /// <summary>File cần kiểm tra chữ ký/đường dẫn: module được host nếu có, ngược lại là file thực thi.</summary>
    public string? EffectiveBinaryPath => HostedModulePath ?? ExecutablePath;
}
