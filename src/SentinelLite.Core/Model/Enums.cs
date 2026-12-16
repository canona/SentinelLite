namespace SentinelLite.Core.Model;

/// <summary>
/// Kết quả kiểm tra chữ ký số (trung lập hệ điều hành). Không bao giờ gộp lỗi kiểm tra thành <see cref="Unsigned"/>.
/// </summary>
public enum SignatureStatus
{
    /// <summary>Chưa kiểm tra / không kiểm tra được (lỗi, timeout, không đủ quyền).</summary>
    Unknown = 0,
    /// <summary>Chữ ký nhúng trong file, hợp lệ.</summary>
    ValidEmbedded = 1,
    /// <summary>Hợp lệ nhờ danh mục chữ ký của hệ điều hành (Windows: catalog .cat; nền tảng khác: CSDL gói đã ký).</summary>
    ValidCatalog = 2,
    /// <summary>Đã kiểm chứng chắc chắn là không có chữ ký (cả nhúng lẫn danh mục).</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1720", Justification = "Tên trạng thái theo đặc tả sản phẩm.")]
    Unsigned = 3,
    /// <summary>Có chữ ký nhưng không hợp lệ (bị sửa, chứng thư thu hồi/không tin cậy...).</summary>
    Invalid = 4,
}

public enum RiskLevel
{
    Safe = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

/// <summary>
/// Nhóm đối tượng chạy ngầm, trung lập hệ điều hành. Cơ chế cụ thể (Run key, Startup folder, systemd, cron…)
/// nằm ở <see cref="AutorunItem.Mechanism"/> do provider của nền tảng điền.
/// </summary>
public enum AutorunKind
{
    Process = 0,
    Service = 1,
    ScheduledTask = 2,
    /// <summary>Mục tự chạy khi đăng nhập/khởi động (Windows: Run/RunOnce, Startup folder).</summary>
    StartupEntry = 3,
}

/// <summary>Mức tin cậy khi đối chiếu phần mềm đã cài với catalog/CVE.</summary>
public enum MatchConfidence
{
    Unknown = 0,
    /// <summary>Khớp tên gần đúng hoặc mục catalog chưa kiểm chứng: "Cần xác minh thủ công".</summary>
    Probable = 1,
    /// <summary>Khớp catalog đã kiểm chứng + đọc được phiên bản: được kết luận và được "Vá ngay".</summary>
    Confirmed = 2,
}

public enum HardeningStatus
{
    /// <summary>Không xác định được (không đủ quyền, API lỗi...).</summary>
    Undetermined = 0,
    Pass = 1,
    Fail = 2,
}

public enum DataSourceKind
{
    CisaKev = 0,
    Nvd = 1,
    Osv = 2,
    NcscVn = 3,
}

public enum ScanMode
{
    Quick = 0,
    Deep = 1,
}
