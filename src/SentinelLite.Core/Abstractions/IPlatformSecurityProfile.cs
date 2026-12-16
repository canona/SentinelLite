namespace SentinelLite.Core.Abstractions;

/// <summary>
/// Tri thức bảo mật riêng của hệ điều hành mà <see cref="Risk.RiskEngine"/> cần, tách khỏi Core để
/// Core trung lập nền tảng (Windows: System32, %TEMP%, svchost, powershell -enc…; Linux v2: /usr/bin, /tmp, systemd…).
/// </summary>
public interface IPlatformSecurityProfile
{
    /// <summary>Chuẩn hóa đường dẫn để so sánh/khóa cache/whitelist theo quy tắc của OS (Windows: không phân biệt hoa thường).</summary>
    string NormalizePath(string path);

    /// <summary>Thư mục người dùng thường ghi được, nơi mã độc hay thả file (Windows: %TEMP%, %APPDATA%, C:\Users\Public, Downloads).</summary>
    bool IsUserWritableLocation(string path);

    /// <summary>
    /// Phạm vi rộng hơn <see cref="IsUserWritableLocation"/>: mọi vị trí mà user không đặc quyền kiểm soát được
    /// (Windows: thêm toàn bộ hồ sơ người dùng, C:\Windows\Temp). Dùng cho luật "dịch vụ đặc quyền chạy binary user ghi được".
    /// </summary>
    bool IsUserControlledLocation(string path);

    /// <summary>Đường dẫn hệ thống chuẩn, chỉ quản trị viên ghi được (Windows: %windir%, Program Files).</summary>
    bool IsStandardSystemLocation(string path);

    /// <summary>Tên (không đuôi, chữ thường) của tiến trình hệ thống hay bị giả mạo.</summary>
    IReadOnlyCollection<string> SystemProcessNames { get; }

    /// <summary>File mang tên tiến trình hệ thống <paramref name="processName"/> có nằm đúng vị trí hợp lệ không.</summary>
    bool IsLegitimateSystemProcessLocation(string processName, string path);

    /// <summary>Mô tả các mẫu command-line đáng ngờ khớp với <paramref name="commandLine"/> (rỗng nếu không khớp).</summary>
    IReadOnlyList<string> MatchSuspiciousCommandLine(string commandLine);

    /// <summary>Tài khoản đặc quyền cao nhất của OS (Windows: LocalSystem/SYSTEM).</summary>
    bool IsPrivilegedAccount(string? account);

    /// <summary>Tiến trình lõi tuyệt đối không được kill (vd lsass/csrss/smss/wininit thật, ở đúng vị trí hệ thống).</summary>
    bool IsCriticalProcess(string processName, string? path);

    /// <summary>Tiến trình hệ thống khác (không lõi): cho kill nhưng phải cảnh báo mạnh.</summary>
    bool IsSystemProcess(string processName, string? path);

    /// <summary>Dịch vụ lõi: không cho dừng/vô hiệu hóa vì có thể làm hỏng hệ thống.</summary>
    bool IsCriticalService(string serviceName);

    /// <summary>PID dành riêng của nhân hệ điều hành (không bao giờ được kết thúc).</summary>
    bool IsReservedProcessId(int processId);
}

/// <summary>Nền tảng đang chạy, dùng khi đánh giá cấu hình CPE của NVD (vd. ứng dụng "chạy trên" hệ điều hành X).</summary>
public interface IPlatformIdentity
{
    /// <summary>CPE (thường là <c>part = o</c>) mô tả đúng nền tảng máy đang chạy.</summary>
    bool MatchesRunningPlatform(Vulnerabilities.CpeName cpe);

    /// <summary>Trường <c>target_sw</c> của CPE ứng dụng phù hợp nền tảng đang chạy.</summary>
    bool MatchesTargetSoftware(string targetSoftware);
}

/// <summary>Kho bí mật của hệ điều hành (Windows: Credential Manager). Không bao giờ ghi log giá trị.</summary>
public interface ISecretStore
{
    string? Read(string name);

    void Write(string name, string secret);

    bool Delete(string name);
}