namespace SentinelLite.Core.Model;

/// <summary>Một phần mềm đã cài (Windows: khóa Uninstall; nền tảng khác: trình quản lý gói).</summary>
/// <param name="Source">Nguồn đọc (vd "HKLM 64-bit"), để hiển thị và khử trùng lặp.</param>
/// <param name="IsSystemComponent">Thành phần hệ thống/bản cập nhật, ẩn mặc định.</param>
public sealed record InstalledSoftware(
    string DisplayName,
    string? Publisher,
    string? DisplayVersion,
    DateOnly? InstallDate,
    string? InstallLocation,
    string Source,
    bool IsSystemComponent);

/// <summary>Một mục kiểm tra cấu hình bảo mật.</summary>
public sealed record HardeningCheckResult(
    string Code,
    string Title,
    HardeningStatus Status,
    string Evidence,
    string Remediation,
    bool ManagedByPolicy,
    bool CanAutoFix,
    bool CanRollback);

public enum NetProtocol { Tcp = 0, Udp = 1 }

/// <summary>Một kết nối/cổng mạng từ IP Helper API.</summary>
public sealed record NetworkEndpoint(
    NetProtocol Protocol,
    bool IsIPv6,
    string LocalAddress,
    int LocalPort,
    string? RemoteAddress,
    int? RemotePort,
    string? State,
    int ProcessId,
    string? ProcessName,
    string? ProcessPath);
