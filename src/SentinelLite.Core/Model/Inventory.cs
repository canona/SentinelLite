namespace SentinelLite.Core.Model;

/// <summary>Một phần mềm đã cài đọc từ khóa Uninstall.</summary>
public sealed record InstalledSoftware(
    string DisplayName,
    string? Publisher,
    string? DisplayVersion,
    DateOnly? InstallDate,
    string? InstallLocation,
    string RegistrySource,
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
