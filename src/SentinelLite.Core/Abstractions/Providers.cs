using SentinelLite.Core.Model;

namespace SentinelLite.Core.Abstractions;

/// <summary>Tiến độ quét: bước hiện tại + phần trăm (0–100, null nếu không xác định).</summary>
public sealed record ScanProgress(string Stage, string? Detail, double? Percent);

/// <summary>Nguồn dữ liệu tiến trình/persistence. Hiện thực Windows ở Infrastructure, fake ở Tests.</summary>
public interface IAutorunProvider
{
    string Name { get; }
    IAsyncEnumerable<AutorunItem> EnumerateAsync(CancellationToken cancellationToken);
}

/// <summary>Kiểm tra chữ ký số (Authenticode nhúng + catalog). Không bao giờ trả Unsigned khi kiểm tra lỗi.</summary>
public interface ISignatureVerifier
{
    Task<SignatureInfo> VerifyAsync(string filePath, CancellationToken cancellationToken);
}

/// <summary>Tính danh tính file (kích thước, thời điểm sửa, SHA-256).</summary>
public interface IFileIdentityProvider
{
    Task<FileIdentity?> GetIdentityAsync(string filePath, CancellationToken cancellationToken);
}

/// <summary>Cache chữ ký theo <see cref="FileIdentity"/>. Cache không có nghĩa "an toàn vĩnh viễn".</summary>
public interface ISignatureCache
{
    Task<SignatureInfo?> TryGetAsync(FileIdentity identity, CancellationToken cancellationToken);
    Task StoreAsync(FileIdentity identity, SignatureInfo info, CancellationToken cancellationToken);
}

public interface ISoftwareInventoryProvider
{
    Task<IReadOnlyList<InstalledSoftware>> GetInstalledSoftwareAsync(CancellationToken cancellationToken);
}

public interface IHardeningProvider
{
    Task<IReadOnlyList<HardeningCheckResult>> CheckAllAsync(IProgress<ScanProgress>? progress, CancellationToken cancellationToken);
}

public interface INetworkProvider
{
    Task<IReadOnlyList<NetworkEndpoint>> GetEndpointsAsync(CancellationToken cancellationToken);
}

/// <summary>Đồng hồ trừu tượng để test thời hạn nonce, tuổi catalog, retention...</summary>
public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemClock : IClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}
