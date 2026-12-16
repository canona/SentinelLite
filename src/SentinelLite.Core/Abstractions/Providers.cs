using SentinelLite.Core.Model;

namespace SentinelLite.Core.Abstractions;

/// <summary>Tiến độ quét: bước hiện tại + phần trăm (0–100, null nếu không xác định).</summary>
public sealed record ScanProgress(string Stage, string? Detail, double? Percent);

/// <summary>Nguồn dữ liệu tiến trình/persistence. Hiện thực riêng OS ở Infrastructure, fake ở Tests.</summary>
public interface IAutorunProvider
{
    /// <summary>Tên hiển thị nguồn (vd "Tiến trình", "Dịch vụ").</summary>
    string Name { get; }

    /// <summary>
    /// Liệt kê đối tượng. Lỗi đọc TỪNG mục được ghi vào <see cref="AutorunItem.AccessNote"/>, không ném ra;
    /// chỉ ném khi cả nguồn không dùng được.
    /// </summary>
    Task<IReadOnlyList<AutorunItem>> EnumerateAsync(CancellationToken cancellationToken);
}

/// <summary>Kiểm tra chữ ký số. Không bao giờ trả Unsigned khi kiểm tra lỗi.</summary>
public interface ISignatureVerifier
{
    Task<SignatureInfo> VerifyAsync(string filePath, CancellationToken cancellationToken);
}

/// <summary>Thông tin file đọc nhanh (không băm).</summary>
public sealed record FileStat(string NormalizedPath, long Size, DateTimeOffset LastWriteUtc);

public enum FileAccessOutcome { Ok = 0, NotFound = 1, AccessDenied = 2, Error = 3 }

public sealed record FileStatResult(FileAccessOutcome Outcome, FileStat? Stat, string? Detail);

/// <summary>Đọc kích thước/thời điểm sửa và tính SHA-256 theo quy tắc đường dẫn của OS.</summary>
public interface IFileIdentityProvider
{
    FileStatResult Stat(string filePath);
    Task<string> ComputeSha256Async(string filePath, CancellationToken cancellationToken);
}

/// <summary>Cache chữ ký theo <see cref="FileIdentity"/>. Cache KHÔNG có nghĩa "an toàn vĩnh viễn".</summary>
public interface ISignatureCache
{
    /// <summary>
    /// Đường đi nhanh cho Quét nhanh: tra theo (đường dẫn, kích thước, thời điểm sửa) để khỏi băm lại.
    /// Quét sâu không dùng hàm này (luôn băm và kiểm tra lại).
    /// </summary>
    Task<(FileIdentity Identity, SignatureInfo Signature)?> TryGetByStatAsync(FileStat stat, CancellationToken cancellationToken);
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
