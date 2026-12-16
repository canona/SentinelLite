namespace SentinelLite.Core.Model;

/// <summary>
/// Khóa nhận diện một file: đường dẫn chuẩn hóa + kích thước + thời điểm sửa + SHA-256.
/// Đường dẫn do <see cref="Abstractions.IPlatformSecurityProfile.NormalizePath"/> chuẩn hóa theo quy tắc của hệ điều hành
/// (Windows không phân biệt hoa thường; Linux có phân biệt) nên Core chỉ so sánh ordinal.
/// </summary>
public sealed record FileIdentity(string NormalizedPath, long Size, DateTimeOffset LastWriteUtc, string Sha256);

/// <summary>Kết quả kiểm tra chữ ký của một file.</summary>
/// <param name="IsOsVendorSigner">Chữ ký hợp lệ của chính nhà phát hành hệ điều hành (Windows: Microsoft).</param>
/// <param name="NotAccessible">Không đọc được file vì quyền/khóa – không được coi là rủi ro.</param>
public sealed record SignatureInfo(
    SignatureStatus Status,
    string? SignerSubject,
    bool IsOsVendorSigner,
    string? Detail,
    bool NotAccessible = false)
{
    public static SignatureInfo Inaccessible(string reason) => new(SignatureStatus.Unknown, null, false, reason, NotAccessible: true);

    public static SignatureInfo Error(string reason) => new(SignatureStatus.Unknown, null, false, reason);

    public bool IsValid => Status is SignatureStatus.ValidEmbedded or SignatureStatus.ValidCatalog;
}
