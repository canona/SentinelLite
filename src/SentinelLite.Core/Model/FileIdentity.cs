namespace SentinelLite.Core.Model;

/// <summary>
/// Khóa nhận diện một file trên đĩa: đường dẫn chuẩn hóa + kích thước + thời điểm sửa + SHA-256.
/// Dùng làm khóa cache chữ ký và khóa whitelist.
/// </summary>
public sealed record FileIdentity(string NormalizedPath, long Size, DateTimeOffset LastWriteUtc, string Sha256)
{
    public static string NormalizePath(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var full = Path.GetFullPath(path.Trim().Trim('"'));
        return full.ToUpperInvariant();
    }
}

/// <summary>Kết quả kiểm tra chữ ký của một file.</summary>
public sealed record SignatureInfo(
    SignatureStatus Status,
    string? SignerSubject,
    bool IsMicrosoftSigner,
    string? Detail);
