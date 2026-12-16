using System.Text.Json.Serialization;

namespace SentinelLite.Core.Catalog;

/// <summary>
/// Bảng ánh xạ sản phẩm nội bộ (product-catalog.json) đóng gói kèm app.
/// CPE / Winget ID / URL KHÔNG viết theo trí nhớ: mỗi trường có trạng thái kiểm chứng riêng
/// (xem tools/VerifyCatalog.cs). Trường chưa kiểm chứng không được dùng để kết luận hay vá.
/// </summary>
public sealed record ProductCatalog
{
    public const int SupportedSchemaVersion = 1;
    public static readonly TimeSpan StaleAfter = TimeSpan.FromDays(90);

    [JsonPropertyName("schemaVersion")] public required int SchemaVersion { get; init; }
    [JsonPropertyName("catalogVersion")] public required string CatalogVersion { get; init; }
    /// <summary>Ngày phát hành catalog (yyyy-MM-dd). Quá 90 ngày → cảnh báo catalog có thể đã cũ.</summary>
    [JsonPropertyName("releaseDate")] public required DateOnly ReleaseDate { get; init; }
    [JsonPropertyName("products")] public required IReadOnlyList<CatalogProduct> Products { get; init; }

    public bool IsStale(DateTimeOffset utcNow) =>
        utcNow.UtcDateTime.Date - ReleaseDate.ToDateTime(TimeOnly.MinValue) > StaleAfter;
}

public sealed record CatalogProduct
{
    /// <summary>Mã ổn định, kebab-case (vd "google-chrome").</summary>
    [JsonPropertyName("id")] public required string Id { get; init; }
    [JsonPropertyName("name")] public required string Name { get; init; }
    /// <summary>Regex (không phân biệt hoa thường) áp lên DisplayName trong khóa Uninstall.</summary>
    [JsonPropertyName("displayNamePattern")] public required string DisplayNamePattern { get; init; }
    /// <summary>Regex tùy chọn áp lên Publisher. Có thì phải khớp mới được Confirmed.</summary>
    [JsonPropertyName("publisherPattern")] public string? PublisherPattern { get; init; }
    /// <summary>CPE 2.3 cấp sản phẩm, phần version = '*'.</summary>
    [JsonPropertyName("cpe")] public string? Cpe { get; init; }
    /// <summary>Winget Package ID duy nhất (null nếu không có / phụ thuộc nhánh phiên bản).</summary>
    [JsonPropertyName("wingetId")] public string? WingetId { get; init; }
    /// <summary>Winget ID theo tiền tố phiên bản (vd Python "3.12" → "Python.Python.3.12").</summary>
    [JsonPropertyName("wingetIdByVersionPrefix")] public IReadOnlyDictionary<string, string>? WingetIdByVersionPrefix { get; init; }
    [JsonPropertyName("officialUrl")] public string? OfficialUrl { get; init; }
    /// <summary>Kiểu chuẩn hóa phiên bản trước khi so với NVD: dotted | java | office.</summary>
    [JsonPropertyName("versionScheme")] public string VersionScheme { get; init; } = "dotted";
    /// <summary>
    /// false nếu phiên bản đọc từ registry không so được với dải phiên bản của NVD
    /// (vd Office: NVD không ghi dải build). Khi đó tối đa chỉ Probable.
    /// </summary>
    [JsonPropertyName("versionMatchingSupported")] public bool VersionMatchingSupported { get; init; } = true;
    /// <summary>Ecosystem OSV.dev nếu có ánh xạ rõ ràng; null = không dùng OSV.</summary>
    [JsonPropertyName("osvEcosystem")] public string? OsvEcosystem { get; init; }
    [JsonPropertyName("osvPackage")] public string? OsvPackage { get; init; }
    [JsonPropertyName("notes")] public string? Notes { get; init; }
    [JsonPropertyName("verification")] public required CatalogVerification Verification { get; init; }

    /// <summary>Đủ điều kiện kết luận Confirmed: CPE đã kiểm chứng + so phiên bản được.</summary>
    [JsonIgnore]
    public bool CanConfirm => Cpe is not null && Verification.Cpe?.Verified == true && VersionMatchingSupported;

    /// <summary>Trả Winget ID đã kiểm chứng cho phiên bản đang cài, hoặc null (→ không có nút Vá ngay).</summary>
    public string? ResolveVerifiedWingetId(string? installedVersion)
    {
        if (!CanConfirm || Verification.Winget?.Verified != true)
        {
            return null;
        }

        if (WingetId is not null)
        {
            return WingetId;
        }

        if (WingetIdByVersionPrefix is null || string.IsNullOrWhiteSpace(installedVersion))
        {
            return null;
        }

        // Tiền tố dài nhất khớp trước; phải khớp trọn đoạn ("3.1" không khớp "3.12.4").
        return WingetIdByVersionPrefix
            .Where(kv => installedVersion == kv.Key || installedVersion.StartsWith(kv.Key + ".", StringComparison.Ordinal))
            .OrderByDescending(kv => kv.Key.Length)
            .Select(kv => kv.Value)
            .FirstOrDefault();
    }

    [JsonIgnore]
    public string? VerifiedOfficialUrl => Verification.Url?.Verified == true ? OfficialUrl : null;
}

public sealed record CatalogVerification
{
    /// <summary>verified | partial | unverified – tổng hợp từ các trường bên dưới.</summary>
    [JsonPropertyName("status")] public required string Status { get; init; }
    /// <summary>Ngày chạy kiểm chứng gần nhất (yyyy-MM-dd), null nếu chưa từng.</summary>
    [JsonPropertyName("verifiedDate")] public DateOnly? VerifiedDate { get; init; }
    [JsonPropertyName("cpe")] public FieldVerification? Cpe { get; init; }
    [JsonPropertyName("winget")] public FieldVerification? Winget { get; init; }
    [JsonPropertyName("url")] public FieldVerification? Url { get; init; }
}

public sealed record FieldVerification
{
    [JsonPropertyName("verified")] public required bool Verified { get; init; }
    /// <summary>Nguồn kiểm chứng: lệnh đã chạy / endpoint đã gọi + kết quả tóm tắt.</summary>
    [JsonPropertyName("source")] public required string Source { get; init; }
}
