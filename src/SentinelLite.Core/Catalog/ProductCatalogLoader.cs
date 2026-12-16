using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SentinelLite.Core.Catalog;

public sealed record CatalogValidationIssue(string ProductId, string Message, bool IsError);

public static class ProductCatalogLoader
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    public static ProductCatalog Parse(string json)
    {
        var catalog = JsonSerializer.Deserialize<ProductCatalog>(json, JsonOptions)
            ?? throw new InvalidDataException("product-catalog.json rỗng.");
        return catalog;
    }

    public static async Task<ProductCatalog> LoadAsync(string path, CancellationToken cancellationToken)
    {
        var stream = File.OpenRead(path);
        await using (stream.ConfigureAwait(false))
        {
            return await JsonSerializer.DeserializeAsync<ProductCatalog>(stream, JsonOptions, cancellationToken).ConfigureAwait(false)
                ?? throw new InvalidDataException("product-catalog.json rỗng.");
        }
    }

    public static string Serialize(ProductCatalog catalog) => JsonSerializer.Serialize(catalog, JsonOptions);

    private static readonly Regex IdRegex = new("^[a-z0-9]+(-[a-z0-9]+)*$", RegexOptions.CultureInvariant);
    // CPE 2.3 formatted string cấp ứng dụng: cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*
    private static readonly Regex CpeRegex = new(
        @"^cpe:2\.3:a:(?:[^:\\]|\\.)+:(?:[^:\\]|\\.)+:\*:\*:\*:\*:\*:\*:\*:\*$", RegexOptions.CultureInvariant);
    // Package ID: chỉ ký tự an toàn – không khoảng trắng, không ký tự shell. Ràng buộc riêng của từng
    // trình quản lý gói (vd winget dạng Publisher.Package) do Infrastructure của nền tảng kiểm lại trước khi chạy.
    private static readonly Regex PackageIdRegex = new(@"^[A-Za-z0-9][A-Za-z0-9\-_+.]*[A-Za-z0-9+]$", RegexOptions.CultureInvariant);
    private static readonly Regex ManagerRegex = new("^[a-z0-9-]+$", RegexOptions.CultureInvariant);
    private static readonly HashSet<string> VersionSchemes = new(StringComparer.Ordinal) { "dotted", "java", "office" };
    private static readonly HashSet<string> StatusValues = new(StringComparer.Ordinal) { "verified", "partial", "unverified" };

    /// <summary>Kiểm tra schema + ràng buộc nghiệp vụ. Trả về danh sách lỗi/cảnh báo (rỗng = hợp lệ).</summary>
    public static IReadOnlyList<CatalogValidationIssue> Validate(ProductCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        var issues = new List<CatalogValidationIssue>();
        void Error(string id, string msg) => issues.Add(new(id, msg, true));

        if (catalog.SchemaVersion != ProductCatalog.SupportedSchemaVersion)
        {
            Error("*", $"schemaVersion {catalog.SchemaVersion} không được hỗ trợ.");
        }

        if (string.IsNullOrWhiteSpace(catalog.CatalogVersion))
        {
            Error("*", "Thiếu catalogVersion.");
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        var patterns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var packageIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var p in catalog.Products)
        {
            var id = p.Id ?? "?";
            if (!IdRegex.IsMatch(id)) Error(id, "id phải là kebab-case [a-z0-9-].");
            if (!ids.Add(id)) Error(id, "Trùng id.");
            if (string.IsNullOrWhiteSpace(p.Name)) Error(id, "Thiếu name.");

            if (string.IsNullOrWhiteSpace(p.DisplayNamePattern))
            {
                Error(id, "Thiếu displayNamePattern.");
            }
            else
            {
                if (!patterns.Add(p.DisplayNamePattern)) Error(id, "Trùng displayNamePattern với sản phẩm khác.");
                if (!TryCompile(p.DisplayNamePattern)) Error(id, "displayNamePattern không phải regex hợp lệ.");
                if (!p.DisplayNamePattern.StartsWith('^')) Error(id, "displayNamePattern phải neo đầu chuỗi (^) để tránh khớp lẫn.");
            }

            if (p.PublisherPattern is not null && !TryCompile(p.PublisherPattern))
            {
                Error(id, "publisherPattern không phải regex hợp lệ.");
            }

            if (p.Cpe is not null && !CpeRegex.IsMatch(p.Cpe))
            {
                Error(id, "cpe phải có dạng cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*.");
            }

            foreach (var (manager, pkg) in EnumeratePackageIds(p))
            {
                if (!ManagerRegex.IsMatch(manager)) Error(id, $"Tên trình quản lý gói '{manager}' không hợp lệ.");
                if (!PackageIdRegex.IsMatch(pkg)) Error(id, $"Package ID '{pkg}' ({manager}) chứa ký tự không hợp lệ.");
                if (!packageIds.Add(manager + "|" + pkg)) Error(id, $"Trùng Package ID '{pkg}' ({manager}).");
            }

            if (p.PackageIds is not null && p.PackageIdsByVersionPrefix is not null &&
                p.PackageIds.Keys.Intersect(p.PackageIdsByVersionPrefix.Keys, StringComparer.Ordinal).Any())
            {
                Error(id, "Mỗi trình quản lý gói chỉ dùng một trong packageIds hoặc packageIdsByVersionPrefix.");
            }

            if (p.OfficialUrl is not null &&
                (!Uri.TryCreate(p.OfficialUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps))
            {
                Error(id, "officialUrl phải là URL HTTPS tuyệt đối.");
            }

            if (!VersionSchemes.Contains(p.VersionScheme)) Error(id, $"versionScheme '{p.VersionScheme}' không hỗ trợ.");
            if ((p.OsvEcosystem is null) != (p.OsvPackage is null)) Error(id, "osvEcosystem và osvPackage phải cùng có hoặc cùng trống.");

            ValidateVerification(p, issues);
        }

        return issues;
    }

    private static void ValidateVerification(CatalogProduct p, List<CatalogValidationIssue> issues)
    {
        var v = p.Verification;
        if (v is null)
        {
            issues.Add(new(p.Id, "Thiếu verification.", true));
            return;
        }

        if (!StatusValues.Contains(v.Status)) issues.Add(new(p.Id, $"verification.status '{v.Status}' không hợp lệ.", true));

        var anyVerified = v.Cpe?.Verified == true || v.Url?.Verified == true || (v.Packages?.Values.Any(x => x.Verified) ?? false);
        if (anyVerified && v.VerifiedDate is null)
        {
            issues.Add(new(p.Id, "Có trường đã kiểm chứng nhưng thiếu verifiedDate.", true));
        }

        // Không được đánh dấu kiểm chứng cho trường không tồn tại.
        if (v.Cpe?.Verified == true && p.Cpe is null) issues.Add(new(p.Id, "verification.cpe=true nhưng không có cpe.", true));
        var managers = Managers(p).ToHashSet(StringComparer.Ordinal);
        foreach (var (manager, fv) in v.Packages ?? new Dictionary<string, FieldVerification>())
        {
            if (fv.Verified && !managers.Contains(manager))
            {
                issues.Add(new(p.Id, $"verification.packages.{manager}=true nhưng không có Package ID cho '{manager}'.", true));
            }
        }

        if (v.Url?.Verified == true && p.OfficialUrl is null) issues.Add(new(p.Id, "verification.url=true nhưng không có officialUrl.", true));

        foreach (var f in new[] { v.Cpe, v.Url }.Concat(v.Packages?.Values ?? []))
        {
            if (f is { Verified: true } && string.IsNullOrWhiteSpace(f.Source))
            {
                issues.Add(new(p.Id, "Trường đã kiểm chứng phải ghi nguồn kiểm chứng.", true));
            }
        }

        var expected = ComputeStatus(p);
        if (!string.Equals(v.Status, expected, StringComparison.Ordinal))
        {
            issues.Add(new(p.Id, $"verification.status phải là '{expected}' theo các trường đã kiểm chứng.", true));
        }
    }

    /// <summary>verified: mọi trường đang có đều đã kiểm chứng; unverified: không trường nào; còn lại partial.</summary>
    public static string ComputeStatus(CatalogProduct p)
    {
        ArgumentNullException.ThrowIfNull(p);
        var present = new List<bool>();
        if (p.Cpe is not null) present.Add(p.Verification?.Cpe?.Verified == true);
        foreach (var manager in Managers(p))
        {
            present.Add(p.Verification?.Packages is { } pk && pk.TryGetValue(manager, out var fv) && fv.Verified);
        }

        if (p.OfficialUrl is not null) present.Add(p.Verification?.Url?.Verified == true);
        if (present.Count == 0 || present.All(x => !x)) return "unverified";
        return present.All(x => x) ? "verified" : "partial";
    }

    /// <summary>Mọi (trình quản lý gói, Package ID) khai báo trong sản phẩm.</summary>
    public static IEnumerable<(string Manager, string Id)> EnumeratePackageIds(CatalogProduct p)
    {
        ArgumentNullException.ThrowIfNull(p);
        foreach (var (m, id) in p.PackageIds ?? new Dictionary<string, string>())
        {
            yield return (m, id);
        }

        foreach (var (m, map) in p.PackageIdsByVersionPrefix ?? new Dictionary<string, IReadOnlyDictionary<string, string>>())
        {
            foreach (var id in map.Values)
            {
                yield return (m, id);
            }
        }
    }

    public static IEnumerable<string> Managers(CatalogProduct p)
    {
        ArgumentNullException.ThrowIfNull(p);
        return (p.PackageIds?.Keys ?? []).Concat(p.PackageIdsByVersionPrefix?.Keys ?? []).Distinct(StringComparer.Ordinal);
    }

    private static bool TryCompile(string pattern)
    {
        try
        {
            _ = new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
