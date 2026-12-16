using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelLite.Core.Vulnerabilities;

namespace SentinelLite.Core.ThreatIntel;

/// <summary>NVD CVE API 2.0 theo <c>virtualMatchString</c> (quyết định D4), có phân trang, đồng bộ tăng dần, giới hạn tần suất, thử lại.</summary>
public sealed class NvdClient(SafeHttpClient http, SlidingWindowRateLimiter limiter, Func<string?> apiKey, ILogger<NvdClient>? logger = null)
{
    public const string BaseUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    public const int PageSize = 1000;
    public static readonly TimeSpan MaxLastModWindow = TimeSpan.FromDays(120);
    private static readonly HttpFetchPolicy Policy = new(64L * 1024 * 1024, ["application/json"], TimeSpan.FromSeconds(120));
    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;

    public Func<TimeSpan, CancellationToken, Task> Delay { get; init; } = Task.Delay;

    public static Uri BuildUri(string cpe, int startIndex, DateTimeOffset? lastModStart, DateTimeOffset? lastModEnd)
    {
        var q = $"{BaseUrl}?virtualMatchString={Uri.EscapeDataString(cpe)}&resultsPerPage={PageSize}&startIndex={startIndex}";
        if (lastModStart is { } s && lastModEnd is { } e)
        {
            q += $"&lastModStartDate={Uri.EscapeDataString(Iso(s))}&lastModEndDate={Uri.EscapeDataString(Iso(e))}";
        }

        return new Uri(q);
    }

    private static string Iso(DateTimeOffset d) => d.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff", CultureInfo.InvariantCulture) + "+00:00";

    /// <summary>
    /// Đồng bộ một CPE. <paramref name="lastSyncUtc"/> null hoặc quá 120 ngày → tải toàn bộ; ngược lại chỉ tải CVE sửa đổi từ lần trước.
    /// Mỗi trang được giao cho <paramref name="onPage"/> để lưu ngay (giữ RAM thấp). Trả tổng số CVE NVD báo.
    /// </summary>
    public async Task<(int Total, bool Full)> SyncCpeAsync(string cpe, DateTimeOffset? lastSyncUtc, DateTimeOffset nowUtc,
        Func<NvdPage, Task> onPage, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onPage);
        var full = lastSyncUtc is null || nowUtc - lastSyncUtc.Value > MaxLastModWindow - TimeSpan.FromDays(1);
        DateTimeOffset? from = full ? null : lastSyncUtc!.Value - TimeSpan.FromHours(1);
        DateTimeOffset? to = full ? null : nowUtc;
        var start = 0;
        var total = 0;
        do
        {
            var page = await GetPageAsync(BuildUri(cpe, start, from, to), cancellationToken).ConfigureAwait(false);
            total = page.TotalResults;
            await onPage(page).ConfigureAwait(false);
            if (page.ResultsPerPage <= 0 || page.Items.Count == 0)
            {
                break;
            }

            start += page.ResultsPerPage;
        }
        while (start < total);

        return (total, full);
    }

    private async Task<NvdPage> GetPageAsync(Uri uri, CancellationToken ct)
    {
        var headers = apiKey() is { Length: > 0 } key ? new Dictionary<string, string> { ["apiKey"] = key } : null;
        for (var attempt = 1; ; attempt++)
        {
            await limiter.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var bytes = await http.GetBytesAsync(uri, Policy, headers, ct).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 64 });
                return NvdResponseParser.ParsePage(doc);
            }
            catch (FeedHttpException ex) when (attempt < 4 && (ex.Status is null or HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable or HttpStatusCode.BadGateway or HttpStatusCode.GatewayTimeout))
            {
                var wait = TimeSpan.FromSeconds(6 * Math.Pow(2, attempt - 1));
                _logger.LogWarning("NVD lỗi tạm thời ({Message}), thử lại sau {Seconds}s", ex.Message, wait.TotalSeconds);
                await Delay(wait, ct).ConfigureAwait(false);
            }
            catch (HttpRequestException ex) when (attempt < 4)
            {
                _logger.LogWarning("NVD lỗi mạng ({Message}), thử lại", ex.Message);
                await Delay(TimeSpan.FromSeconds(6 * attempt), ct).ConfigureAwait(false);
            }
        }
    }
}

public sealed record KevEntry(
    string CveId,
    string? VendorProject,
    string? Product,
    string? VulnerabilityName,
    DateOnly? DateAdded,
    string? ShortDescription,
    string? RequiredAction,
    DateOnly? DueDate,
    string? KnownRansomwareCampaignUse);

public sealed record KevCatalog(string? CatalogVersion, DateTimeOffset? DateReleased, IReadOnlyList<KevEntry> Entries);

/// <summary>CISA Known Exploited Vulnerabilities (JSON, ≤ 10 MB).</summary>
public sealed class KevClient(SafeHttpClient http)
{
    public static readonly Uri FeedUri = new("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
    private static readonly HttpFetchPolicy Policy = new(10L * 1024 * 1024, ["application/json"], TimeSpan.FromSeconds(60));

    public async Task<KevCatalog> FetchAsync(CancellationToken cancellationToken) =>
        Parse(await http.GetBytesAsync(FeedUri, Policy, null, cancellationToken).ConfigureAwait(false));

    public static KevCatalog Parse(ReadOnlySpan<byte> json)
    {
        var reader = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = 16 });
        using var doc = JsonDocument.ParseValue(ref reader);
        var root = doc.RootElement;
        var list = new List<KevEntry>();
        if (root.TryGetProperty("vulnerabilities", out var arr) && arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var v in arr.EnumerateArray())
            {
                var id = S(v, "cveID");
                if (id is null || !id.StartsWith("CVE-", StringComparison.Ordinal) || id.Length > 32)
                {
                    continue;
                }

                list.Add(new KevEntry(id, S(v, "vendorProject"), S(v, "product"), S(v, "vulnerabilityName"), D(S(v, "dateAdded")),
                    S(v, "shortDescription"), S(v, "requiredAction"), D(S(v, "dueDate")), S(v, "knownRansomwareCampaignUse")));
            }
        }

        DateTimeOffset? released = DateTimeOffset.TryParse(S(root, "dateReleased"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var r) ? r : null;
        return new KevCatalog(S(root, "catalogVersion"), released, list);
    }

    private static string? S(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static DateOnly? D(string? s) => DateOnly.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;
}

public sealed record FeedItem(string Id, string Title, string? Link, DateTimeOffset? PublishedUtc, string? Summary);

/// <summary>
/// Feed RSS 2.0 / Atom do người dùng cấu hình (NCSC). XML đọc với DTD bị cấm và không resolver (chặn XXE/billion laughs),
/// giới hạn 2 MB. Nội dung chỉ để hiển thị dạng văn bản; liên kết chỉ nhận http/https.
/// </summary>
public static partial class FeedParser
{
    public const long MaxBytes = 2L * 1024 * 1024;
    public static readonly HttpFetchPolicy Policy = new(MaxBytes, ["application/rss+xml", "application/atom+xml", "application/xml", "text/xml"], TimeSpan.FromSeconds(30));

    private static readonly XNamespace Atom = "http://www.w3.org/2005/Atom";

    [GeneratedRegex("<[^>]*>", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Tags();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Spaces();

    public static XmlReaderSettings SecureSettings => new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        MaxCharactersInDocument = 8 * 1024 * 1024,
        MaxCharactersFromEntities = 0,
        IgnoreComments = true,
        IgnoreProcessingInstructions = true,
    };

    public static IReadOnlyList<FeedItem> Parse(byte[] xml, int maxItems = 200)
    {
        ArgumentNullException.ThrowIfNull(xml);
        using var ms = new MemoryStream(xml);
        using var reader = XmlReader.Create(ms, SecureSettings);
        var doc = XDocument.Load(reader, LoadOptions.None);
        var root = doc.Root ?? throw new XmlException("Feed rỗng.");
        var items = new List<FeedItem>();

        if (root.Name.LocalName == "rss")
        {
            foreach (var it in root.Elements("channel").Elements("item").Take(maxItems))
            {
                var link = SafeLink(it.Element("link")?.Value);
                var title = Clean(it.Element("title")?.Value) ?? "(không tiêu đề)";
                var id = it.Element("guid")?.Value?.Trim() is { Length: > 0 } g ? g : link ?? title;
                items.Add(new FeedItem(Trunc(id, 512)!, Trunc(title, 512)!, link, Date(it.Element("pubDate")?.Value), Trunc(Clean(it.Element("description")?.Value), 2000)));
            }
        }
        else if (root.Name == Atom + "feed")
        {
            foreach (var e in root.Elements(Atom + "entry").Take(maxItems))
            {
                var link = SafeLink(e.Elements(Atom + "link").FirstOrDefault(l => (string?)l.Attribute("rel") is null or "alternate")?.Attribute("href")?.Value);
                var title = Clean(e.Element(Atom + "title")?.Value) ?? "(không tiêu đề)";
                var id = e.Element(Atom + "id")?.Value?.Trim() is { Length: > 0 } g ? g : link ?? title;
                items.Add(new FeedItem(Trunc(id, 512)!, Trunc(title, 512)!, link,
                    Date(e.Element(Atom + "published")?.Value ?? e.Element(Atom + "updated")?.Value),
                    Trunc(Clean(e.Element(Atom + "summary")?.Value ?? e.Element(Atom + "content")?.Value), 2000)));
            }
        }
        else
        {
            throw new XmlException("Không phải RSS 2.0 hoặc Atom.");
        }

        return items;
    }

    private static string? SafeLink(string? s) =>
        Uri.TryCreate(s?.Trim(), UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp) ? u.AbsoluteUri : null;

    private static string? Clean(string? s)
    {
        if (string.IsNullOrWhiteSpace(s))
        {
            return null;
        }

        try
        {
            return WebUtility.HtmlDecode(Spaces().Replace(Tags().Replace(s, " "), " ")).Trim();
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }

    private static string? Trunc(string? s, int max) => s is null || s.Length <= max ? s : s[..max] + "…";

    private static DateTimeOffset? Date(string? s) =>
        DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d) ? d : null;
}
