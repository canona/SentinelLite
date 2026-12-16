using System.Globalization;
using System.Text.Json;

namespace SentinelLite.Core.Vulnerabilities;

/// <summary>Một CVE từ NVD API 2.0 (đã rút gọn). <see cref="ConfigurationsJson"/> giữ nguyên để đánh giá tại máy.</summary>
public sealed record NvdCveRecord(
    string CveId,
    DateTimeOffset? PublishedUtc,
    DateTimeOffset LastModifiedUtc,
    string? VulnStatus,
    double? CvssScore,
    string? CvssSeverity,
    string? CvssVector,
    string? CvssVersion,
    string? Summary,
    string ConfigurationsJson,
    string? ReferencesJson);

public sealed record NvdPage(int StartIndex, int ResultsPerPage, int TotalResults, IReadOnlyList<NvdCveRecord> Items);

public sealed record NvdCpeMatch(
    bool Vulnerable,
    string Criteria,
    string? VersionStartIncluding,
    string? VersionStartExcluding,
    string? VersionEndIncluding,
    string? VersionEndExcluding);

public sealed record NvdNode(bool IsAnd, bool Negate, IReadOnlyList<NvdCpeMatch> CpeMatch);

public sealed record NvdConfiguration(bool IsAnd, bool Negate, IReadOnlyList<NvdNode> Nodes);

/// <summary>Đọc phản hồi NVD CVE API 2.0. Dữ liệu chỉ được đọc như dữ liệu, không bao giờ thực thi.</summary>
public static class NvdResponseParser
{
    private static readonly string[] MetricPreference = ["cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"];

    public static NvdPage ParsePage(JsonDocument doc)
    {
        ArgumentNullException.ThrowIfNull(doc);
        var root = doc.RootElement;
        var items = new List<NvdCveRecord>();
        if (root.TryGetProperty("vulnerabilities", out var vulns) && vulns.ValueKind == JsonValueKind.Array)
        {
            foreach (var v in vulns.EnumerateArray())
            {
                if (v.TryGetProperty("cve", out var cve) && ParseCve(cve) is { } rec)
                {
                    items.Add(rec);
                }
            }
        }

        return new NvdPage(Int(root, "startIndex"), Int(root, "resultsPerPage"), Int(root, "totalResults"), items);
    }

    public static NvdCveRecord? ParseCve(JsonElement cve)
    {
        var id = Str(cve, "id");
        if (id is null || !id.StartsWith("CVE-", StringComparison.Ordinal) || id.Length > 32)
        {
            return null;
        }

        var lastMod = Time(Str(cve, "lastModified")) ?? DateTimeOffset.MinValue;
        string? summary = null;
        if (cve.TryGetProperty("descriptions", out var descs) && descs.ValueKind == JsonValueKind.Array)
        {
            summary = descs.EnumerateArray().Where(d => Str(d, "lang") == "en").Select(d => Str(d, "value")).FirstOrDefault()
                      ?? descs.EnumerateArray().Select(d => Str(d, "value")).FirstOrDefault();
        }

        var (score, severity, vector, version) = PickCvss(cve);
        var configs = cve.TryGetProperty("configurations", out var c) && c.ValueKind == JsonValueKind.Array ? c.GetRawText() : "[]";
        var refs = cve.TryGetProperty("references", out var r) && r.ValueKind == JsonValueKind.Array ? r.GetRawText() : null;
        return new NvdCveRecord(id, Time(Str(cve, "published")), lastMod, Str(cve, "vulnStatus"), score, severity, vector, version,
            Truncate(summary, 4000), configs, refs);
    }

    private static (double? Score, string? Severity, string? Vector, string? Version) PickCvss(JsonElement cve)
    {
        if (!cve.TryGetProperty("metrics", out var metrics) || metrics.ValueKind != JsonValueKind.Object)
        {
            return default;
        }

        foreach (var name in MetricPreference)
        {
            if (!metrics.TryGetProperty(name, out var arr) || arr.ValueKind != JsonValueKind.Array || arr.GetArrayLength() == 0)
            {
                continue;
            }

            // Ưu tiên đánh giá "Primary" (thường của NVD), nếu không có thì lấy mục đầu.
            var m = arr.EnumerateArray().FirstOrDefault(x => Str(x, "type") == "Primary");
            if (m.ValueKind == JsonValueKind.Undefined)
            {
                m = arr[0];
            }

            if (!m.TryGetProperty("cvssData", out var data))
            {
                continue;
            }

            double? score = data.TryGetProperty("baseScore", out var bs) && bs.TryGetDouble(out var d) ? d : null;
            var sev = Str(data, "baseSeverity") ?? Str(m, "baseSeverity");
            return (score, sev, Str(data, "vectorString"), Str(data, "version"));
        }

        return default;
    }

    public static IReadOnlyList<NvdConfiguration> ParseConfigurations(string json)
    {
        var list = new List<NvdConfiguration>();
        if (string.IsNullOrWhiteSpace(json))
        {
            return list;
        }

        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
        if (doc.RootElement.ValueKind != JsonValueKind.Array)
        {
            return list;
        }

        foreach (var cfg in doc.RootElement.EnumerateArray())
        {
            var nodes = new List<NvdNode>();
            if (cfg.TryGetProperty("nodes", out var ns) && ns.ValueKind == JsonValueKind.Array)
            {
                foreach (var n in ns.EnumerateArray())
                {
                    var matches = new List<NvdCpeMatch>();
                    if (n.TryGetProperty("cpeMatch", out var cms) && cms.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var m in cms.EnumerateArray())
                        {
                            var criteria = Str(m, "criteria");
                            if (criteria is null)
                            {
                                continue;
                            }

                            matches.Add(new NvdCpeMatch(
                                m.TryGetProperty("vulnerable", out var vu) && vu.ValueKind == JsonValueKind.True,
                                criteria,
                                Str(m, "versionStartIncluding"),
                                Str(m, "versionStartExcluding"),
                                Str(m, "versionEndIncluding"),
                                Str(m, "versionEndExcluding")));
                        }
                    }

                    nodes.Add(new NvdNode(IsAnd(n), Bool(n, "negate"), matches));
                }
            }

            list.Add(new NvdConfiguration(IsAnd(cfg), Bool(cfg, "negate"), nodes));
        }

        return list;
    }

    private static bool IsAnd(JsonElement e) => string.Equals(Str(e, "operator"), "AND", StringComparison.OrdinalIgnoreCase);

    private static bool Bool(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

    private static int Int(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.TryGetInt32(out var i) ? i : 0;

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    /// <summary>NVD trả thời gian không kèm múi giờ – là UTC.</summary>
    public static DateTimeOffset? Time(string? s) =>
        s is not null && DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var dt)
            ? new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc))
            : null;

    private static string? Truncate(string? s, int max) => s is null || s.Length <= max ? s : s[..max] + "…";
}
