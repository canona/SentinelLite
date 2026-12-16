using System.Text.RegularExpressions;
using SentinelLite.Core.Catalog;
using SentinelLite.Core.Model;

namespace SentinelLite.Core.Vulnerabilities;

public sealed record SoftwareMatch(InstalledSoftware Software, CatalogProduct Product, MatchConfidence Confidence, NormalizedVersion? Version, string? Reason);

/// <summary>
/// Đối chiếu phần mềm đã cài với catalog. Confirmed chỉ khi: tên khớp, nhà phát hành khớp (nếu catalog có),
/// CPE đã kiểm chứng, sản phẩm hỗ trợ so phiên bản và đọc được phiên bản. Còn lại là Probable kèm lý do.
/// </summary>
public sealed class SoftwareMatcher
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);
    private readonly List<(CatalogProduct Product, Regex Name, Regex? Publisher)> _rules;

    public SoftwareMatcher(ProductCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        _rules = catalog.Products.Select(p => (p,
            new Regex(p.DisplayNamePattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
            p.PublisherPattern is null ? null : new Regex(p.PublisherPattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout)))
            .ToList();
    }

    public IReadOnlyList<SoftwareMatch> Match(IEnumerable<InstalledSoftware> software)
    {
        ArgumentNullException.ThrowIfNull(software);
        var result = new List<SoftwareMatch>();
        foreach (var sw in software)
        {
            if (Match(sw) is { } m)
            {
                result.Add(m);
            }
        }

        return result;
    }

    public SoftwareMatch? Match(InstalledSoftware sw)
    {
        ArgumentNullException.ThrowIfNull(sw);
        foreach (var (product, name, publisher) in _rules)
        {
            bool nameOk;
            try
            {
                nameOk = name.IsMatch(sw.DisplayName);
            }
            catch (RegexMatchTimeoutException)
            {
                continue;
            }

            if (!nameOk)
            {
                continue;
            }

            var publisherOk = publisher is null || (sw.Publisher is not null && SafeMatch(publisher, sw.Publisher));
            var version = VersionNormalizer.Normalize(product.VersionScheme, sw.DisplayVersion);
            string? reason = null;
            if (!publisherOk)
            {
                reason = $"Nhà phát hành \"{sw.Publisher}\" không khớp catalog.";
            }
            else if (product.Cpe is null)
            {
                reason = "Sản phẩm chưa có CPE trên NVD – không đối chiếu được CVE.";
            }
            else if (product.Verification.Cpe?.Verified != true)
            {
                reason = "CPE trong catalog chưa được kiểm chứng.";
            }
            else if (!product.VersionMatchingSupported)
            {
                reason = "Sản phẩm này không so được phiên bản tự động với NVD – cần xác minh thủ công.";
            }
            else if (version is null)
            {
                reason = $"Không đọc được phiên bản (\"{sw.DisplayVersion}\").";
            }

            var confidence = reason is null && product.CanConfirm ? MatchConfidence.Confirmed : MatchConfidence.Probable;
            return new SoftwareMatch(sw, product, confidence, version, reason);
        }

        return null;
    }

    private static bool SafeMatch(Regex r, string s)
    {
        try
        {
            return r.IsMatch(s);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }
}

/// <summary>Ghép phần mềm đã khớp + CVE NVD đã đồng bộ + KEV → danh sách <see cref="CveMatch"/>.</summary>
public static class VulnerabilityAssessor
{
    public static IReadOnlyList<CveMatch> Assess(
        IEnumerable<SoftwareMatch> matches,
        Func<string, IReadOnlyList<NvdCveRecord>> cvesForCpe,
        IReadOnlySet<string> kevCveIds,
        NvdConfigurationEvaluator evaluator,
        DateTimeOffset dataAsOfUtc)
    {
        ArgumentNullException.ThrowIfNull(matches);
        ArgumentNullException.ThrowIfNull(cvesForCpe);
        ArgumentNullException.ThrowIfNull(kevCveIds);
        ArgumentNullException.ThrowIfNull(evaluator);

        var result = new List<CveMatch>();
        foreach (var m in matches)
        {
            if (m.Product.Cpe is null || m.Version is null || !CpeName.TryParse(m.Product.Cpe, out var productCpe) || productCpe is null)
            {
                continue;
            }

            foreach (var cve in cvesForCpe(m.Product.Cpe))
            {
                if (string.Equals(cve.VulnStatus, "Rejected", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                IReadOnlyList<NvdConfiguration> configs;
                try
                {
                    configs = NvdResponseParser.ParseConfigurations(cve.ConfigurationsJson);
                }
                catch (System.Text.Json.JsonException)
                {
                    continue;
                }

                var e = evaluator.Evaluate(configs, productCpe, m.Version);
                if (!e.Affected)
                {
                    continue;
                }

                var confidence = m.Confidence == MatchConfidence.Confirmed && e.Reliable ? MatchConfidence.Confirmed : MatchConfidence.Probable;
                // KEV chỉ gắn khi CVE Confirmed trùng cveID (quy tắc an toàn 9).
                var kev = confidence == MatchConfidence.Confirmed && kevCveIds.Contains(cve.CveId);
                result.Add(new CveMatch(cve.CveId, m.Product.Id, m.Software.DisplayVersion ?? m.Version.Version, confidence,
                    cve.CvssScore, cve.CvssSeverity, kev, e.FixedVersionHint, cve.Summary, dataAsOfUtc));
            }
        }

        return result;
    }
}
