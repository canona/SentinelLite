using System.Globalization;
using SentinelLite.Core.Abstractions;

namespace SentinelLite.Core.Vulnerabilities;

/// <summary>Phiên bản đã chuẩn hóa theo <c>versionScheme</c> của catalog.</summary>
/// <param name="Version">Giá trị so với trường version của CPE.</param>
/// <param name="Update">Giá trị so với trường update của CPE (Java 8: số update), null nếu không có.</param>
/// <param name="Comparable">Giá trị so với các cận <c>versionStart/End*</c>.</param>
/// <param name="RangeComparisonReliable">false khi cách NVD ghi dải phiên bản cho sản phẩm này không chắc khớp → tối đa Probable.</param>
public sealed record NormalizedVersion(string Version, string? Update, string Comparable, bool RangeComparisonReliable);

public static class VersionNormalizer
{
    public static NormalizedVersion? Normalize(string? scheme, string? displayVersion)
    {
        if (string.IsNullOrWhiteSpace(displayVersion) || !VersionComparer.TryParse(displayVersion, out var segs))
        {
            return null;
        }

        var v = displayVersion.Trim();
        switch (scheme)
        {
            case "java":
            {
                // Uninstall của Oracle Java 8: "8.0.4210.9" (Java 8 Update 421) ↔ CPE jre:1.8.0:update_421.
                // Java 9+: "17.0.13.0" ↔ 17.0.13.
                var nums = segs.OfType<System.Numerics.BigInteger>().Select(n => (long)n).ToList();
                if (nums.Count >= 3 && nums[0] == 8 && nums[1] == 0)
                {
                    var update = (nums[2] / 10).ToString(CultureInfo.InvariantCulture);
                    return new NormalizedVersion("1.8.0", update, $"1.8.0.{update}", RangeComparisonReliable: false);
                }

                if (nums.Count >= 3 && nums[0] >= 9)
                {
                    var s = string.Join('.', nums.Take(3).Select(n => n.ToString(CultureInfo.InvariantCulture)));
                    return new NormalizedVersion(s, null, s, RangeComparisonReliable: true);
                }

                return null;
            }

            case "office":
                return new NormalizedVersion(v, null, v, RangeComparisonReliable: false);

            default:
                return new NormalizedVersion(v, null, v, RangeComparisonReliable: true);
        }
    }
}

/// <param name="Affected">CVE ảnh hưởng phiên bản đang cài.</param>
/// <param name="Reliable">Kết luận dựa trên so sánh tin cậy (được phép Confirmed).</param>
public sealed record CveEvaluation(bool Affected, bool Reliable, string? FixedVersionHint)
{
    public static readonly CveEvaluation NotAffected = new(false, true, null);
}

/// <summary>
/// Đánh giá <c>configurations</c> của NVD tại máy (quyết định D4): node AND/OR, <c>negate</c>, <c>cpeMatch</c> với
/// <c>vulnerable</c> và cận phiên bản. Điều kiện nền tảng (vd. hệ điều hành đang chạy, <c>vulnerable=false</c>) do
/// <see cref="IPlatformIdentity"/> trả lời. CVE chỉ ảnh hưởng khi có cấu hình đúng VÀ trong đó có một
/// <c>cpeMatch vulnerable=true</c> khớp đúng sản phẩm + phiên bản.
/// </summary>
public sealed class NvdConfigurationEvaluator(IPlatformIdentity platform)
{
    private sealed class Context
    {
        public bool ProductHit;
        public bool Reliable = true;
        public string? Hint;
    }

    public CveEvaluation Evaluate(IReadOnlyList<NvdConfiguration> configurations, CpeName product, NormalizedVersion version)
    {
        ArgumentNullException.ThrowIfNull(configurations);
        ArgumentNullException.ThrowIfNull(product);
        ArgumentNullException.ThrowIfNull(version);

        CveEvaluation? best = null;
        foreach (var cfg in configurations)
        {
            var ctx = new Context();
            var results = cfg.Nodes.Select(n => EvaluateNode(n, product, version, ctx)).ToList();
            var ok = results.Count > 0 && (cfg.IsAnd ? results.All(r => r) : results.Any(r => r));
            if (cfg.Negate)
            {
                ok = !ok;
            }

            if (!ok || !ctx.ProductHit)
            {
                continue;
            }

            var e = new CveEvaluation(true, ctx.Reliable, ctx.Hint);
            if (best is null || (e.Reliable && !best.Reliable))
            {
                best = e;
            }
        }

        return best ?? CveEvaluation.NotAffected;
    }

    private bool EvaluateNode(NvdNode node, CpeName product, NormalizedVersion version, Context ctx)
    {
        var results = node.CpeMatch.Select(m => EvaluateMatch(m, product, version, ctx)).ToList();
        var ok = results.Count > 0 && (node.IsAnd ? results.All(r => r) : results.Any(r => r));
        return node.Negate ? !ok : ok;
    }

    private bool EvaluateMatch(NvdCpeMatch m, CpeName product, NormalizedVersion version, Context ctx)
    {
        if (!CpeName.TryParse(m.Criteria, out var c) || c is null)
        {
            return false;
        }

        if (!c.SameProduct(product))
        {
            return platform.MatchesRunningPlatform(c);
        }

        if (CpeName.IsSpecific(c.TargetSw) && !platform.MatchesTargetSoftware(c.TargetSw))
        {
            return false;
        }

        if (!VersionMatches(m, c, version, out var reliable, out var hint))
        {
            return false;
        }

        if (m.Vulnerable)
        {
            ctx.ProductHit = true;
            ctx.Reliable &= reliable;
            ctx.Hint ??= hint;
        }

        return true;
    }

    internal static bool VersionMatches(NvdCpeMatch m, CpeName c, NormalizedVersion v, out bool reliable, out string? hint)
    {
        reliable = true;
        hint = m.VersionEndExcluding is { } ex ? $"Cập nhật lên phiên bản {ex} trở lên"
            : m.VersionEndIncluding is { } inc ? $"Cập nhật lên phiên bản mới hơn {inc}"
            : null;
        var hasRange = m.VersionStartIncluding is not null || m.VersionStartExcluding is not null ||
                       m.VersionEndIncluding is not null || m.VersionEndExcluding is not null;

        if (c.Version == CpeName.NotApplicable)
        {
            return false;
        }

        if (!hasRange)
        {
            if (CpeName.IsWildcard(c.Version))
            {
                return UpdateMatches(c.Update, v);
            }

            return VersionComparer.TryCompare(v.Version, CpeName.Unescape(c.Version)) == 0 && UpdateMatches(c.Update, v);
        }

        if (CpeName.IsSpecific(c.Version) && VersionComparer.TryCompare(v.Version, CpeName.Unescape(c.Version)) != 0)
        {
            return false;
        }

        reliable = v.RangeComparisonReliable;
        return Check(m.VersionStartIncluding, r => r >= 0) &&
               Check(m.VersionStartExcluding, r => r > 0) &&
               Check(m.VersionEndIncluding, r => r <= 0) &&
               Check(m.VersionEndExcluding, r => r < 0);

        bool Check(string? bound, Func<int, bool> accept) =>
            bound is null || (VersionComparer.TryCompare(v.Comparable, bound) is { } r && accept(r));
    }

    private static bool UpdateMatches(string cpeUpdate, NormalizedVersion v)
    {
        if (CpeName.IsWildcard(cpeUpdate))
        {
            return true;
        }

        if (cpeUpdate == CpeName.NotApplicable)
        {
            return v.Update is null;
        }

        var digits = new string(CpeName.Unescape(cpeUpdate).Where(char.IsAsciiDigit).ToArray());
        return v.Update is not null && digits.Length > 0 && VersionComparer.TryCompare(v.Update, digits) == 0;
    }
}
