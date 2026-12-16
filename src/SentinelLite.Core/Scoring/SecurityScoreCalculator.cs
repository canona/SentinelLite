using SentinelLite.Core.Model;

namespace SentinelLite.Core.Scoring;

public sealed record ScoreDeduction(string Category, string Description, int Points);

public sealed record SecurityScore(int Score, string Label, IReadOnlyList<ScoreDeduction> Deductions, IReadOnlyDictionary<string, int> CategoryTotals);

/// <summary>
/// Điểm bảo mật Dashboard: bắt đầu 100, trừ theo nhóm có trần.
/// Persistence: Critical −10, High −5 (trần −30) · CVE Confirmed theo CVSS: ≥9 −8, 7–8.9 −5, 4–6.9 −2, còn lại −1 (trần −30)
/// · KEV (Confirmed) −15 mỗi CVE thay cho mức CVSS của CVE đó (trần −30) · Cấu hình bảo mật chưa đạt −5, lỗ hổng nghiêm trọng (không AV / tắt cả tường lửa) −10 (trần −20).
/// Nhãn: ≥ 90 An toàn, 75–89 Khá an toàn, 50–74 Cần chú ý, &lt; 50 Nguy hiểm.
/// </summary>
public static class SecurityScoreCalculator
{
    public const string Persistence = "Tiến trình & khởi động";
    public const string Vulnerabilities = "Lỗ hổng phần mềm";
    public const string Kev = "Đang bị khai thác (CISA KEV)";
    public const string Hardening = "Cấu hình bảo mật";

    public static SecurityScore Calculate(IEnumerable<Finding> findings, IEnumerable<CveMatch> cves, IEnumerable<HardeningCheckResult> hardening)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(cves);
        ArgumentNullException.ThrowIfNull(hardening);
        var deductions = new List<ScoreDeduction>();
        var totals = new Dictionary<string, int>(StringComparer.Ordinal);

        // Persistence: mỗi file/mục chỉ tính một lần (nhiều tiến trình cùng một exe không bị trừ lặp).
        var risky = findings
            .Where(f => !f.IsWhitelisted && f.Risk.Level >= RiskLevel.High)
            .GroupBy(f => (f.Item.EffectiveBinaryPath ?? f.Item.Name).ToUpperInvariant())
            .Select(g => g.MaxBy(f => f.Risk.Score)!)
            .OrderByDescending(f => f.Risk.Score);
        Apply(Persistence, 30, risky.Select(f => new ScoreDeduction(Persistence,
            $"{f.Item.DisplayName ?? f.Item.Name}: rủi ro {(f.Risk.Level == RiskLevel.Critical ? "Nghiêm trọng" : "Cao")} ({f.Risk.Score})",
            f.Risk.Level == RiskLevel.Critical ? 10 : 5)));

        var confirmed = cves.Where(c => c.Confidence == MatchConfidence.Confirmed)
            .GroupBy(c => (c.ProductId, c.CveId)).Select(g => g.First())
            .OrderByDescending(c => c.CvssScore ?? 0).ToList();
        // CVE thuộc KEV bị trừ ở nhóm KEV (−15) THAY CHO mức theo CVSS.
        Apply(Vulnerabilities, 30, confirmed.Where(c => !c.InCisaKev).Select(c => new ScoreDeduction(Vulnerabilities,
            $"{c.CveId} ({c.ProductId}) CVSS {(c.CvssScore is { } s ? s.ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) : "chưa có")}",
            c.CvssScore switch { >= 9 => 8, >= 7 => 5, >= 4 => 2, _ => 1 })));

        Apply(Kev, 30, confirmed.Where(c => c.InCisaKev).Select(c => new ScoreDeduction(Kev, $"{c.CveId} đang bị khai thác thực tế", 15)));

        Apply(Hardening, 20, hardening.Where(h => h.Status == HardeningStatus.Fail)
            .OrderByDescending(h => h.CriticalGap)
            .Select(h => new ScoreDeduction(Hardening, h.Title, h.CriticalGap ? 10 : 5)));

        var score = Math.Clamp(100 - totals.Values.Sum(), 0, 100);
        return new SecurityScore(score, Label(score), deductions, totals);

        void Apply(string category, int cap, IEnumerable<ScoreDeduction> items)
        {
            var used = 0;
            foreach (var d in items)
            {
                var take = Math.Min(d.Points, cap - used);
                if (take <= 0)
                {
                    break;
                }

                deductions.Add(d with { Points = take });
                used += take;
            }

            totals[category] = used;
        }
    }

    public static string Label(int score) => score switch
    {
        >= 90 => "An toàn",
        >= 75 => "Khá an toàn",
        >= 50 => "Cần chú ý",
        _ => "Nguy hiểm",
    };
}
