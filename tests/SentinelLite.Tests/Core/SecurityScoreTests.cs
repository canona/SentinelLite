using SentinelLite.Core.Model;
using SentinelLite.Core.Scoring;

namespace SentinelLite.Tests.Core;

public sealed class SecurityScoreTests
{
    private static readonly DateTimeOffset T = new(2026, 12, 16, 0, 0, 0, TimeSpan.Zero);

    private static Finding F(string path, int score, bool whitelisted = false) => new(
        new AutorunItem { Kind = AutorunKind.Process, Name = Path.GetFileName(path), ExecutablePath = path },
        null,
        new SignatureInfo(SignatureStatus.Unsigned, null, false, null),
        new RiskAssessment(score, RiskAssessment.LevelFromScore(score), [], false),
        whitelisted,
        null);

    private static CveMatch Cve(string id, double? cvss, MatchConfidence c = MatchConfidence.Confirmed, bool kev = false, string product = "p") =>
        new(id, product, "1.0", c, cvss, null, kev, null, null, T);

    private static HardeningCheckResult H(string code, HardeningStatus s, bool critical = false) =>
        new(code, code, s, "", "", false, null, CriticalGap: critical);

    [Fact]
    public void Clean_machine_scores_100()
    {
        var s = SecurityScoreCalculator.Calculate([F("/a", 5)], [], [H("x", HardeningStatus.Pass), H("y", HardeningStatus.Undetermined)]);
        Assert.Equal(100, s.Score);
        Assert.Equal("An toàn", s.Label);
        Assert.Empty(s.Deductions);
    }

    [Fact]
    public void Persistence_deductions_are_capped_and_deduplicated_by_binary()
    {
        // 2 tiến trình cùng một exe Critical → chỉ trừ một lần.
        var s1 = SecurityScoreCalculator.Calculate([F("/x/evil", 95), F("/x/EVIL", 95), F("/y", 70)], [], []);
        Assert.Equal(100 - 10 - 5, s1.Score);

        var many = Enumerable.Range(0, 10).Select(i => F($"/c{i}", 95)).ToList();
        var s2 = SecurityScoreCalculator.Calculate(many, [], []);
        Assert.Equal(70, s2.Score);
        Assert.Equal(30, s2.CategoryTotals[SecurityScoreCalculator.Persistence]);

        Assert.Equal(100, SecurityScoreCalculator.Calculate([F("/w", 95, whitelisted: true), F("/m", 59)], [], []).Score);
    }

    [Fact]
    public void Only_confirmed_cves_count_by_cvss_band()
    {
        var s = SecurityScoreCalculator.Calculate([],
        [
            Cve("CVE-1", 9.8), Cve("CVE-2", 7.0), Cve("CVE-3", 4.0), Cve("CVE-4", 3.9), Cve("CVE-5", null),
            Cve("CVE-6", 10, MatchConfidence.Probable), Cve("CVE-1", 9.8),
        ], []);
        Assert.Equal(100 - 8 - 5 - 2 - 1 - 1, s.Score);
    }

    [Fact]
    public void Kev_and_cve_caps()
    {
        // KEV thay cho mức CVSS: 1 CVE KEV (9.8) chỉ bị −15, không thêm −8.
        Assert.Equal(85, SecurityScoreCalculator.Calculate([], [Cve("CVE-K", 9.8, kev: true)], []).Score);

        var cves = Enumerable.Range(0, 5).Select(i => Cve($"CVE-{i}", 9.8, kev: true))
            .Concat(Enumerable.Range(0, 5).Select(i => Cve($"CVE-N{i}", 9.8))).ToList();
        var s = SecurityScoreCalculator.Calculate([], cves, []);
        Assert.Equal(30, s.CategoryTotals[SecurityScoreCalculator.Vulnerabilities]);
        Assert.Equal(30, s.CategoryTotals[SecurityScoreCalculator.Kev]);
        Assert.Equal(40, s.Score);
        Assert.Equal("Nguy hiểm", s.Label);

        // KEV chưa Confirmed không bị trừ.
        Assert.Equal(100, SecurityScoreCalculator.Calculate([], [Cve("CVE-9", 9.8, MatchConfidence.Probable, kev: true)], []).Score);
    }

    [Fact]
    public void Hardening_fail_and_critical_gap_with_cap()
    {
        var s = SecurityScoreCalculator.Calculate([], [], [H("Defender", HardeningStatus.Fail, critical: true), H("Smb", HardeningStatus.Fail)]);
        Assert.Equal(85, s.Score);
        Assert.Equal("Khá an toàn", s.Label);

        var all = SecurityScoreCalculator.Calculate([], [],
            [H("a", HardeningStatus.Fail, true), H("b", HardeningStatus.Fail, true), H("c", HardeningStatus.Fail), H("d", HardeningStatus.Fail)]);
        Assert.Equal(80, all.Score);
    }

    [Theory]
    [InlineData(100, "An toàn")]
    [InlineData(90, "An toàn")]
    [InlineData(89, "Khá an toàn")]
    [InlineData(75, "Khá an toàn")]
    [InlineData(74, "Cần chú ý")]
    [InlineData(50, "Cần chú ý")]
    [InlineData(49, "Nguy hiểm")]
    [InlineData(0, "Nguy hiểm")]
    public void Labels(int score, string label) => Assert.Equal(label, SecurityScoreCalculator.Label(score));

    [Fact]
    public void Worst_case_is_clamped_to_zero()
    {
        var s = SecurityScoreCalculator.Calculate(
            Enumerable.Range(0, 10).Select(i => F($"/c{i}", 95)),
            Enumerable.Range(0, 10).Select(i => Cve($"CVE-{i}", 9.8, kev: i % 2 == 0)),
            Enumerable.Range(0, 5).Select(i => H($"h{i}", HardeningStatus.Fail, true)));
        Assert.Equal(110, s.CategoryTotals.Values.Sum());
        Assert.Equal(0, s.Score);
    }
}
