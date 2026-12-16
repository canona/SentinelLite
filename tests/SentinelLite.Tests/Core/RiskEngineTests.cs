using SentinelLite.Core.Model;
using SentinelLite.Core.Risk;

namespace SentinelLite.Tests.Core;

public sealed class RiskEngineTests
{
    private static readonly RiskEngine Engine = new(FakeProfile.Instance);

    private static AutorunItem Item(string? path, AutorunKind kind = AutorunKind.Process, string? runAs = null, string? cmd = null, string? cmdUnavailable = null) => new()
    {
        Kind = kind,
        Name = "x",
        ExecutablePath = path,
        RunAs = runAs,
        CommandLineMasked = cmd,
        CommandLineUnavailableReason = cmdUnavailable,
    };

    private static SignatureInfo Sig(SignatureStatus s, bool osVendor = false) => new(s, s is SignatureStatus.ValidEmbedded or SignatureStatus.ValidCatalog ? "CN=Vendor" : null, osVendor, null);

    private static string[] Codes(RiskAssessment r) => r.Reasons.Select(x => x.Code).ToArray();

    [Theory]
    [InlineData(0, RiskLevel.Safe)]
    [InlineData(9, RiskLevel.Safe)]
    [InlineData(10, RiskLevel.Low)]
    [InlineData(29, RiskLevel.Low)]
    [InlineData(30, RiskLevel.Medium)]
    [InlineData(59, RiskLevel.Medium)]
    [InlineData(60, RiskLevel.High)]
    [InlineData(89, RiskLevel.High)]
    [InlineData(90, RiskLevel.Critical)]
    [InlineData(500, RiskLevel.Critical)]
    public void Level_boundaries_follow_spec(int score, RiskLevel expected) => Assert.Equal(expected, RiskAssessment.LevelFromScore(score));

    [Fact]
    public void Valid_signature_in_normal_location_is_safe()
    {
        var r = Engine.Assess(Item("/opt/app/a"), Sig(SignatureStatus.ValidEmbedded));
        Assert.Equal(0, r.Score);
        Assert.Equal(RiskLevel.Safe, r.Level);
        Assert.Empty(r.Reasons);
    }

    [Theory]
    [InlineData(SignatureStatus.Invalid, 60, "SIG_INVALID")]
    [InlineData(SignatureStatus.Unsigned, 30, "SIG_UNSIGNED")]
    [InlineData(SignatureStatus.Unknown, 10, "SIG_UNKNOWN")]
    public void Signature_points(SignatureStatus status, int points, string code)
    {
        var r = Engine.Assess(Item("/opt/app/a"), Sig(status));
        Assert.Equal(points, r.Score);
        Assert.Equal([code], Codes(r));
    }

    [Fact]
    public void Unknown_because_not_accessible_is_not_risk()
    {
        var r = Engine.Assess(Item("/opt/app/a"), SignatureInfo.Inaccessible("Không đủ quyền đọc"));
        Assert.Equal(0, r.Score);
    }

    [Fact]
    public void Unknown_without_path_is_not_risk()
    {
        var r = Engine.Assess(Item(null), SignatureInfo.Error("Không xác định được file thực thi."));
        Assert.Equal(0, r.Score);
    }

    [Fact]
    public void Unsigned_in_user_writable_path_adds_up()
    {
        var r = Engine.Assess(Item("/home/u/tmp/a"), Sig(SignatureStatus.Unsigned));
        Assert.Equal(30 + 25, r.Score);
        Assert.Equal(RiskLevel.Medium, r.Level);
        Assert.Contains("PATH_USER_WRITABLE", Codes(r));
    }

    [Fact]
    public void Masquerade_system_name_outside_system_dir()
    {
        var r = Engine.Assess(Item("/opt/x/sshd"), Sig(SignatureStatus.ValidEmbedded));
        Assert.Equal(50, r.Score);
        Assert.Equal(["NAME_MASQUERADE"], Codes(r));
    }

    [Fact]
    public void System_name_in_legitimate_location_is_not_masquerade()
    {
        var r = Engine.Assess(Item("/sys/bin/sshd"), Sig(SignatureStatus.ValidEmbedded));
        Assert.DoesNotContain("NAME_MASQUERADE", Codes(r));
    }

    [Theory]
    [InlineData(AutorunKind.Service, true)]
    [InlineData(AutorunKind.ScheduledTask, true)]
    [InlineData(AutorunKind.Process, false)]
    [InlineData(AutorunKind.StartupEntry, false)]
    public void Privileged_account_with_user_controlled_path_only_for_service_and_task(AutorunKind kind, bool expected)
    {
        var r = Engine.Assess(Item("/home/u/bin/a", kind, runAs: "root"), Sig(SignatureStatus.ValidEmbedded));
        Assert.Equal(expected, Codes(r).Contains("SYSTEM_USER_PATH"));
        Assert.Equal(expected ? 40 : 0, r.Score);
    }

    [Fact]
    public void Non_privileged_account_in_user_path_no_system_reason()
    {
        var r = Engine.Assess(Item("/home/u/bin/a", AutorunKind.Service, runAs: "alice"), Sig(SignatureStatus.ValidEmbedded));
        Assert.Equal(0, r.Score);
    }

    [Fact]
    public void Worst_case_all_reasons_is_critical()
    {
        // Invalid 60 + user-writable 25 + masquerade 50 + SYSTEM/user path 40 + cmd 30 = 205
        var r = Engine.Assess(Item("/home/u/tmp/init", AutorunKind.Service, runAs: "root", cmd: "init EVIL"), Sig(SignatureStatus.Invalid));
        Assert.Equal(205, r.Score);
        Assert.Equal(RiskLevel.Critical, r.Level);
        Assert.False(r.CappedAsTrustedSystem);
    }

    [Fact]
    public void Suspicious_command_line_adds_30()
    {
        var r = Engine.Assess(Item("/opt/a", cmd: "a --x EVIL"), Sig(SignatureStatus.ValidEmbedded));
        Assert.Equal(30, r.Score);
        Assert.Equal(["CMD_SUSPICIOUS"], Codes(r));
    }

    [Fact]
    public void Command_line_ignored_when_unavailable()
    {
        var r = Engine.Assess(Item("/opt/a", cmd: "EVIL", cmdUnavailable: "Không đủ quyền đọc"), Sig(SignatureStatus.ValidEmbedded));
        Assert.Equal(0, r.Score);
    }

    [Fact]
    public void Trusted_os_vendor_in_system_location_caps_file_score_at_10()
    {
        // Tên hệ thống ở /sys/ nhưng không phải /sys/bin → masquerade 50, bị giới hạn 10.
        var r = Engine.Assess(Item("/sys/lib/sshd"), Sig(SignatureStatus.ValidCatalog, osVendor: true));
        Assert.Equal(RiskEngine.TrustedSystemCap, r.Score);
        Assert.True(r.CappedAsTrustedSystem);
        Assert.Contains("TRUSTED_SYSTEM_CAP", Codes(r));
    }

    [Fact]
    public void Cap_does_not_hide_suspicious_command_line()
    {
        // Quyết định thiết kế: mẫu command-line đáng ngờ (vd. PowerShell -enc) thường chạy bằng binary hệ thống đã ký,
        // nên điểm command-line cộng SAU khi giới hạn điểm file.
        var r = Engine.Assess(Item("/sys/lib/sshd", cmd: "sshd EVIL"), Sig(SignatureStatus.ValidCatalog, osVendor: true));
        Assert.Equal(RiskEngine.TrustedSystemCap + RiskEngine.SuspiciousCommandLinePoints, r.Score);
        Assert.Equal(RiskLevel.Medium, r.Level);
        Assert.True(r.CappedAsTrustedSystem);
    }

    [Fact]
    public void Cap_requires_os_vendor_signer()
    {
        var r = Engine.Assess(Item("/sys/lib/sshd"), Sig(SignatureStatus.ValidCatalog, osVendor: false));
        Assert.Equal(50, r.Score);
        Assert.False(r.CappedAsTrustedSystem);
    }

    [Fact]
    public void Cap_requires_standard_system_location()
    {
        var r = Engine.Assess(Item("/opt/sshd"), Sig(SignatureStatus.ValidCatalog, osVendor: true));
        Assert.Equal(50, r.Score);
        Assert.False(r.CappedAsTrustedSystem);
    }

    [Fact]
    public void Cap_not_applied_when_score_already_below_cap()
    {
        var r = Engine.Assess(Item("/sys/bin/sshd"), Sig(SignatureStatus.ValidCatalog, osVendor: true));
        Assert.Equal(0, r.Score);
        Assert.False(r.CappedAsTrustedSystem);
    }

    [Fact]
    public void Hosted_module_is_the_assessed_binary()
    {
        var item = Item("/sys/bin/host") with { HostedModulePath = "/home/u/tmp/evil.so" };
        var r = Engine.Assess(item, Sig(SignatureStatus.Unsigned));
        Assert.Equal(55, r.Score);
    }
}
