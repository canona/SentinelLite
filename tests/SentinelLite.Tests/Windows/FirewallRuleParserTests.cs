using SentinelLite.Infrastructure.Windows.Hardening;

namespace SentinelLite.Tests.Windows;

public sealed class FirewallRuleParserTests
{
    private const string RdpDefault =
        "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|App=%SystemRoot%\\system32\\svchost.exe|Svc=termservice|Name=@FirewallAPI.dll,-28775|";

    private static FirewallRule F(string raw) => FirewallRuleParser.Parse("id", raw);

    [Fact]
    public void Parse_multi_value_fields()
    {
        var r = F("v2.31|Action=Allow|Active=TRUE|Dir=In|RA4=10.0.0.0/8|RA4=LocalSubnet|Name=x|");
        Assert.True(r.IsAllow && r.IsActive && r.IsInbound);
        Assert.Equal(["10.0.0.0/8", "LocalSubnet"], r.GetAll("RA4"));
        Assert.Equal("x", r.Name);
    }

    [Theory]
    [InlineData("Active=TRUE|Dir=In|Protocol=6|LPort=3389", true)]
    [InlineData("Active=TRUE|Dir=In|Protocol=6|LPort=3000-4000", true)]
    [InlineData("Active=TRUE|Dir=In|Protocol=6|LPort=80,3389", true)]
    [InlineData("Active=TRUE|Dir=In|Protocol=17|LPort=3389", false)]
    [InlineData("Active=FALSE|Dir=In|Protocol=6|LPort=3389", false)]
    [InlineData("Active=TRUE|Dir=Out|Protocol=6|LPort=3389", false)]
    [InlineData("Active=TRUE|Dir=In|Protocol=6|LPort=3390", false)]
    [InlineData("Active=TRUE|Dir=In|Svc=termservice", true)]
    [InlineData("Active=TRUE|Dir=In", false)]
    public void Applies_to_tcp_port(string raw, bool expected) => Assert.Equal(expected, FirewallRuleParser.AppliesToTcpPort(F(raw), 3389));

    [Theory]
    [InlineData("RA4=LocalSubnet", true)]
    [InlineData("RA4=192.168.1.0/24|RA6=LocalSubnet", true)]
    [InlineData("RA4=10.0.0.1-10.0.0.50", true)]
    [InlineData("RA4=0.0.0.0/0", false)]
    [InlineData("RA4=*", false)]
    [InlineData("RA4=LocalSubnet|RA4=8.8.8.8", false)]
    [InlineData("Name=x", false)]
    public void Lan_only(string raw, bool expected) => Assert.Equal(expected, FirewallRuleParser.IsLanOnly(F(raw)));

    [Fact]
    public void Default_rdp_rule_is_external()
    {
        var (e, evidence) = FirewallRuleParser.EvaluateRdp([F(RdpDefault)], 3389);
        Assert.Equal(RdpExposure.External, e);
        Assert.NotEmpty(evidence);
    }

    [Fact]
    public void Lan_restricted_rdp() =>
        Assert.Equal(RdpExposure.LanOnly, FirewallRuleParser.EvaluateRdp([F(RdpDefault + "RA4=LocalSubnet|")], 3389).Exposure);

    [Fact]
    public void Sentinel_block_rule_is_recognised()
    {
        var block = F($"v2.31|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=3389|RA4=Internet|Name={FirewallRuleParser.SentinelRdpBlockRuleName}|");
        Assert.Equal(RdpExposure.ExternalBlockedBySentinel, FirewallRuleParser.EvaluateRdp([F(RdpDefault), block], 3389).Exposure);
    }

    [Fact]
    public void Foreign_block_rule_is_not_trusted_as_ours()
    {
        var block = F("v2.31|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=Something else|");
        Assert.Equal(RdpExposure.External, FirewallRuleParser.EvaluateRdp([F(RdpDefault), block], 3389).Exposure);
    }

    [Fact]
    public void No_rules_not_allowed() => Assert.Equal(RdpExposure.NotAllowed, FirewallRuleParser.EvaluateRdp([], 3389).Exposure);
}
