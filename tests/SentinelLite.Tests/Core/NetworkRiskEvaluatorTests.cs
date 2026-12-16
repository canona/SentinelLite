using SentinelLite.Core.Model;
using SentinelLite.Core.Network;

namespace SentinelLite.Tests.Core;

public sealed class NetworkRiskEvaluatorTests
{
    private static Finding Proc(int pid, SignatureStatus status, int score = 0, bool whitelisted = false, bool notAccessible = false) => new(
        new AutorunItem { Kind = AutorunKind.Process, Name = "p", ProcessId = pid },
        null,
        new SignatureInfo(status, null, false, null, notAccessible),
        new RiskAssessment(score, RiskAssessment.LevelFromScore(score), [], false),
        whitelisted,
        null);

    private static NetworkEndpoint Tcp(int pid, string? remote, string state, int localPort = 5000) =>
        new(NetProtocol.Tcp, false, "0.0.0.0", localPort, remote, remote is null ? null : 443, state, pid, "p", null);

    private static List<string> Flags(NetworkEndpoint ep, Finding? f)
    {
        var map = f is null ? new Dictionary<int, Finding>() : new Dictionary<int, Finding> { [ep.ProcessId] = f };
        return NetworkRiskEvaluator.Evaluate([ep], map, pid => pid == 0).Single().Flags.Select(x => x.Code).ToList();
    }

    [Fact]
    public void Unsigned_process_to_public_ip_is_flagged()
        => Assert.Equal(["NET_RISKY_OUTBOUND"], Flags(Tcp(10, "8.8.8.8", "ESTABLISHED"), Proc(10, SignatureStatus.Unsigned)));

    [Fact]
    public void High_risk_signed_process_to_public_ip_is_flagged()
        => Assert.Equal(["NET_RISKY_OUTBOUND"], Flags(Tcp(10, "1.1.1.1", "ESTABLISHED"), Proc(10, SignatureStatus.ValidEmbedded, score: 60)));

    [Theory]
    [InlineData("192.168.1.5")]
    [InlineData("10.0.0.1")]
    [InlineData("127.0.0.1")]
    [InlineData("100.100.1.1")]
    public void Unsigned_process_to_private_ip_is_not_flagged(string ip)
        => Assert.Empty(Flags(Tcp(10, ip, "ESTABLISHED"), Proc(10, SignatureStatus.Unsigned)));

    [Fact]
    public void Whitelisted_process_not_flagged()
        => Assert.Empty(Flags(Tcp(10, "8.8.8.8", "ESTABLISHED"), Proc(10, SignatureStatus.Unsigned, whitelisted: true)));

    [Fact]
    public void Listener_of_unknown_process_is_flagged()
        => Assert.Equal(["NET_UNKNOWN_LISTENER"], Flags(Tcp(10, null, "LISTENING"), null));

    [Fact]
    public void Listener_of_signed_process_is_not_flagged()
        => Assert.Empty(Flags(Tcp(10, null, "LISTENING"), Proc(10, SignatureStatus.ValidCatalog)));

    [Fact]
    public void Listener_of_inaccessible_process_is_not_flagged()
        => Assert.Empty(Flags(Tcp(10, null, "LISTENING"), Proc(10, SignatureStatus.Unknown, notAccessible: true)));

    [Fact]
    public void Reserved_pid_listener_is_not_flagged()
        => Assert.Empty(Flags(Tcp(0, null, "LISTENING"), null));

    [Fact]
    public void Udp_without_remote_counts_as_listener()
    {
        var ep = new NetworkEndpoint(NetProtocol.Udp, false, "0.0.0.0", 53, null, null, null, 10, "p", null);
        Assert.Equal(["NET_UNKNOWN_LISTENER"], Flags(ep, Proc(10, SignatureStatus.Unsigned)));
    }

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("2606:4700:4700::1111", true)]
    [InlineData("::ffff:8.8.8.8", true)]
    [InlineData("::ffff:192.168.0.1", false)]
    [InlineData("10.1.2.3", false)]
    [InlineData("172.16.0.1", false)]
    [InlineData("172.32.0.1", true)]
    [InlineData("169.254.1.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("224.0.0.251", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("::", false)]
    [InlineData("::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd00::1", false)]
    [InlineData("ff02::1", false)]
    [InlineData("2001:db8::1", false)]
    [InlineData("không-phải-ip", false)]
    public void IpClassifier_public(string ip, bool expected) => Assert.Equal(expected, IpClassifier.IsPublic(ip));

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("8.8.8.8", false)]
    public void IpClassifier_loopback(string ip, bool expected) => Assert.Equal(expected, IpClassifier.IsLoopback(ip));
}
