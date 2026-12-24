using System.Text.Json;
using System.Text.RegularExpressions;
using SentinelLite.App.Reporting;
using SentinelLite.Core.Model;
using SentinelLite.Core.Network;
using SentinelLite.Core.Scoring;
using static SentinelLite.Tests.AppLayer.AppTestData;

namespace SentinelLite.Tests.AppLayer;

public sealed class ReportBuilderTests
{
    private static ReportInput Input()
    {
        var findings = new[]
        {
            F(AutorunKind.Process, "<script>alert(1)</script>.exe", @"C:\Users\u\AppData\Local\Temp\<img src=x onerror=alert(1)>.exe", 75, pid: 42,
                commandLine: "evil.exe --password=hunter2 /token:abc123"),
            F(AutorunKind.Service, "SafeSvc", @"C:\Windows\System32\svc.exe", 0, sig: Valid()),
        };
        var hardening = new[] { new HardeningCheckResult("SMB1", "SMBv1 <tắt>", HardeningStatus.Fail, "SMB1=1 & \"bật\"", "Tắt SMBv1", false, "DisableSmbV1") };
        var cves = new[] { Cve("CVE-2099-0001", kev: true) };
        var scan = Scan(findings, hardening: hardening, network:
            [Net(NetProtocol.Tcp, "0.0.0.0", 4444, null, null, "LISTENING", 42, flags: new NetworkFlag("NET_X", "Cổng <lạ>", RiskLevel.High))]);
        return new ReportInput("1.0.0", T0, "PC-TEST · Windows", "2026.12.01", scan, cves,
            new Dictionary<string, string> { ["contoso-app"] = "Contoso <App>" },
            SecurityScoreCalculator.Calculate(scan.Findings, cves, scan.Hardening), []);
    }

    [Fact]
    public void Html_is_self_contained_encoded_and_has_csp()
    {
        var html = ReportBuilder.BuildHtml(Input());

        Assert.StartsWith("<!DOCTYPE html>", html, StringComparison.Ordinal);
        Assert.Contains("Content-Security-Policy", html, StringComparison.Ordinal);
        Assert.Contains("script-src 'none'", html, StringComparison.Ordinal);
        // Dữ liệu độc hại được encode, không thành thẻ thật.
        Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        // Không tài nguyên ngoài.
        // Mọi "<" còn lại là thẻ thật do ReportBuilder sinh: không thẻ nào có src/href.
        Assert.DoesNotMatch(@"<[^>]*\s(src|href)\s*=", html);
        Assert.DoesNotContain("<link", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(ReportBuilder.NvdNotice, html, StringComparison.Ordinal);
        Assert.Contains("@media print", html, StringComparison.Ordinal);
        Assert.Contains("KHẨN CẤP - CISA KEV", html, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Json_has_schema_metadata_and_masks_secrets()
    {
        var json = ReportBuilder.BuildJson(Input());
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        Assert.Equal(ReportBuilder.SchemaVersion, root.GetProperty("schemaVersion").GetInt32());
        Assert.Equal("1.0.0", root.GetProperty("appVersion").GetString());
        Assert.True(root.TryGetProperty("scanStartedUtc", out _));
        Assert.True(root.TryGetProperty("generatedUtc", out _));
        Assert.Equal(2, root.GetProperty("findings").GetArrayLength());
        Assert.Equal(1, root.GetProperty("vulnerabilities").GetArrayLength());
        Assert.True(root.GetProperty("vulnerabilities")[0].GetProperty("cisaKev").GetBoolean());
        Assert.Equal(ReportBuilder.NvdNotice, root.GetProperty("dataSources").GetProperty("notice").GetString());
        Assert.DoesNotContain("hunter2", json, StringComparison.Ordinal);
        Assert.DoesNotContain("abc123", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Html_lists_only_medium_and_above_findings()
    {
        var html = ReportBuilder.BuildHtml(Input());
        Assert.DoesNotContain("SafeSvc", html, StringComparison.Ordinal);
        Assert.Contains("rủi ro thấp/an toàn không liệt kê", html, StringComparison.Ordinal);
    }
}
