using SentinelLite.App.Composition;
using SentinelLite.Core.Catalog;
using SentinelLite.Core.Model;
using SentinelLite.Core.Network;
using SentinelLite.Core.Scanning;
using SentinelLite.Core.Vulnerabilities;
using SentinelLite.Data;

namespace SentinelLite.Tests.AppLayer;

internal static class AppTestData
{
    public static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    public static SignatureInfo Unsigned => new(SignatureStatus.Unsigned, null, false, null);

    public static SignatureInfo Valid(string signer = "CN=Contoso, O=Contoso Ltd") => new(SignatureStatus.ValidEmbedded, signer, false, null);

    public static Finding F(
        AutorunKind kind, string name, string? path, int score, int? pid = null, bool background = false,
        SignatureInfo? sig = null, bool whitelisted = false, string? commandLine = null, string? displayName = null)
    {
        var item = new AutorunItem
        {
            Kind = kind,
            Name = name,
            DisplayName = displayName,
            ExecutablePath = path,
            ProcessId = pid,
            IsBackground = background,
            CommandLineMasked = commandLine,
        };
        var reasons = score > 0 ? new[] { new RiskReason("TEST", score, "Lý do <b>thử</b>") } : [];
        return new Finding(
            item,
            path is null ? null : new FileIdentity(path, 1, T0, new string('a', 64)),
            sig ?? Unsigned,
            new RiskAssessment(score, RiskAssessment.LevelFromScore(score), reasons, false),
            whitelisted,
            null);
    }

    public static NetworkAssessment Net(
        NetProtocol proto, string local, int port, string? remote, int? rport, string state, int pid,
        bool v6 = false, bool outbound = false, params NetworkFlag[] flags) =>
        new(new NetworkEndpoint(proto, v6, local, port, remote, rport, state, pid, "app.exe", @"C:\Apps\app.exe"), null, flags, outbound, false);

    public static ScanResult Scan(
        IReadOnlyList<Finding>? findings = null,
        IReadOnlyList<InstalledSoftware>? software = null,
        IReadOnlyList<HardeningCheckResult>? hardening = null,
        IReadOnlyList<NetworkAssessment>? network = null) => new()
    {
        Mode = ScanMode.Quick,
        StartedUtc = T0,
        CompletedUtc = T0.AddSeconds(5),
        Findings = findings ?? [],
        Software = software ?? [],
        Hardening = hardening ?? [],
        Network = network ?? [],
        Errors = [],
    };

    public static CatalogProduct Product(string id = "contoso-app", bool verified = true, string? packageId = "Contoso.App", string? url = "https://contoso.example/download") => new()
    {
        Id = id,
        Name = "Contoso App",
        DisplayNamePattern = "^Contoso App",
        Cpe = "cpe:2.3:a:contoso:app:*:*:*:*:*:*:*:*",
        PackageIds = packageId is null ? null : new Dictionary<string, string> { ["winget"] = packageId },
        OfficialUrl = url,
        Verification = new CatalogVerification
        {
            Status = verified ? "verified" : "unverified",
            Cpe = new FieldVerification { Verified = verified, Source = "test" },
            Packages = new Dictionary<string, FieldVerification> { ["winget"] = new() { Verified = verified, Source = "test" } },
            Url = new FieldVerification { Verified = url is not null, Source = "test" },
        },
    };

    public static SoftwareMatch Match(CatalogProduct p, string version = "1.0.0", MatchConfidence c = MatchConfidence.Confirmed) =>
        new(new InstalledSoftware("Contoso App", "Contoso", version, null, null, "HKLM", false), p, c, null, null);

    public static CveMatch Cve(string id, string product = "contoso-app", double? cvss = 9.8, bool kev = false,
        MatchConfidence c = MatchConfidence.Confirmed, string version = "1.0.0") =>
        new(id, product, version, c, cvss, cvss >= 9 ? "CRITICAL" : "HIGH", kev, "1.2.0", "Tóm tắt", T0);

    public static AppInfo Info(CatalogProduct? product = null) => new(
        "1.0.0",
        new AppPaths(Path.Combine(Path.GetTempPath(), "sl-test-" + Guid.NewGuid().ToString("N"))),
        new ProductCatalog
        {
            SchemaVersion = 1,
            CatalogVersion = "2026.12.01",
            ReleaseDate = new DateOnly(2026, 12, 1),
            Products = [product ?? Product()],
        },
        null);
}
