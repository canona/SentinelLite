using SentinelLite.Core.Catalog;

namespace SentinelLite.Tests.Catalog;

public sealed class ProductCatalogTests
{
    private static string CatalogPath => Path.Combine(AppContext.BaseDirectory, "catalog", "product-catalog.json");

    private static ProductCatalog LoadShipped() => ProductCatalogLoader.Parse(File.ReadAllText(CatalogPath));

    [Fact]
    public void Shipped_catalog_is_valid_and_has_at_least_30_products()
    {
        var catalog = LoadShipped();
        var issues = ProductCatalogLoader.Validate(catalog);
        Assert.Empty(issues.Where(i => i.IsError).Select(i => $"{i.ProductId}: {i.Message}"));
        Assert.True(catalog.Products.Count >= 30, $"Catalog chỉ có {catalog.Products.Count} sản phẩm.");
    }

    [Theory]
    [InlineData("Google Chrome")]
    [InlineData("Microsoft Edge")]
    [InlineData("Mozilla Firefox")]
    [InlineData("7-Zip")]
    [InlineData("WinRAR")]
    [InlineData("VLC")]
    [InlineData("Zoom")]
    [InlineData("Teams")]
    [InlineData("Office")]
    [InlineData("Acrobat")]
    [InlineData("Java")]
    [InlineData("Python")]
    [InlineData("Node.js")]
    [InlineData("Git")]
    [InlineData("Visual Studio Code")]
    [InlineData("Notepad++")]
    [InlineData("PuTTY")]
    [InlineData("WinSCP")]
    [InlineData("FileZilla")]
    [InlineData("AnyDesk")]
    [InlineData("TeamViewer")]
    [InlineData("UltraViewer")]
    [InlineData("K-Lite")]
    [InlineData("OBS")]
    [InlineData("Telegram")]
    [InlineData("Zalo")]
    [InlineData("Foxit")]
    [InlineData("LibreOffice")]
    [InlineData("OpenVPN")]
    [InlineData("Wireshark")]
    public void Shipped_catalog_covers_required_product(string fragment)
    {
        Assert.Contains(LoadShipped().Products, p => p.Name.Contains(fragment, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Shipped_catalog_never_marks_missing_fields_as_verified()
    {
        foreach (var p in LoadShipped().Products)
        {
            Assert.Equal(ProductCatalogLoader.ComputeStatus(p), p.Verification.Status);
            if (p.Verification.Cpe?.Verified != true)
            {
                Assert.False(p.CanConfirm, $"{p.Id}: CPE chưa kiểm chứng không được Confirmed.");
                Assert.Null(p.ResolveVerifiedPackageId("winget", "1.0"));
            }
        }
    }

    [Fact]
    public void Display_name_patterns_do_not_overlap_on_sample_names()
    {
        var catalog = LoadShipped();
        string[] samples =
        [
            "Google Chrome", "Microsoft Edge", "Mozilla Firefox (x64 en-US)", "Mozilla Firefox ESR (x64 en-US)",
            "7-Zip 24.08 (x64)", "WinRAR 7.01 (64-bit)", "VLC media player", "Zoom Workplace (64-bit)",
            "Microsoft Teams classic", "Microsoft 365 Apps for enterprise - en-us", "Adobe Acrobat Reader DC",
            "Adobe Acrobat (64-bit)", "Java 8 Update 421 (64-bit)", "Python 3.12.4 (64-bit)", "Node.js", "Git",
            "Microsoft Visual Studio Code (User)", "Notepad++ (64-bit x64)", "PuTTY release 0.81 (64-bit)",
            "WinSCP 6.3.4", "FileZilla 3.67.1", "AnyDesk", "TeamViewer", "UltraViewer version 6.6.50",
            "K-Lite Codec Pack 18.6.0 Standard", "OBS Studio", "Telegram Desktop", "Zalo", "Foxit PDF Reader",
            "LibreOffice 24.8.0.3", "OpenVPN 2.6.12-I001 amd64", "Wireshark 4.2.6 x64",
        ];

        foreach (var name in samples)
        {
            var matches = catalog.Products.Where(p => System.Text.RegularExpressions.Regex.IsMatch(
                name, p.DisplayNamePattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase)).Select(p => p.Id).ToList();
            Assert.True(matches.Count == 1, $"'{name}' khớp {matches.Count} mục: {string.Join(", ", matches)}");
        }
    }

    [Theory]
    [InlineData("Python Launcher")]
    [InlineData("Git Extensions 4.2")]
    [InlineData("FileZilla Server")]
    [InlineData("OpenVPN Connect")]
    [InlineData("Microsoft Edge WebView2 Runtime")]
    [InlineData("Microsoft Edge Update")]
    public void Display_name_patterns_reject_lookalike_products(string name)
    {
        var hits = LoadShipped().Products.Where(p => System.Text.RegularExpressions.Regex.IsMatch(
            name, p.DisplayNamePattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase)).Select(p => p.Id);
        Assert.Empty(hits);
    }

    [Fact]
    public void Validate_detects_duplicate_regex_and_package_id()
    {
        var a = Product("a", "^Foo$", "Pub.Foo");
        var b = Product("b", "^Foo$", "Pub.Foo");
        var issues = ProductCatalogLoader.Validate(Catalog(a, b));
        Assert.Contains(issues, i => i.ProductId == "b" && i.Message.Contains("displayNamePattern", StringComparison.Ordinal));
        Assert.Contains(issues, i => i.ProductId == "b" && i.Message.Contains("Trùng Package ID", StringComparison.Ordinal));
    }

    [Fact]
    public void Same_package_id_under_different_managers_is_allowed()
    {
        var a = Product("a", "^Foo$", null) with
        {
            PackageIds = new Dictionary<string, string> { ["winget"] = "foo", ["apt"] = "foo" },
        };
        Assert.DoesNotContain(ProductCatalogLoader.Validate(Catalog(a)), i => i.Message.Contains("Package ID", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("Pub.Foo && calc", true)]
    [InlineData("Pub Foo", true)]
    [InlineData("Pub.Foo;rm", true)]
    [InlineData("-Pub.Foo", true)]
    [InlineData("Notepad++.Notepad++", false)]
    [InlineData("Adobe.Acrobat.Reader.64-bit", false)]
    [InlineData("libssl3", false)]
    public void Validate_rejects_unsafe_package_ids(string id, bool expectError)
    {
        var issues = ProductCatalogLoader.Validate(Catalog(Product("a", "^Foo$", id)));
        Assert.Equal(expectError, issues.Any(i => i.Message.Contains("Package ID", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", false)]
    [InlineData("cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:*:*:*:*:*:*:*:*", false)]
    [InlineData("cpe:2.3:a:google:chrome:120.0:*:*:*:*:*:*:*", true)]
    [InlineData("cpe:/a:google:chrome", true)]
    public void Validate_checks_cpe_format(string cpe, bool expectError)
    {
        var issues = ProductCatalogLoader.Validate(Catalog(Product("a", "^Foo$", null) with { Cpe = cpe }));
        Assert.Equal(expectError, issues.Any(i => i.Message.StartsWith("cpe", StringComparison.Ordinal)));
    }

    [Fact]
    public void Validate_rejects_verified_flag_without_source_or_date()
    {
        var p = Product("a", "^Foo$", "Pub.Foo") with
        {
            Verification = new CatalogVerification
            {
                Status = "verified",
                VerifiedDate = null,
                Packages = new Dictionary<string, FieldVerification> { ["winget"] = new() { Verified = true, Source = "" } },
            },
        };
        var issues = ProductCatalogLoader.Validate(Catalog(p));
        Assert.Contains(issues, i => i.Message.Contains("verifiedDate", StringComparison.Ordinal));
        Assert.Contains(issues, i => i.Message.Contains("nguồn kiểm chứng", StringComparison.Ordinal));
    }

    [Fact]
    public void Validate_rejects_non_https_url_and_unanchored_pattern()
    {
        var p = Product("a", "Foo", null) with { OfficialUrl = "http://example.com/" };
        var issues = ProductCatalogLoader.Validate(Catalog(p));
        Assert.Contains(issues, i => i.Message.Contains("HTTPS", StringComparison.Ordinal));
        Assert.Contains(issues, i => i.Message.Contains("neo đầu", StringComparison.Ordinal));
    }

    [Fact]
    public void Parse_rejects_unknown_fields()
    {
        const string json = """
            { "schemaVersion": 1, "catalogVersion": "x", "releaseDate": "2026-01-01", "products": [], "evil": 1 }
            """;
        Assert.ThrowsAny<System.Text.Json.JsonException>(() => ProductCatalogLoader.Parse(json));
    }

    [Fact]
    public void Catalog_is_stale_after_90_days()
    {
        var c = Catalog() with { ReleaseDate = new DateOnly(2026, 1, 1) };
        Assert.False(c.IsStale(new DateTimeOffset(2026, 3, 31, 0, 0, 0, TimeSpan.Zero)));
        Assert.True(c.IsStale(new DateTimeOffset(2026, 4, 2, 0, 0, 0, TimeSpan.Zero)));
    }

    [Theory]
    [InlineData("3.12.4", "Python.Python.3.12")]
    [InlineData("3.1.2", "Python.Python.3.1")]
    [InlineData("3.13", "Python.Python.3.13")]
    [InlineData("3.9.1", null)]
    [InlineData(null, null)]
    public void Package_id_by_version_prefix_matches_whole_segments(string? version, string? expected)
    {
        var p = Product("py", "^Python$", null) with
        {
            Cpe = "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*",
            PackageIdsByVersionPrefix = new Dictionary<string, IReadOnlyDictionary<string, string>>
            {
                ["winget"] = new Dictionary<string, string>
                {
                    ["3.1"] = "Python.Python.3.1",
                    ["3.12"] = "Python.Python.3.12",
                    ["3.13"] = "Python.Python.3.13",
                },
            },
            Verification = Verified(cpe: true, winget: true),
        };
        Assert.Equal(expected, p.ResolveVerifiedPackageId("winget", version));
        Assert.Null(p.ResolveVerifiedPackageId("apt", version));
    }

    [Fact]
    public void Unverified_winget_or_cpe_yields_no_patch_button()
    {
        var baseP = Product("a", "^Foo$", "Pub.Foo") with { Cpe = "cpe:2.3:a:pub:foo:*:*:*:*:*:*:*:*" };
        Assert.Null((baseP with { Verification = Verified(cpe: true, winget: false) }).ResolveVerifiedPackageId("winget", "1.0"));
        Assert.Null((baseP with { Verification = Verified(cpe: false, winget: true) }).ResolveVerifiedPackageId("winget", "1.0"));
        Assert.Equal("Pub.Foo", (baseP with { Verification = Verified(cpe: true, winget: true) }).ResolveVerifiedPackageId("winget", "1.0"));
        Assert.Null((baseP with { VersionMatchingSupported = false, Verification = Verified(cpe: true, winget: true) }).ResolveVerifiedPackageId("winget", "1.0"));
    }

    private static CatalogVerification Verified(bool cpe, bool winget) => new()
    {
        Status = "partial",
        VerifiedDate = new DateOnly(2026, 12, 16),
        Cpe = new FieldVerification { Verified = cpe, Source = "test" },
        Packages = new Dictionary<string, FieldVerification> { ["winget"] = new() { Verified = winget, Source = "test" } },
    };

    private static CatalogProduct Product(string id, string pattern, string? winget) => new()
    {
        Id = id,
        Name = id,
        DisplayNamePattern = pattern,
        PackageIds = winget is null ? null : new Dictionary<string, string> { ["winget"] = winget },
        Verification = new CatalogVerification { Status = "unverified" },
    };

    private static ProductCatalog Catalog(params CatalogProduct[] products) => new()
    {
        SchemaVersion = 1,
        CatalogVersion = "test",
        ReleaseDate = new DateOnly(2026, 12, 16),
        Products = products,
    };
}
