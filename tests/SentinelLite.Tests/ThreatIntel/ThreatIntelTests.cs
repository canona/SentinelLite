using System.Net;
using System.Text;
using System.Xml;
using SentinelLite.Core.Model;
using SentinelLite.Core.ThreatIntel;
using SentinelLite.Core.Vulnerabilities;
using SentinelLite.Tests.Core;

namespace SentinelLite.Tests.ThreatIntel;

/// <summary>HttpMessageHandler giả: không có kết nối mạng thật nào trong test.</summary>
internal sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
{
    public List<HttpRequestMessage> Requests { get; } = [];

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Add(request);
        var r = respond(request);
        r.RequestMessage ??= request;
        return Task.FromResult(r);
    }

    public static HttpResponseMessage Ok(string body, string mediaType) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, mediaType) };
}

public sealed class SafeHttpTests
{
    private static readonly HttpFetchPolicy Json = new(1024, ["application/json"], TimeSpan.FromSeconds(5));

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Rejects_plain_http_without_sending()
    {
        var h = new FakeHandler(_ => FakeHandler.Ok("{}", "application/json"));
        using var http = new HttpClient(h);
        await Assert.ThrowsAsync<FeedPolicyException>(() => new SafeHttpClient(http).GetBytesAsync(new Uri("http://example.invalid/x"), Json, null, Ct));
        Assert.Empty(h.Requests);
    }

    [Fact]
    public async Task Rejects_redirect_to_http()
    {
        var h = new FakeHandler(r =>
        {
            var resp = FakeHandler.Ok("{}", "application/json");
            resp.RequestMessage = new HttpRequestMessage(HttpMethod.Get, "http://downgraded.invalid/x");
            return resp;
        });
        using var http = new HttpClient(h);
        await Assert.ThrowsAsync<FeedPolicyException>(() => new SafeHttpClient(http).GetBytesAsync(new Uri("https://example.invalid/x"), Json, null, Ct));
    }

    [Fact]
    public async Task Rejects_wrong_content_type()
    {
        using var http = new HttpClient(new FakeHandler(_ => FakeHandler.Ok("<html/>", "text/html")));
        await Assert.ThrowsAsync<FeedPolicyException>(() => new SafeHttpClient(http).GetBytesAsync(new Uri("https://example.invalid/x"), Json, null, Ct));
    }

    [Fact]
    public async Task Rejects_oversize_by_header_and_by_stream()
    {
        using var http = new HttpClient(new FakeHandler(_ => FakeHandler.Ok(new string('a', 2000), "application/json")));
        await Assert.ThrowsAsync<FeedPolicyException>(() => new SafeHttpClient(http).GetBytesAsync(new Uri("https://example.invalid/x"), Json, null, Ct));

        await using var stream = new MemoryStream(new byte[5000]);
        await Assert.ThrowsAsync<FeedPolicyException>(() => SafeHttpClient.ReadLimitedAsync(stream, 4096, Ct));
    }

    [Fact]
    public async Task Http_error_carries_status_and_success_returns_bytes()
    {
        using var http1 = new HttpClient(new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.TooManyRequests)));
        var ex = await Assert.ThrowsAsync<FeedHttpException>(() => new SafeHttpClient(http1).GetBytesAsync(new Uri("https://example.invalid/x"), Json, null, Ct));
        Assert.Equal(HttpStatusCode.TooManyRequests, ex.Status);

        var h = new FakeHandler(_ => FakeHandler.Ok("{\"a\":1}", "application/json"));
        using var http2 = new HttpClient(h);
        var bytes = await new SafeHttpClient(http2).GetBytesAsync(new Uri("https://example.invalid/x"), Json,
            new Dictionary<string, string> { ["apiKey"] = "k" }, Ct);
        Assert.Equal("{\"a\":1}", Encoding.UTF8.GetString(bytes));
        Assert.Equal("k", h.Requests[0].Headers.GetValues("apiKey").Single());
    }
}

public sealed class RateLimiterTests
{
    [Fact]
    public async Task Waits_when_window_is_full()
    {
        var now = new DateTimeOffset(2026, 12, 16, 0, 0, 0, TimeSpan.Zero);
        var delays = new List<TimeSpan>();
        using var limiter = new SlidingWindowRateLimiter(2, TimeSpan.FromSeconds(30), () => now, (d, _) =>
        {
            delays.Add(d);
            now += d;
            return Task.CompletedTask;
        });
        await limiter.WaitAsync(TestContext.Current.CancellationToken);
        now += TimeSpan.FromSeconds(10);
        await limiter.WaitAsync(TestContext.Current.CancellationToken);
        Assert.Empty(delays);
        await limiter.WaitAsync(TestContext.Current.CancellationToken);
        Assert.Equal([TimeSpan.FromSeconds(20)], delays);
    }
}

public sealed class FeedParsingTests
{
    [Fact]
    public void Kev_parse_skips_invalid_ids()
    {
        const string json = """
            {"title":"CISA Catalog of Known Exploited Vulnerabilities","catalogVersion":"2099.01.01","dateReleased":"2099-01-01T12:00:00.000Z","count":3,
             "vulnerabilities":[
               {"cveID":"CVE-2099-0001","vendorProject":"7-Zip","product":"7-Zip","vulnerabilityName":"x","dateAdded":"2099-01-01","shortDescription":"d","requiredAction":"a","dueDate":"2099-01-22","knownRansomwareCampaignUse":"Unknown"},
               {"cveID":"NOT-A-CVE"},
               {"vendorProject":"missing id"}
             ]}
            """;
        var k = KevClient.Parse(Encoding.UTF8.GetBytes(json));
        Assert.Equal("2099.01.01", k.CatalogVersion);
        var e = Assert.Single(k.Entries);
        Assert.Equal("CVE-2099-0001", e.CveId);
        Assert.Equal(new DateOnly(2099, 1, 22), e.DueDate);
    }

    [Fact]
    public void Rss_items_are_text_only_with_safe_links()
    {
        const string rss = """
            <?xml version="1.0" encoding="utf-8"?>
            <rss version="2.0"><channel><title>T</title>
              <item><title>Cảnh báo &lt;b&gt;lỗ hổng&lt;/b&gt;</title><link>https://example.invalid/a</link><guid>g1</guid>
                    <pubDate>Wed, 16 Dec 2026 08:00:00 GMT</pubDate><description><![CDATA[<script>alert(1)</script><p>Nội   dung</p>]]></description></item>
              <item><title>Liên kết lạ</title><link>javascript:alert(1)</link></item>
            </channel></rss>
            """;
        var items = FeedParser.Parse(Encoding.UTF8.GetBytes(rss));
        Assert.Equal(2, items.Count);
        Assert.Equal("Cảnh báo lỗ hổng", items[0].Title);
        Assert.Equal("https://example.invalid/a", items[0].Link);
        Assert.Equal("g1", items[0].Id);
        Assert.DoesNotContain("<", items[0].Summary, StringComparison.Ordinal);
        Assert.Equal(new DateTimeOffset(2026, 12, 16, 8, 0, 0, TimeSpan.Zero), items[0].PublishedUtc);
        Assert.Null(items[1].Link);
    }

    [Fact]
    public void Atom_feed_is_supported()
    {
        const string atom = """
            <feed xmlns="http://www.w3.org/2005/Atom"><title>T</title>
              <entry><id>urn:x:1</id><title>Tin 1</title><link rel="alternate" href="https://example.invalid/1"/><updated>2026-12-15T00:00:00Z</updated><summary>S</summary></entry>
            </feed>
            """;
        var item = Assert.Single(FeedParser.Parse(Encoding.UTF8.GetBytes(atom)));
        Assert.Equal("urn:x:1", item.Id);
        Assert.Equal("https://example.invalid/1", item.Link);
    }

    [Fact]
    public void Dtd_and_external_entities_are_rejected()
    {
        const string xxe = """
            <?xml version="1.0"?>
            <!DOCTYPE rss [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]>
            <rss version="2.0"><channel><item><title>&xxe;</title></item></channel></rss>
            """;
        Assert.Throws<XmlException>(() => FeedParser.Parse(Encoding.UTF8.GetBytes(xxe)));

        const string bomb = """
            <?xml version="1.0"?>
            <!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>
            <rss version="2.0"><channel><item><title>&lol2;</title></item></channel></rss>
            """;
        Assert.Throws<XmlException>(() => FeedParser.Parse(Encoding.UTF8.GetBytes(bomb)));
    }

    [Fact]
    public void Non_feed_xml_is_rejected() => Assert.Throws<XmlException>(() => FeedParser.Parse(Encoding.UTF8.GetBytes("<html/>")));
}

public sealed class NvdClientTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static string Page(int start, int perPage, int total, params string[] ids)
    {
        var items = string.Join(',', ids.Select(i => "{\"cve\":{\"id\":\"" + i + "\",\"lastModified\":\"2099-01-01T00:00:00.000\",\"configurations\":[]}}"));
        return $"{{\"resultsPerPage\":{perPage},\"startIndex\":{start},\"totalResults\":{total},\"vulnerabilities\":[{items}]}}";
    }

    [Fact]
    public void Builds_query_with_cpe_and_lastmod_window()
    {
        var u = NvdClient.BuildUri("cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", 1000,
            new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2026, 12, 16, 8, 0, 0, TimeSpan.Zero));
        Assert.Equal("https", u.Scheme);
        Assert.Equal("services.nvd.nist.gov", u.Host);
        Assert.Contains("virtualMatchString=cpe%3A2.3%3Aa%3A7-zip%3A7-zip", u.AbsoluteUri, StringComparison.Ordinal);
        Assert.Contains("startIndex=1000", u.Query, StringComparison.Ordinal);
        Assert.Contains("lastModStartDate=2026-12-01T00%3A00%3A00.000%2B00%3A00", u.AbsoluteUri, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Paginates_and_retries_transient_errors_with_api_key_header()
    {
        var calls = 0;
        var h = new FakeHandler(r =>
        {
            calls++;
            if (calls == 2)
            {
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }

            return r.RequestUri!.Query.Contains("startIndex=0", StringComparison.Ordinal)
                ? FakeHandler.Ok(Page(0, 2, 3, "CVE-2099-0001", "CVE-2099-0002"), "application/json")
                : FakeHandler.Ok(Page(2, 2, 3, "CVE-2099-0003"), "application/json");
        });
        using var http = new HttpClient(h);
        using var limiter = new SlidingWindowRateLimiter(100, TimeSpan.FromSeconds(30));
        var waits = new List<TimeSpan>();
        var client = new NvdClient(new SafeHttpClient(http), limiter, () => "secret-key")
        {
            Delay = (d, _) =>
            {
                waits.Add(d);
                return Task.CompletedTask;
            },
        };
        var got = new List<string>();
        var (total, full) = await client.SyncCpeAsync("cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", null, DateTimeOffset.UtcNow,
            p =>
            {
                got.AddRange(p.Items.Select(i => i.CveId));
                return Task.CompletedTask;
            }, Ct);

        Assert.Equal(3, total);
        Assert.True(full);
        Assert.Equal(["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"], got);
        Assert.Equal([TimeSpan.FromSeconds(6)], waits);
        Assert.All(h.Requests, r => Assert.Equal("secret-key", r.Headers.GetValues("apiKey").Single()));
        Assert.DoesNotContain(h.Requests, r => r.RequestUri!.Query.Contains("lastMod", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Incremental_sync_uses_lastmod_and_gives_up_after_retries()
    {
        var h = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.Forbidden));
        using var http = new HttpClient(h);
        using var limiter = new SlidingWindowRateLimiter(100, TimeSpan.FromSeconds(30));
        var client = new NvdClient(new SafeHttpClient(http), limiter, () => null) { Delay = (_, _) => Task.CompletedTask };
        var now = new DateTimeOffset(2026, 12, 16, 0, 0, 0, TimeSpan.Zero);
        await Assert.ThrowsAsync<FeedHttpException>(() => client.SyncCpeAsync("cpe:2.3:a:x:y:*:*:*:*:*:*:*:*", now.AddDays(-3), now, _ => Task.CompletedTask, Ct));
        Assert.Equal(4, h.Requests.Count);
        Assert.All(h.Requests, r =>
        {
            Assert.Contains("lastModStartDate", r.RequestUri!.Query, StringComparison.Ordinal);
            Assert.False(r.Headers.Contains("apiKey"));
        });
    }
}

internal sealed class MemoryThreatIntelStore : IThreatIntelStore
{
    public Dictionary<string, List<NvdCveRecord>> Cves { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, DateTimeOffset> Synced { get; } = new(StringComparer.OrdinalIgnoreCase);
    public KevCatalog? Kev { get; private set; }
    public List<FeedItem> Feed { get; } = [];
    public Dictionary<DataSourceKind, (bool Success, string? Error, DateTimeOffset At)> Attempts { get; } = [];

    public Task<DateTimeOffset?> GetCpeLastSyncAsync(string cpe, CancellationToken cancellationToken) =>
        Task.FromResult<DateTimeOffset?>(Synced.TryGetValue(cpe, out var d) ? d : null);

    public Task SaveNvdCvesAsync(string cpe, IReadOnlyList<NvdCveRecord> cves, DateTimeOffset fetchedUtc, CancellationToken cancellationToken)
    {
        if (!Cves.TryGetValue(cpe, out var l))
        {
            Cves[cpe] = l = [];
        }

        l.AddRange(cves);
        return Task.CompletedTask;
    }

    public Task MarkCpeSyncedAsync(string cpe, DateTimeOffset syncedUtc, bool full, int totalResults, CancellationToken cancellationToken)
    {
        Synced[cpe] = syncedUtc;
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<NvdCveRecord>> GetCvesForCpeAsync(string cpe, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<NvdCveRecord>>(Cves.TryGetValue(cpe, out var l) ? l : []);

    public Task ReplaceKevAsync(KevCatalog catalog, CancellationToken cancellationToken)
    {
        Kev = catalog;
        return Task.CompletedTask;
    }

    public Task<IReadOnlyDictionary<string, KevEntry>> GetKevAsync(CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyDictionary<string, KevEntry>>((Kev?.Entries ?? []).ToDictionary(e => e.CveId, StringComparer.OrdinalIgnoreCase));

    public Task SaveFeedItemsAsync(IReadOnlyList<FeedItem> items, DateTimeOffset fetchedUtc, CancellationToken cancellationToken)
    {
        Feed.AddRange(items);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<FeedItem>> GetFeedItemsAsync(int limit, CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<FeedItem>>(Feed.Take(limit).ToList());

    public Task<FeedSyncStatus?> GetFeedStatusAsync(DataSourceKind source, CancellationToken cancellationToken) =>
        Task.FromResult(Attempts.TryGetValue(source, out var a)
            ? new FeedSyncStatus(source, true, a.Success ? a.At : null, a.At, a.Error, a.Error is not null)
            : null);

    public Task RecordFeedAttemptAsync(DataSourceKind source, DateTimeOffset attemptUtc, bool success, string? failureMessage, int? itemCount, CancellationToken cancellationToken)
    {
        Attempts[source] = (success, failureMessage, attemptUtc);
        return Task.CompletedTask;
    }
}

public sealed class ThreatIntelServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 16, 8, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task One_failing_source_does_not_block_others_and_is_recorded()
    {
        var h = new FakeHandler(r => r.RequestUri!.Host switch
        {
            "www.cisa.gov" => new HttpResponseMessage(HttpStatusCode.InternalServerError),
            "services.nvd.nist.gov" => FakeHandler.Ok(
                """{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2099-0001","lastModified":"2099-01-01T00:00:00.000","configurations":[]}}]}""",
                "application/json"),
            _ => FakeHandler.Ok("<rss version=\"2.0\"><channel><item><title>A</title><guid>1</guid></item></channel></rss>", "application/rss+xml"),
        });
        using var http = new HttpClient(h);
        var safe = new SafeHttpClient(http);
        using var limiter = new SlidingWindowRateLimiter(100, TimeSpan.FromSeconds(30));
        var store = new MemoryThreatIntelStore();
        var svc = new ThreatIntelService(store, new KevClient(safe), new NvdClient(safe, limiter, () => null), safe, new FixedClock(Now));

        var results = await svc.SyncAsync(["cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*"], new Uri("https://feed.example.invalid/rss"), null, TestContext.Current.CancellationToken);

        Assert.False(results.Single(r => r.Source == DataSourceKind.CisaKev).Success);
        Assert.True(results.Single(r => r.Source == DataSourceKind.Nvd).Success);
        Assert.True(results.Single(r => r.Source == DataSourceKind.NcscVn).Success);
        Assert.Single(store.Cves["cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*"]);
        Assert.Single(store.Feed);
        Assert.False(store.Attempts[DataSourceKind.CisaKev].Success);
        Assert.Contains("500", store.Attempts[DataSourceKind.CisaKev].Error, StringComparison.Ordinal);
        Assert.True(await svc.IsAutoSyncDueAsync(TestContext.Current.CancellationToken));
        // Chỉ gửi đi chuỗi CPE – không có gì về máy.
        Assert.All(h.Requests, r => Assert.Equal(HttpMethod.Get, r.Method));
    }

    [Fact]
    public async Task Auto_sync_due_after_12_hours()
    {
        var store = new MemoryThreatIntelStore();
        using var http = new HttpClient(new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)));
        var safe = new SafeHttpClient(http);
        using var limiter = new SlidingWindowRateLimiter(5, TimeSpan.FromSeconds(30));
        var clock = new FixedClock(Now);
        var svc = new ThreatIntelService(store, new KevClient(safe), new NvdClient(safe, limiter, () => null), safe, clock);
        await store.RecordFeedAttemptAsync(DataSourceKind.CisaKev, Now.AddHours(-11), true, null, 1, TestContext.Current.CancellationToken);
        Assert.False(await svc.IsAutoSyncDueAsync(TestContext.Current.CancellationToken));
        await store.RecordFeedAttemptAsync(DataSourceKind.CisaKev, Now.AddHours(-13), true, null, 1, TestContext.Current.CancellationToken);
        Assert.True(await svc.IsAutoSyncDueAsync(TestContext.Current.CancellationToken));
    }
}
