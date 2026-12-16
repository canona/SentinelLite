using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Vulnerabilities;

namespace SentinelLite.Core.ThreatIntel;

/// <summary>Lưu trữ cục bộ dữ liệu cảnh báo (SQLite ở tầng Data).</summary>
public interface IThreatIntelStore
{
    Task<DateTimeOffset?> GetCpeLastSyncAsync(string cpe, CancellationToken cancellationToken);
    Task SaveNvdCvesAsync(string cpe, IReadOnlyList<NvdCveRecord> cves, DateTimeOffset fetchedUtc, CancellationToken cancellationToken);
    Task MarkCpeSyncedAsync(string cpe, DateTimeOffset syncedUtc, bool full, int totalResults, CancellationToken cancellationToken);
    Task<IReadOnlyList<NvdCveRecord>> GetCvesForCpeAsync(string cpe, CancellationToken cancellationToken);
    Task ReplaceKevAsync(KevCatalog catalog, CancellationToken cancellationToken);
    Task<IReadOnlyDictionary<string, KevEntry>> GetKevAsync(CancellationToken cancellationToken);
    Task SaveFeedItemsAsync(IReadOnlyList<FeedItem> items, DateTimeOffset fetchedUtc, CancellationToken cancellationToken);
    Task<IReadOnlyList<FeedItem>> GetFeedItemsAsync(int limit, CancellationToken cancellationToken);
    Task<FeedSyncStatus?> GetFeedStatusAsync(DataSourceKind source, CancellationToken cancellationToken);
    Task RecordFeedAttemptAsync(DataSourceKind source, DateTimeOffset attemptUtc, bool success, string? failureMessage, int? itemCount, CancellationToken cancellationToken);
}

public sealed record SourceSyncResult(DataSourceKind Source, bool Success, string Message);

/// <summary>
/// Đồng bộ KEV, NVD (chỉ các CPE của phần mềm thực sự có trên máy) và feed NCSC tùy chọn, rồi đối chiếu tại máy.
/// Lỗi một nguồn không chặn nguồn khác; lỗi mạng → dùng cache, UI hiện thời điểm dữ liệu.
/// Chỉ gửi đi: chuỗi CPE sản phẩm (công khai) – không gửi inventory, hash hay command-line.
/// </summary>
public sealed class ThreatIntelService(
    IThreatIntelStore store,
    KevClient kev,
    NvdClient nvd,
    SafeHttpClient http,
    IClock clock,
    ILogger<ThreatIntelService>? logger = null)
{
    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;

    public static readonly TimeSpan AutoSyncInterval = TimeSpan.FromHours(12);

    public async Task<bool> IsAutoSyncDueAsync(CancellationToken cancellationToken)
    {
        var s = await store.GetFeedStatusAsync(DataSourceKind.CisaKev, cancellationToken).ConfigureAwait(false);
        return s?.LastSuccessUtc is not { } last || clock.UtcNow - last > AutoSyncInterval;
    }

    public async Task<IReadOnlyList<SourceSyncResult>> SyncAsync(IEnumerable<string> cpes, Uri? ncscFeed, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(cpes);
        var results = new List<SourceSyncResult>();

        progress?.Report(new("Đang tải CISA KEV…", null, 5));
        results.Add(await RunAsync(DataSourceKind.CisaKev, async () =>
        {
            var catalog = await kev.FetchAsync(cancellationToken).ConfigureAwait(false);
            if (catalog.Entries.Count == 0)
            {
                throw new FeedPolicyException("Danh sách KEV rỗng – giữ dữ liệu cũ.");
            }

            await store.ReplaceKevAsync(catalog, cancellationToken).ConfigureAwait(false);
            return (catalog.Entries.Count, $"{catalog.Entries.Count} CVE (bản {catalog.CatalogVersion})");
        }, cancellationToken).ConfigureAwait(false));

        var list = cpes.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var failures = new List<string>();
        var count = 0;
        for (var i = 0; i < list.Count; i++)
        {
            var cpe = list[i];
            progress?.Report(new("Đang đồng bộ NVD…", $"{i + 1}/{list.Count}: {CpeName.Unescape(cpe)}", 10 + (85.0 * i / Math.Max(1, list.Count))));
            try
            {
                var last = await store.GetCpeLastSyncAsync(cpe, cancellationToken).ConfigureAwait(false);
                var started = clock.UtcNow;
                var (total, full) = await nvd.SyncCpeAsync(cpe, last, started,
                    page => store.SaveNvdCvesAsync(cpe, page.Items, clock.UtcNow, cancellationToken), cancellationToken).ConfigureAwait(false);
                await store.MarkCpeSyncedAsync(cpe, started, full, total, cancellationToken).ConfigureAwait(false);
                count++;
            }
            catch (Exception ex) when (ex is FeedHttpException or FeedPolicyException or HttpRequestException or System.Text.Json.JsonException)
            {
                _logger.LogWarning("NVD {Cpe}: {Message}", cpe, ex.Message);
                failures.Add($"{CpeName.Unescape(cpe)}: {ex.Message}");
            }
        }

        var nvdOk = failures.Count == 0;
        var nvdMsg = nvdOk ? $"{count} sản phẩm" : $"{count}/{list.Count} sản phẩm; lỗi: {string.Join("; ", failures.Take(3))}";
        await store.RecordFeedAttemptAsync(DataSourceKind.Nvd, clock.UtcNow, nvdOk || count > 0, nvdOk ? null : nvdMsg, count, cancellationToken).ConfigureAwait(false);
        results.Add(new SourceSyncResult(DataSourceKind.Nvd, nvdOk, nvdMsg));

        if (ncscFeed is not null)
        {
            progress?.Report(new("Đang tải feed NCSC…", null, 96));
            results.Add(await RunAsync(DataSourceKind.NcscVn, async () =>
            {
                var bytes = await http.GetBytesAsync(ncscFeed, FeedParser.Policy, null, cancellationToken).ConfigureAwait(false);
                var items = FeedParser.Parse(bytes);
                await store.SaveFeedItemsAsync(items, clock.UtcNow, cancellationToken).ConfigureAwait(false);
                return (items.Count, $"{items.Count} tin");
            }, cancellationToken).ConfigureAwait(false));
        }

        progress?.Report(new("Hoàn tất đồng bộ", null, 100));
        return results;
    }

    private async Task<SourceSyncResult> RunAsync(DataSourceKind source, Func<Task<(int Count, string Message)>> run, CancellationToken ct)
    {
        try
        {
            var (n, msg) = await run().ConfigureAwait(false);
            await store.RecordFeedAttemptAsync(source, clock.UtcNow, true, null, n, ct).ConfigureAwait(false);
            return new SourceSyncResult(source, true, msg);
        }
        catch (Exception ex) when (ex is FeedHttpException or FeedPolicyException or HttpRequestException or System.Text.Json.JsonException or System.Xml.XmlException)
        {
            _logger.LogWarning("Nguồn {Source} lỗi: {Message}", source, ex.Message);
            await store.RecordFeedAttemptAsync(source, clock.UtcNow, false, ex.Message, null, ct).ConfigureAwait(false);
            return new SourceSyncResult(source, false, ex.Message + " (dùng dữ liệu đã lưu)");
        }
    }

    /// <summary>Đối chiếu tại máy bằng dữ liệu đã lưu (không cần mạng).</summary>
    public async Task<IReadOnlyList<CveMatch>> AssessAsync(IReadOnlyList<SoftwareMatch> matches, NvdConfigurationEvaluator evaluator, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(matches);
        var byCpe = new Dictionary<string, IReadOnlyList<NvdCveRecord>>(StringComparer.OrdinalIgnoreCase);
        foreach (var cpe in matches.Select(m => m.Product.Cpe).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase))
        {
            byCpe[cpe] = await store.GetCvesForCpeAsync(cpe, cancellationToken).ConfigureAwait(false);
        }

        var kevIds = (await store.GetKevAsync(cancellationToken).ConfigureAwait(false)).Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var status = await store.GetFeedStatusAsync(DataSourceKind.Nvd, cancellationToken).ConfigureAwait(false);
        return VulnerabilityAssessor.Assess(matches, cpe => byCpe.TryGetValue(cpe, out var l) ? l : [], kevIds, evaluator,
            status?.LastSuccessUtc ?? clock.UtcNow);
    }
}
