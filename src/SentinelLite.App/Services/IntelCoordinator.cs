using Microsoft.Extensions.Logging;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.ThreatIntel;
using SentinelLite.Core.Vulnerabilities;
using SentinelLite.Data;

namespace SentinelLite.App.Services;

public static class SettingKeys
{
    public const string AutoSync = "sync.autoOnStart";
    public const string NcscFeedUrl = "ncsc.feedUrl";
    public const string NvdSecretName = "NVD";
}

/// <summary>
/// Đồng bộ CISA KEV / NVD / NCSC và đối chiếu CVE tại máy. Chỉ gửi ra ngoài chuỗi CPE (công khai) của sản phẩm trong catalog
/// đang có trên máy – không gửi inventory, hash, command-line. API key NVD đọc từ Credential Manager, không log.
/// </summary>
public sealed class IntelCoordinator(
    AppState state,
    IThreatIntelStore store,
    SafeHttpClient http,
    ISecretStore secrets,
    SettingsRepository settings,
    IPlatformIdentity platform,
    IClock clock,
    ILoggerFactory loggers)
{
    private readonly ILogger _logger = loggers.CreateLogger<IntelCoordinator>();
    private CancellationTokenSource? _cts;

    public Func<CancellationToken, Task>? AfterSync { get; set; }

    public void Cancel() => _cts?.Cancel();

    public async Task<Uri?> GetNcscFeedAsync(CancellationToken ct)
    {
        var s = await settings.GetAsync(SettingKeys.NcscFeedUrl, ct);
        return Uri.TryCreate(s, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps ? u : null;
    }

    /// <summary>Nút "Đồng bộ ngay" (và tự đồng bộ khi mở app).</summary>
    public async Task SyncNowAsync()
    {
        if (!state.IsIdle)
        {
            return;
        }

        using var cts = new CancellationTokenSource();
        _cts = cts;
        try
        {
            await SyncAsync(state.SoftwareMatches, cts.Token);
            if (AfterSync is { } after)
            {
                await after(cts.Token);
            }
        }
        catch (OperationCanceledException)
        {
            state.StatusText = "Đã hủy đồng bộ.";
        }
        finally
        {
            _cts = null;
        }
    }

    public async Task SyncAsync(IReadOnlyList<SoftwareMatch> matches, CancellationToken ct)
    {
        state.IsSyncing = true;
        try
        {
            var cpes = matches
                .Where(m => m.Product.Cpe is not null && m.Product.Verification.Cpe?.Verified == true)
                .Select(m => m.Product.Cpe!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            string? key;
            try
            {
                key = secrets.Read(SettingKeys.NvdSecretName);
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogWarning("Không đọc được NVD API key từ Credential Manager: {Message}", ex.Message);
                key = null;
            }

            using var limiter = new SlidingWindowRateLimiter(string.IsNullOrEmpty(key) ? 5 : 50, TimeSpan.FromSeconds(30));
            var nvd = new NvdClient(http, limiter, () => key, loggers.CreateLogger<NvdClient>());
            var service = new ThreatIntelService(store, new KevClient(http), nvd, http, clock, loggers.CreateLogger<ThreatIntelService>());
            var progress = new Progress<ScanProgress>(p =>
            {
                state.StatusText = p.Detail is null ? p.Stage : $"{p.Stage} {p.Detail}";
                state.ProgressPercent = p.Percent;
            });
            var results = await service.SyncAsync(cpes, await GetNcscFeedAsync(ct), progress, ct);
            state.StatusText = "Đồng bộ: " + string.Join(" · ", results.Select(r => $"{SourceName(r.Source)} {(r.Success ? "✓" : "✗")} {r.Message}"));
            _logger.LogInformation("Đồng bộ xong ({Count} CPE): {Summary}", cpes.Count, state.StatusText);
        }
        finally
        {
            state.IsSyncing = false;
            state.ProgressPercent = null;
            await RefreshStatusAsync(CancellationToken.None);
        }
    }

    public async Task<IReadOnlyList<CveMatch>> AssessAsync(IReadOnlyList<SoftwareMatch> matches, CancellationToken ct)
    {
        using var limiter = new SlidingWindowRateLimiter(1, TimeSpan.FromSeconds(1));
        var service = new ThreatIntelService(store, new KevClient(http), new NvdClient(http, limiter, () => null), http, clock);
        return await service.AssessAsync(matches, new NvdConfigurationEvaluator(platform), ct);
    }

    public async Task<bool> IsAutoSyncDueAsync(CancellationToken ct)
    {
        if (!await settings.GetBoolAsync(SettingKeys.AutoSync, true, ct))
        {
            return false;
        }

        var s = await store.GetFeedStatusAsync(DataSourceKind.CisaKev, ct);
        return s?.LastSuccessUtc is not { } last || clock.UtcNow - last > ThreatIntelService.AutoSyncInterval;
    }

    public async Task RefreshStatusAsync(CancellationToken ct)
    {
        var map = new Dictionary<DataSourceKind, FeedSyncStatus?>();
        foreach (var s in new[] { DataSourceKind.CisaKev, DataSourceKind.Nvd, DataSourceKind.NcscVn })
        {
            map[s] = await store.GetFeedStatusAsync(s, ct);
        }

        state.FeedStatus = map;
        state.NcscConfigured = await GetNcscFeedAsync(ct) is not null;
        state.NcscItems = await store.GetFeedItemsAsync(50, ct);
    }

    public static string SourceName(DataSourceKind s) => s switch
    {
        DataSourceKind.CisaKev => "CISA KEV",
        DataSourceKind.Nvd => "NVD",
        DataSourceKind.NcscVn => "NCSC VN",
        _ => s.ToString(),
    };
}
