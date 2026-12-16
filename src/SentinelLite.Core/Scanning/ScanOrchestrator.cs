using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Network;
using SentinelLite.Core.Risk;
using SentinelLite.Core.Whitelisting;

namespace SentinelLite.Core.Scanning;

public sealed record ScanOptions
{
    public int MaxDegreeOfParallelism { get; init; } = Math.Max(2, Environment.ProcessorCount / 2);
    public TimeSpan SignatureTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan HashTimeout { get; init; } = TimeSpan.FromSeconds(20);
}

public sealed record ScanSourceError(string Source, string Message);

public sealed record ScanResult
{
    public required ScanMode Mode { get; init; }
    public required DateTimeOffset StartedUtc { get; init; }
    public required DateTimeOffset CompletedUtc { get; init; }
    public required IReadOnlyList<Finding> Findings { get; init; }
    public required IReadOnlyList<InstalledSoftware> Software { get; init; }
    public required IReadOnlyList<HardeningCheckResult> Hardening { get; init; }
    public required IReadOnlyList<NetworkAssessment> Network { get; init; }
    public required IReadOnlyList<ScanSourceError> Errors { get; init; }
    public int SignatureCacheHits { get; init; }
    public int SignaturesVerified { get; init; }
    public TimeSpan Duration => CompletedUtc - StartedUtc;
}

/// <summary>
/// Điều phối Quét nhanh/Quét sâu cho Module 1–3: chạy ngoài UI thread, song song có giới hạn, hủy được, báo tiến độ.
/// Quét nhanh dùng cache chữ ký (tra theo stat, không băm lại); Quét sâu băm và kiểm tra lại toàn bộ.
/// </summary>
public sealed class ScanOrchestrator
{
    private readonly IReadOnlyList<IAutorunProvider> _autorunProviders;
    private readonly IFileIdentityProvider _files;
    private readonly ISignatureVerifier _verifier;
    private readonly ISignatureCache _cache;
    private readonly RiskEngine _risk;
    private readonly IWhitelistStore _whitelist;
    private readonly ISoftwareInventoryProvider _inventory;
    private readonly IHardeningProvider _hardening;
    private readonly INetworkProvider _network;
    private readonly IClock _clock;
    private readonly ScanOptions _options;
    private readonly ILogger _logger;

    public ScanOrchestrator(
        IEnumerable<IAutorunProvider> autorunProviders,
        IFileIdentityProvider files,
        ISignatureVerifier verifier,
        ISignatureCache cache,
        RiskEngine risk,
        IWhitelistStore whitelist,
        ISoftwareInventoryProvider inventory,
        IHardeningProvider hardening,
        INetworkProvider network,
        IClock clock,
        ScanOptions? options = null,
        ILogger<ScanOrchestrator>? logger = null)
    {
        _autorunProviders = autorunProviders.ToList();
        _files = files;
        _verifier = verifier;
        _cache = cache;
        _risk = risk;
        _whitelist = whitelist;
        _inventory = inventory;
        _hardening = hardening;
        _network = network;
        _clock = clock;
        _options = options ?? new ScanOptions();
        _logger = (ILogger?)logger ?? NullLogger.Instance;
    }

    public async Task<ScanResult> RunAsync(ScanMode mode, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        var started = _clock.UtcNow;
        var errors = new ConcurrentBag<ScanSourceError>();

        progress?.Report(new("Đang liệt kê tiến trình và cơ chế chạy ngầm…", null, 2));

        // Các nguồn độc lập chạy song song.
        var autorunTasks = _autorunProviders.Select(p => SafeAsync(p.Name, () => p.EnumerateAsync(cancellationToken), errors)).ToList();
        var inventoryTask = SafeAsync("Phần mềm đã cài", () => _inventory.GetInstalledSoftwareAsync(cancellationToken), errors);
        var hardeningTask = SafeAsync("Cấu hình bảo mật", () => _hardening.CheckAllAsync(null, cancellationToken), errors);
        var networkTask = SafeAsync("Cổng mạng", () => _network.GetEndpointsAsync(cancellationToken), errors);
        var whitelistTask = SafeAsync("Whitelist", () => _whitelist.GetAllAsync(cancellationToken), errors);

        var items = (await Task.WhenAll(autorunTasks).ConfigureAwait(false)).SelectMany(x => x ?? []).ToList();
        var whitelist = await whitelistTask.ConfigureAwait(false) ?? [];
        cancellationToken.ThrowIfCancellationRequested();

        // Mỗi file chỉ kiểm tra một lần dù nhiều tiến trình/service dùng chung (vd svchost.exe).
        var paths = items.Select(i => i.EffectiveBinaryPath).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var fileResults = new ConcurrentDictionary<string, (FileIdentity? Identity, SignatureInfo Signature)>(StringComparer.OrdinalIgnoreCase);
        int done = 0, hits = 0, verified = 0;

        await Parallel.ForEachAsync(
            paths,
            new ParallelOptions { MaxDegreeOfParallelism = _options.MaxDegreeOfParallelism, CancellationToken = cancellationToken },
            async (path, ct) =>
            {
                var (identity, sig, fromCache) = await EvaluateFileAsync(path, mode, ct).ConfigureAwait(false);
                fileResults[path] = (identity, sig);
                if (fromCache)
                {
                    Interlocked.Increment(ref hits);
                }
                else
                {
                    Interlocked.Increment(ref verified);
                }

                var n = Interlocked.Increment(ref done);
                if (n % 10 == 0 || n == paths.Count)
                {
                    progress?.Report(new("Đang kiểm tra chữ ký số…", $"{n}/{paths.Count} file", 5 + (80.0 * n / Math.Max(1, paths.Count))));
                }
            }).ConfigureAwait(false);

        var now = _clock.UtcNow;
        var findings = new List<Finding>(items.Count);
        foreach (var item in items)
        {
            var path = item.EffectiveBinaryPath;
            (FileIdentity? Identity, SignatureInfo Signature) fr = path is not null && fileResults.TryGetValue(path, out var r)
                ? r
                : (null, SignatureInfo.Inaccessible(item.AccessNote ?? "Không xác định được file thực thi."));
            var assessment = _risk.Assess(item, fr.Signature);
            var wl = WhitelistMatcher.Evaluate(whitelist, fr.Identity, fr.Signature.SignerSubject, now);
            findings.Add(new Finding(item, fr.Identity, fr.Signature, assessment, wl.Kind == WhitelistMatchKind.Match, wl.Note));
        }

        progress?.Report(new("Đang tổng hợp cấu hình bảo mật và cổng mạng…", null, 90));
        var software = await inventoryTask.ConfigureAwait(false) ?? [];
        var hardening = await hardeningTask.ConfigureAwait(false) ?? [];
        var endpoints = await networkTask.ConfigureAwait(false) ?? [];

        var byPid = findings.Where(f => f.Item.Kind == AutorunKind.Process && f.Item.ProcessId is not null)
            .GroupBy(f => f.Item.ProcessId!.Value).ToDictionary(g => g.Key, g => g.First());
        var network = NetworkRiskEvaluator.Evaluate(endpoints, byPid, _risk.Profile.IsReservedProcessId);

        progress?.Report(new("Hoàn tất", null, 100));
        var completed = _clock.UtcNow;
        _logger.LogInformation("Quét {Mode} xong: {Items} mục, {Files} file, cache {Hits}, kiểm tra {Verified}, {Ms} ms",
            mode, items.Count, paths.Count, hits, verified, (completed - started).TotalMilliseconds);

        return new ScanResult
        {
            Mode = mode,
            StartedUtc = started,
            CompletedUtc = completed,
            Findings = findings,
            Software = software,
            Hardening = hardening,
            Network = network,
            Errors = errors.ToList(),
            SignatureCacheHits = hits,
            SignaturesVerified = verified,
        };
    }

    private async Task<(FileIdentity? Identity, SignatureInfo Signature, bool FromCache)> EvaluateFileAsync(string path, ScanMode mode, CancellationToken ct)
    {
        var stat = _files.Stat(path);
        switch (stat.Outcome)
        {
            case FileAccessOutcome.NotFound:
                return (null, SignatureInfo.Error("File không tồn tại"), false);
            case FileAccessOutcome.AccessDenied:
                return (null, SignatureInfo.Inaccessible("Không đủ quyền đọc"), false);
            case FileAccessOutcome.Error:
                return (null, SignatureInfo.Error(stat.Detail ?? "Không đọc được thông tin file"), false);
        }

        if (mode == ScanMode.Quick)
        {
            var hit = await _cache.TryGetByStatAsync(stat.Stat!, ct).ConfigureAwait(false);
            if (hit is { } h)
            {
                return (h.Identity, h.Signature, true);
            }
        }

        string sha;
        try
        {
            using var hashCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            hashCts.CancelAfter(_options.HashTimeout);
            sha = await _files.ComputeSha256Async(path, hashCts.Token).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException)
        {
            return (null, SignatureInfo.Inaccessible("Không đủ quyền đọc"), false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return (null, SignatureInfo.Error("Quá thời gian tính SHA-256"), false);
        }
        catch (IOException ex)
        {
            return (null, SignatureInfo.Error("Không đọc được file: " + ex.Message), false);
        }

        var identity = new FileIdentity(stat.Stat!.NormalizedPath, stat.Stat.Size, stat.Stat.LastWriteUtc, sha);
        if (mode == ScanMode.Quick)
        {
            var cached = await _cache.TryGetAsync(identity, ct).ConfigureAwait(false);
            if (cached is not null)
            {
                return (identity, cached, true);
            }
        }

        SignatureInfo sig;
        var sw = Stopwatch.StartNew();
        try
        {
            using var sigCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            sigCts.CancelAfter(_options.SignatureTimeout);
            sig = await _verifier.VerifyAsync(path, sigCts.Token).WaitAsync(sigCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            sig = SignatureInfo.Error($"Quá thời gian kiểm tra chữ ký ({_options.SignatureTimeout.TotalSeconds:0}s)");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Lỗi kiểm tra chữ ký {Path}", path);
            sig = SignatureInfo.Error("Lỗi kiểm tra chữ ký: " + ex.GetType().Name);
        }

        // Chỉ cache kết quả dứt khoát; Unknown (timeout/lỗi tạm thời) để lần sau kiểm tra lại.
        if (sig.Status != SignatureStatus.Unknown)
        {
            await _cache.StoreAsync(identity, sig, ct).ConfigureAwait(false);
        }

        _logger.LogDebug("Chữ ký {Path}: {Status} ({Ms} ms)", path, sig.Status, sw.ElapsedMilliseconds);
        return (identity, sig, false);
    }

    private async Task<T?> SafeAsync<T>(string source, Func<Task<T>> run, ConcurrentBag<ScanSourceError> errors)
        where T : class
    {
        try
        {
            return await Task.Run(run).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Nguồn {Source} lỗi", source);
            errors.Add(new ScanSourceError(source, ex.Message));
            return null;
        }
    }
}
