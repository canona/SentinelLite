using System.Text.Json;
using Microsoft.Extensions.Logging;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Scanning;
using SentinelLite.Core.Scoring;
using SentinelLite.Core.Vulnerabilities;
using SentinelLite.Data;

namespace SentinelLite.App.Services;

/// <summary>
/// Quét nhanh / quét sâu → đối chiếu phần mềm với catalog → đối chiếu CVE từ cache → tính điểm → lưu lịch sử.
/// Quét sâu = quét nhanh + kiểm tra lại toàn bộ chữ ký + đồng bộ dữ liệu cảnh báo mới nhất trước khi đối chiếu CVE.
/// </summary>
public sealed class ScanCoordinator(
    AppState state,
    ScanOrchestrator orchestrator,
    SoftwareMatcher matcher,
    IntelCoordinator intel,
    ScanRunRepository runs,
    CveMatchRepository cveRepo,
    IClock clock,
    ILogger<ScanCoordinator> logger)
{
    private CancellationTokenSource? _cts;

    public static string AppVersion => typeof(ScanCoordinator).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";

    public void Cancel() => _cts?.Cancel();

    public async Task RunAsync(ScanMode mode)
    {
        if (!state.IsIdle)
        {
            return;
        }

        using var cts = new CancellationTokenSource();
        _cts = cts;
        state.IsScanning = true;
        var progress = new Progress<ScanProgress>(p =>
        {
            state.StatusText = p.Detail is null ? p.Stage : $"{p.Stage} {p.Detail}";
            state.ProgressPercent = p.Percent;
        });
        try
        {
            var result = await orchestrator.RunAsync(mode, progress, cts.Token);
            var matches = matcher.Match(result.Software);
            if (mode == ScanMode.Deep)
            {
                await intel.SyncAsync(matches, cts.Token);
            }

            await ApplyAsync(result, matches, save: true, cts.Token);
            state.StatusText = $"{(mode == ScanMode.Deep ? "Quét sâu" : "Quét nhanh")} xong trong {result.Duration.TotalSeconds:0.0} giây" +
                               (result.Errors.Count > 0 ? $" ({result.Errors.Count} nguồn lỗi – xem chi tiết trong log)." : ".");
            foreach (var e in result.Errors)
            {
                logger.LogWarning("Nguồn quét lỗi {Source}: {Message}", e.Source, e.Message);
            }
        }
        catch (OperationCanceledException)
        {
            state.StatusText = "Đã hủy quét.";
        }
        finally
        {
            state.IsScanning = false;
            state.ProgressPercent = null;
            _cts = null;
            MemoryTrim.Schedule();
        }
    }

    /// <summary>Đối chiếu CVE + tính điểm lại từ kết quả quét hiện có (sau khi đồng bộ dữ liệu cảnh báo).</summary>
    public async Task ReassessAsync(CancellationToken cancellationToken)
    {
        if (state.LastScan is { } scan)
        {
            await ApplyAsync(scan, state.SoftwareMatches, save: false, cancellationToken);
            MemoryTrim.Schedule();
        }
    }

    private async Task ApplyAsync(ScanResult result, IReadOnlyList<SoftwareMatch> matches, bool save, CancellationToken ct)
    {
        state.StatusText = "Đang đối chiếu lỗ hổng với dữ liệu đã đồng bộ…";
        var cves = await intel.AssessAsync(matches, ct);
        var score = SecurityScoreCalculator.Calculate(result.Findings, cves, result.Hardening);
        var breakdown = JsonSerializer.Serialize(score.Deductions);
        if (save)
        {
            var runId = await runs.SaveAsync(result, AppVersion, score.Score, breakdown, ct);
            await cveRepo.SaveAsync(runId, cves, clock.UtcNow, ct);
            state.LastRunId = runId;
        }
        else if (state.LastRunId is { } runId)
        {
            // Đối chiếu lại sau khi đồng bộ: thay kết quả CVE và điểm của lần quét hiện tại.
            await cveRepo.SaveAsync(runId, cves, clock.UtcNow, ct);
            await runs.UpdateScoreAsync(runId, score.Score, breakdown, ct);
        }

        logger.LogInformation("Đối chiếu CVE: {Confirmed} đã xác nhận ({Kev} KEV), {Probable} cần xác minh; điểm {Score}",
            cves.Count(c => c.Confidence == MatchConfidence.Confirmed), cves.Count(c => c.InCisaKev),
            cves.Count(c => c.Confidence == MatchConfidence.Probable), score.Score);

        state.LastScan = result;
        state.SoftwareMatches = matches;
        state.Cves = cves;
        state.Score = score;
        state.RaiseResultsChanged();
    }
}
