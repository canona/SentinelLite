using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Vulnerabilities;

namespace SentinelLite.Core.Patching;

public enum PatchResult
{
    Succeeded = 0,
    AlreadyLatest = 1,
    RestartRequired = 2,
    AppRunning = 3,
    Failed = 4,
    Cancelled = 5,
    /// <summary>Trình quản lý gói báo thành công nhưng phiên bản đọc lại không tăng.</summary>
    NotVerified = 6,
    Refused = 7,
}

public sealed record PatchOutcome(PatchResult Result, int? ExitCode, string Message, string? LogExcerpt = null);

/// <summary>Kênh cập nhật phần mềm của nền tảng (Windows: winget, chạy quyền người dùng, không qua elevator).</summary>
public interface IPackageUpdater
{
    /// <summary>Tên trình quản lý gói, khớp khóa <c>packageIds</c> trong catalog.</summary>
    string ManagerName { get; }

    Task<PatchOutcome> UpgradeAsync(string packageId, IProgress<string>? output, CancellationToken cancellationToken);
}

public sealed record OsUpdate(string UpdateId, string Title, IReadOnlyList<string> KbArticleIds, bool IsSecurity, string? Severity, long? MaxDownloadBytes, bool RebootMayBeRequired);

/// <summary>Bản cập nhật hệ điều hành (Windows: WUA). Tìm kiếm chạy quyền người dùng; cài qua elevator.</summary>
public interface IOsUpdateClient
{
    Task<IReadOnlyList<OsUpdate>> SearchAsync(IProgress<ScanProgress>? progress, CancellationToken cancellationToken);
}

public sealed record PatchReport(
    string ProductId,
    string ProductName,
    string? PackageId,
    string? FromVersion,
    string? VerifiedVersion,
    PatchOutcome Outcome,
    DateTimeOffset StartedUtc,
    DateTimeOffset CompletedUtc);

/// <summary>
/// Vá phần mềm qua kênh đã kiểm chứng: chỉ sản phẩm Confirmed, Package ID chỉ lấy từ catalog đã kiểm chứng
/// (<see cref="Catalog.CatalogProduct.ResolveVerifiedPackageId"/>), sau khi vá đọc lại phiên bản để kiểm chứng.
/// </summary>
public sealed class PatchCoordinator(IPackageUpdater updater, ISoftwareInventoryProvider inventory, SoftwareMatcher matcher, IClock clock)
{
    public static string? PackageIdFor(SoftwareMatch target, string manager) =>
        target is { Confidence: MatchConfidence.Confirmed } ? target.Product.ResolveVerifiedPackageId(manager, target.Software.DisplayVersion) : null;

    public bool CanPatch(SoftwareMatch target) => PackageIdFor(target, updater.ManagerName) is not null;

    public async Task<PatchReport> PatchAsync(SoftwareMatch target, IProgress<string>? output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        var started = clock.UtcNow;
        var id = PackageIdFor(target, updater.ManagerName);
        if (id is null)
        {
            return Report(target, null, new PatchOutcome(PatchResult.Refused, null,
                "Không có kênh vá đã kiểm chứng cho sản phẩm này – hãy cập nhật từ trang chính thức."), null, started);
        }

        PatchOutcome outcome;
        try
        {
            outcome = await updater.UpgradeAsync(id, output, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Report(target, id, new PatchOutcome(PatchResult.Cancelled, null,
                "Đã dừng giữa chừng – bản cài có thể dở dang, trình cài đặt có thể vẫn đang chạy. Hãy kiểm tra phần mềm và vá lại."), null, started);
        }

        string? after = null;
        if (outcome.Result is PatchResult.Succeeded or PatchResult.RestartRequired or PatchResult.AlreadyLatest)
        {
            // Trình cài đã chạy xong: hủy lúc này không được làm mất kết quả, nên việc đọc lại phiên bản không nhận token hủy.
            after = await ReadVersionAsync(target, CancellationToken.None).ConfigureAwait(false);
            var increased = after is not null && target.Software.DisplayVersion is not null &&
                            VersionComparer.TryCompare(after, target.Software.DisplayVersion) > 0;
            if (outcome.Result == PatchResult.Succeeded && !increased)
            {
                outcome = outcome with
                {
                    Result = PatchResult.NotVerified,
                    Message = $"Trình cập nhật báo thành công nhưng phiên bản đọc lại vẫn là {after ?? "(không đọc được)"}. Có thể cần đóng ứng dụng hoặc khởi động lại.",
                };
            }
        }

        return Report(target, id, outcome, after, started);
    }

    /// <summary>"Vá tất cả khẩn cấp": tuần tự, gói lỗi không dừng các gói sau. Luôn trả báo cáo cho mọi mục, kể cả khi bị hủy.</summary>
    /// <param name="targets">Các phần mềm cần vá, theo thứ tự.</param>
    /// <param name="output">Nhật ký của trình quản lý gói.</param>
    /// <param name="stopRemaining">Bỏ qua các mục chưa bắt đầu; mục đang cập nhật vẫn chạy đến khi xong.</param>
    /// <param name="cancellationToken">Dừng ngay cả mục đang cập nhật (bản cài có thể dở dang).</param>
    public async Task<IReadOnlyList<PatchReport>> PatchAllAsync(
        IEnumerable<SoftwareMatch> targets, IProgress<string>? output, CancellationToken stopRemaining, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(targets);
        var reports = new List<PatchReport>();
        foreach (var t in targets)
        {
            if (stopRemaining.IsCancellationRequested || cancellationToken.IsCancellationRequested)
            {
                reports.Add(Report(t, PackageIdFor(t, updater.ManagerName), new PatchOutcome(PatchResult.Cancelled, null, "Đã hủy trước khi vá."), null, clock.UtcNow));
                continue;
            }

            output?.Report($"── {t.Product.Name} {t.Software.DisplayVersion} ──");
            reports.Add(await PatchAsync(t, output, cancellationToken).ConfigureAwait(false));
        }

        return reports;
    }

    private async Task<string?> ReadVersionAsync(SoftwareMatch target, CancellationToken ct)
    {
        var all = await inventory.GetInstalledSoftwareAsync(ct).ConfigureAwait(false);
        return matcher.Match(all)
            .Where(m => m.Product.Id == target.Product.Id)
            .Select(m => m.Software.DisplayVersion)
            .OfType<string>()
            .OrderByDescending(v => v, Comparer<string>.Create((a, b) => VersionComparer.TryCompare(a, b) ?? 0))
            .FirstOrDefault();
    }

    private PatchReport Report(SoftwareMatch t, string? id, PatchOutcome o, string? after, DateTimeOffset started) =>
        new(t.Product.Id, t.Product.Name, id, t.Software.DisplayVersion, after, o, started, clock.UtcNow);
}
