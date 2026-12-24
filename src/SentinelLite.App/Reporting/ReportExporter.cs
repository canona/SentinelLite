using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Extensions.Logging;
using SentinelLite.App.Composition;
using SentinelLite.App.Services;
using SentinelLite.Core.Abstractions;
using SentinelLite.Data;

namespace SentinelLite.App.Reporting;

/// <summary>Xuất báo cáo: cảnh báo dữ liệu nhạy cảm → chọn nơi lưu (mặc định thư mục Reports) → ghi JSON hoặc HTML → audit.</summary>
public sealed class ReportExporter(AppState state, AppInfo info, IDialogService dialogs, AuditLogRepository audit, IClock clock, ILogger<ReportExporter> logger)
{
    public ReportInput? CreateInput()
    {
        if (state.LastScan is not { } scan || state.Score is not { } score)
        {
            return null;
        }

        var names = info.Catalog.Products.ToDictionary(p => p.Id, p => p.Name, StringComparer.Ordinal);
        return new ReportInput(
            info.Version,
            clock.UtcNow,
            $"{Environment.MachineName} · {RuntimeInformation.OSDescription}",
            info.Catalog.CatalogVersion,
            scan,
            state.Cves,
            names,
            score,
            state.FeedStatus.Values.Where(v => v is not null).Select(v => v!).ToList());
    }

    public async Task ExportAsync()
    {
        if (CreateInput() is not { } input)
        {
            dialogs.Info("Xuất báo cáo", "Chưa có kết quả quét. Hãy chạy Quét nhanh hoặc Quét sâu trước.");
            return;
        }

        if (!dialogs.Confirm("Cảnh báo dữ liệu nhạy cảm", ReportBuilder.SensitiveWarning + "\n\nTiếp tục xuất báo cáo?"))
        {
            return;
        }

        Directory.CreateDirectory(info.Paths.ReportsDirectory);
        var name = "SentinelLite-" + input.GeneratedUtc.ToLocalTime().ToString("yyyyMMdd-HHmm", CultureInfo.InvariantCulture);
        var path = dialogs.SaveFile("Lưu báo cáo", "Báo cáo HTML (*.html)|*.html|Dữ liệu JSON (*.json)|*.json", name + ".html", info.Paths.ReportsDirectory);
        if (path is null)
        {
            return;
        }

        var json = path.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
        try
        {
            var content = json ? ReportBuilder.BuildJson(input) : ReportBuilder.BuildHtml(input);
            await File.WriteAllTextAsync(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogError(ex, "Không ghi được báo cáo");
            dialogs.ShowError("Xuất báo cáo", "Không ghi được file: " + ex.Message);
            return;
        }

        await audit.AddAsync(new AuditEntry(clock.UtcNow, "ExportReport", Path.GetFileName(path), "Success", null, null, false, json ? "json" : "html"), CancellationToken.None);
        state.StatusText = "Đã xuất báo cáo: " + path;
        dialogs.Info("Xuất báo cáo", "Đã lưu báo cáo:\n" + path);
    }
}
