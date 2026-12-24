using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using SentinelLite.Core.Patching;

namespace SentinelLite.Infrastructure.Windows.Patching;

public sealed record ProcessRunResult(int ExitCode, string Output, bool TimedOut);

/// <summary>Chạy tiến trình con với ArgumentList (không qua shell). Tách ra để test bằng bản giả.</summary>
public interface IProcessRunner
{
    Task<ProcessRunResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, IProgress<string>? output, CancellationToken cancellationToken);
}

public sealed class ProcessRunner : IProcessRunner
{
    public async Task<ProcessRunResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, IProgress<string>? output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        var psi = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in arguments)
        {
            psi.ArgumentList.Add(a);
        }

        var sb = new StringBuilder();
        using var p = new Process { StartInfo = psi };
        void OnLine(object? s, DataReceivedEventArgs e)
        {
            if (e.Data is null)
            {
                return;
            }

            var line = WingetPackageUpdater.CleanLine(e.Data);
            if (line.Length == 0)
            {
                return;
            }

            lock (sb)
            {
                if (sb.Length < 64 * 1024)
                {
                    sb.AppendLine(line);
                }
            }

            output?.Report(line);
        }

        p.OutputDataReceived += OnLine;
        p.ErrorDataReceived += OnLine;
        p.Start();
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        try
        {
            await p.WaitForExitAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try
            {
                p.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (ex is InvalidOperationException or AggregateException or System.ComponentModel.Win32Exception)
            {
                // Đã thoát, hoặc trình cài đặt con chạy quyền quản trị nên tiến trình quyền người dùng không dừng được.
            }

            if (cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            return new ProcessRunResult(-1, sb.ToString(), TimedOut: true);
        }

        p.WaitForExit(); // xả hết output bất đồng bộ
        lock (sb)
        {
            return new ProcessRunResult(p.ExitCode, sb.ToString(), false);
        }
    }
}

/// <summary>
/// Cập nhật phần mềm qua winget, chạy quyền người dùng (không qua elevator; trình cài tự xin UAC nếu cần).
/// Chỉ nhận Package ID đã kiểm chứng từ catalog; luôn ghim nguồn <c>winget</c> và khớp chính xác ID.
/// </summary>
public sealed partial class WingetPackageUpdater(IProcessRunner runner, string? wingetPath = null) : IPackageUpdater
{
    public const string Manager = "winget";
    public static readonly TimeSpan Timeout = TimeSpan.FromMinutes(30);

    // Mã thoát winget đã đối chiếu bằng `winget error <mã>` (winget-cli).
    public const int UpdateNotApplicable = unchecked((int)0x8A15002B);   // APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE
    public const int NoApplicationsFound = unchecked((int)0x8A150014);   // APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND
    public const int PackageInUse = unchecked((int)0x8A150101);          // APPINSTALLER_CLI_ERROR_INSTALL_PACKAGE_IN_USE
    public const int InstallInProgress = unchecked((int)0x8A150102);     // APPINSTALLER_CLI_ERROR_INSTALL_INSTALL_IN_PROGRESS
    public const int RebootRequiredToFinish = unchecked((int)0x8A150109); // APPINSTALLER_CLI_ERROR_INSTALL_REBOOT_REQUIRED_TO_FINISH
    public const int RebootRequiredForInstall = unchecked((int)0x8A15010A); // APPINSTALLER_CLI_ERROR_INSTALL_REBOOT_REQUIRED_FOR_INSTALL
    public const int RebootInitiated = unchecked((int)0x8A15010B);       // APPINSTALLER_CLI_ERROR_INSTALL_REBOOT_INITIATED
    public const int CancelledByUser = unchecked((int)0x8A15010C);       // APPINSTALLER_CLI_ERROR_INSTALL_CANCELLED_BY_USER
    public const int PackageInUseByApplication = unchecked((int)0x8A150111); // APPINSTALLER_CLI_ERROR_INSTALL_PACKAGE_IN_USE_BY_APPLICATION
    public const int MsiRestartRequired = 3010;                          // ERROR_SUCCESS_REBOOT_REQUIRED

    public string ManagerName => Manager;

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.\-_+]{0,127}$", RegexOptions.CultureInvariant)]
    public static partial Regex PackageIdRegex();

    public static IReadOnlyList<string> BuildArguments(string packageId) =>
    [
        "upgrade", "--id", packageId, "--exact", "--source", "winget", "--silent",
        "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity",
    ];

    public static string DefaultWingetPath()
    {
        var alias = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WindowsApps", "winget.exe");
        return File.Exists(alias) ? alias : "winget.exe";
    }

    public async Task<PatchOutcome> UpgradeAsync(string packageId, IProgress<string>? output, CancellationToken cancellationToken)
    {
        // Phòng thủ chiều sâu: ID đã đến từ catalog kiểm chứng, vẫn kiểm định dạng để không thể thành tham số khác.
        if (string.IsNullOrEmpty(packageId) || !PackageIdRegex().IsMatch(packageId))
        {
            return new PatchOutcome(PatchResult.Refused, null, "Package ID không hợp lệ.");
        }

        ProcessRunResult r;
        try
        {
            r = await runner.RunAsync(wingetPath ?? DefaultWingetPath(), BuildArguments(packageId), Timeout, output, cancellationToken).ConfigureAwait(false);
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            return new PatchOutcome(PatchResult.Failed, null,
                $"Không chạy được winget ({ex.Message}). Cài \"App Installer\" từ Microsoft Store để dùng tính năng vá tự động.");
        }

        return Interpret(r);
    }

    public static PatchOutcome Interpret(ProcessRunResult r)
    {
        ArgumentNullException.ThrowIfNull(r);
        var excerpt = Tail(r.Output, 4000);
        if (r.TimedOut)
        {
            return new PatchOutcome(PatchResult.Failed, null, $"Quá thời gian chờ ({Timeout.TotalMinutes:0} phút) – đã dừng winget.", excerpt);
        }

        var (result, message) = r.ExitCode switch
        {
            0 => (PatchResult.Succeeded, "Đã cập nhật."),
            UpdateNotApplicable => (PatchResult.AlreadyLatest, "Không có bản cập nhật áp dụng được (đã là bản mới nhất trên kênh winget, hoặc phiên bản cài đặt không do winget quản lý)."),
            NoApplicationsFound => (PatchResult.Failed, "winget không tìm thấy gói đã cài tương ứng với Package ID."),
            PackageInUse or PackageInUseByApplication => (PatchResult.AppRunning, "Ứng dụng đang chạy – hãy đóng ứng dụng rồi thử lại."),
            InstallInProgress => (PatchResult.Failed, "Đang có một cài đặt khác chạy – thử lại sau."),
            RebootRequiredToFinish or RebootInitiated or MsiRestartRequired => (PatchResult.RestartRequired, "Đã cập nhật – cần khởi động lại máy để hoàn tất."),
            RebootRequiredForInstall => (PatchResult.Failed, "Cần khởi động lại máy trước rồi mới cài được."),
            CancelledByUser => (PatchResult.Cancelled, "Người dùng đã hủy cài đặt (ví dụ từ chối UAC của trình cài)."),
            _ => (PatchResult.Failed, $"winget báo lỗi 0x{r.ExitCode:X8}. Xem chi tiết: winget error 0x{r.ExitCode:X8}"),
        };
        return new PatchOutcome(result, r.ExitCode, message, excerpt);
    }

    /// <summary>Bỏ ký tự điều khiển/thanh tiến trình của winget.</summary>
    public static string CleanLine(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        var cr = line.LastIndexOf('\r');
        if (cr >= 0)
        {
            line = line[(cr + 1)..];
        }

        var sb = new StringBuilder(line.Length);
        foreach (var ch in line)
        {
            if (ch == '\u001b' || (char.IsControl(ch) && ch != '\t') || ch is '█' or '▒')
            {
                continue;
            }

            sb.Append(ch);
        }

        // Ký tự spinner (\ | / -) của winget chỉ đứng đầu dòng.
        return sb.ToString().Trim().TrimStart('\\', '|', '/', '-').Trim();
    }

    private static string Tail(string s, int max) => s.Length <= max ? s : "…" + s[^max..];
}
