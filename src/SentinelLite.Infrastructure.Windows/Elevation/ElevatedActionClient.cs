using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Actions;

namespace SentinelLite.Infrastructure.Windows.Elevation;

/// <summary>Người dùng bấm "No" ở hộp thoại UAC.</summary>
public sealed class ElevationDeclinedException : Exception
{
    public ElevationDeclinedException()
        : base("Người dùng từ chối nâng quyền (UAC).")
    {
    }

    public ElevationDeclinedException(string message)
        : base(message)
    {
    }

    public ElevationDeclinedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Khởi chạy tiến trình nâng quyền và chờ mã thoát (tách riêng để test bằng bản giả, không bật UAC thật).</summary>
public interface IElevatedProcessLauncher
{
    /// <exception cref="ElevationDeclinedException">Người dùng từ chối UAC.</exception>
    Task<int> RunAsync(string executablePath, IReadOnlyList<string> arguments, CancellationToken cancellationToken);
}

/// <summary>ShellExecute với Verb = runas; tham số truyền qua ArgumentList (không nối chuỗi shell).</summary>
public sealed class RunAsProcessLauncher : IElevatedProcessLauncher
{
    private const int ErrorCancelled = 1223;

    public async Task<int> RunAsync(string executablePath, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        var psi = new ProcessStartInfo(executablePath) { UseShellExecute = true, Verb = "runas" };
        foreach (var a in arguments)
        {
            psi.ArgumentList.Add(a);
        }

        Process? process;
        try
        {
            process = Process.Start(psi);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            throw new ElevationDeclinedException("Người dùng từ chối nâng quyền (UAC).", ex);
        }

        using (process)
        {
            if (process is null)
            {
                throw new InvalidOperationException("Không khởi chạy được tiến trình nâng quyền.");
            }

            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            return process.ExitCode;
        }
    }
}

/// <summary>
/// Phía app chính (không nâng quyền): tạo file lệnh với nonce ngẫu nhiên, gọi <c>SentinelLite.App.exe --elevated-action</c>
/// qua UAC, đọc file kết quả và CHỈ tin nó khi nonce + hành động khớp.
/// </summary>
public sealed class ElevatedActionClient(
    string elevationDirectory,
    string executablePath,
    IElevatedProcessLauncher launcher,
    IClock clock,
    ILogger<ElevatedActionClient>? logger = null)
{
    public const string ElevatedActionSwitch = "--elevated-action";
    private static readonly TimeSpan StaleFileAge = TimeSpan.FromMinutes(10);
    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;

    public static string NewNonce() => Base64Url(RandomNumberGenerator.GetBytes(32));

    public async Task<PrivilegedActionResult> RunAsync(ElevatedActionRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        Directory.CreateDirectory(elevationDirectory);
        CleanupStaleFiles();

        var nonce = NewNonce();
        var stamped = request with { SchemaVersion = ElevatedActionRequest.CurrentSchemaVersion, Nonce = nonce, CreatedUtc = clock.UtcNow };
        var requestPath = Path.Combine(elevationDirectory, $"req-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16))}.json");
        var resultPath = Path.Combine(elevationDirectory, SecureElevationFileSystem.ResultFileName(nonce));

        await using (var fs = new FileStream(requestPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            await JsonSerializer.SerializeAsync(fs, stamped, ElevationJson.Options, cancellationToken).ConfigureAwait(false);
        }

        int exitCode;
        try
        {
            exitCode = await launcher.RunAsync(executablePath, [ElevatedActionSwitch, requestPath], cancellationToken).ConfigureAwait(false);
        }
        catch (ElevationDeclinedException)
        {
            _logger.LogInformation("Người dùng từ chối UAC cho {Action}", request.Action);
            return PrivilegedActionResult.UserCancelled("Đã hủy: không cấp quyền quản trị (UAC).");
        }
        finally
        {
            TryDelete(requestPath); // tiến trình elevated đã xóa nếu đọc được; dọn nếu chưa
        }

        var result = ReadResult(resultPath, nonce, request.Action);
        TryDelete(resultPath);
        _logger.LogInformation("Hành động nâng quyền {Action} kết thúc: mã {ExitCode}", request.Action, exitCode);

        if (result is null)
        {
            return new PrivilegedActionResult(false, exitCode == ElevatedExitCodes.UserCancelled, exitCode, DescribeExitCode(exitCode));
        }

        return new PrivilegedActionResult(result.Success, result.ExitCode == ElevatedExitCodes.UserCancelled, result.ExitCode,
            result.Message ?? DescribeExitCode(result.ExitCode), result.BackupPath, result.RestartRequired, result.PreviousState);
    }

    private ElevatedActionResult? ReadResult(string path, string nonce, ElevatedActionKind action)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length is 0 or > ElevationJson.MaxFileBytes || info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return null;
            }

            var r = JsonSerializer.Deserialize<ElevatedActionResult>(File.ReadAllBytes(path), ElevationJson.Options);
            if (r is null || !string.Equals(r.Nonce, nonce, StringComparison.Ordinal) || r.Action != action)
            {
                _logger.LogWarning("File kết quả nâng quyền không khớp nonce/hành động – bỏ qua");
                return null;
            }

            return r;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            _logger.LogWarning(ex, "Không đọc được file kết quả nâng quyền");
            return null;
        }
    }

    public static string DescribeExitCode(int code) => code switch
    {
        ElevatedExitCodes.Success => "Thành công.",
        ElevatedExitCodes.InvalidRequest => "Tiến trình nâng quyền từ chối lệnh (không hợp lệ).",
        ElevatedExitCodes.Expired => "Lệnh đã hết hạn trước khi được xác nhận.",
        ElevatedExitCodes.UserCancelled => "Người dùng đã hủy ở hộp thoại xác nhận.",
        ElevatedExitCodes.TargetMismatch => "Đối tượng đã thay đổi so với lúc yêu cầu – không thực hiện.",
        ElevatedExitCodes.Blocked => "Đối tượng là thành phần lõi của hệ thống – bị chặn.",
        _ => $"Thao tác thất bại (mã {code}).",
    };

    private void CleanupStaleFiles()
    {
        try
        {
            foreach (var f in Directory.EnumerateFiles(elevationDirectory, "*.json"))
            {
                var name = Path.GetFileName(f);
                if ((name.StartsWith("req-", StringComparison.Ordinal) || name.StartsWith("res-", StringComparison.Ordinal)) &&
                    clock.UtcNow - File.GetLastWriteTimeUtc(f) > StaleFileAge)
                {
                    TryDelete(f);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogDebug(ex, "Không dọn được thư mục Elevation");
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
