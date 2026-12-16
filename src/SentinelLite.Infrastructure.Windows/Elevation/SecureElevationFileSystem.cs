using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using SentinelLite.Infrastructure.Windows.Native;

namespace SentinelLite.Infrastructure.Windows.Elevation;

/// <summary>
/// Thao tác file của tiến trình elevated trong thư mục <c>...\SentinelLite\Elevation</c> – thư mục mà người dùng
/// thường (và mã độc chạy quyền user) ghi được. Vì tiến trình chạy quyền admin nên mọi thao tác đi qua handle:
/// <list type="bullet">
/// <item>mở thư mục và file với FILE_FLAG_OPEN_REPARSE_POINT, từ chối reparse point (junction/symlink/mount point);</item>
/// <item>so đường dẫn thật (GetFinalPathNameByHandle) với đường dẫn mong đợi để phát hiện chuyển hướng ở thư mục cha;</item>
/// <item>giữ handle thư mục không chia sẻ quyền xóa trong suốt phiên để thư mục không bị tráo;</item>
/// <item>file lệnh: không hard link, ≤ 64 KB, xóa qua chính handle ngay sau khi đọc;</item>
/// <item>file kết quả: CREATE_NEW (không ghi đè, không đi theo link có sẵn).</item>
/// </list>
/// </summary>
public sealed partial class SecureElevationFileSystem : IElevationFileSystem, IDisposable
{
    public const string DirectoryName = "Elevation";
    public const string AppDirectoryName = "SentinelLite";

    private SafeFileHandle? _directoryHandle;
    private string? _directory;

    [GeneratedRegex(@"^req-[0-9a-f]{32}\.json$", RegexOptions.CultureInvariant)]
    public static partial Regex RequestFileNameRegex();

    public static string ResultFileName(string nonce) => $"res-{nonce}.json";

    public byte[]? ReadAndDeleteRequest(string requestPath, out string? failureReason)
    {
        failureReason = null;
        if (string.IsNullOrWhiteSpace(requestPath) || !ElevatedRequestParser.IsLocalFullPath(requestPath))
        {
            failureReason = "Đường dẫn file lệnh phải là đường dẫn tuyệt đối trên ổ cục bộ.";
            return null;
        }

        var full = Path.GetFullPath(requestPath);
        var dir = Path.GetDirectoryName(full);
        if (!RequestFileNameRegex().IsMatch(Path.GetFileName(full)) || dir is null ||
            !string.Equals(Path.GetFileName(dir), DirectoryName, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetFileName(Path.GetDirectoryName(dir)), AppDirectoryName, StringComparison.OrdinalIgnoreCase))
        {
            failureReason = "Tên hoặc vị trí file lệnh không hợp lệ.";
            return null;
        }

        if (_directoryHandle is not null)
        {
            failureReason = "Mỗi tiến trình chỉ xử lý một file lệnh.";
            return null;
        }

        var dirHandle = Kernel32.CreateFile(dir, Kernel32.FILE_LIST_DIRECTORY | Kernel32.FILE_READ_ATTRIBUTES,
            Kernel32.FILE_SHARE_READ | Kernel32.FILE_SHARE_WRITE, 0, Kernel32.OPEN_EXISTING,
            Kernel32.FILE_FLAG_BACKUP_SEMANTICS | Kernel32.FILE_FLAG_OPEN_REPARSE_POINT, 0);
        if (dirHandle.IsInvalid)
        {
            failureReason = $"Không mở được thư mục Elevation (lỗi {Marshal.GetLastPInvokeError()}).";
            dirHandle.Dispose();
            return null;
        }

        if (!Kernel32.GetFileInformationByHandle(dirHandle, out var dirInfo) ||
            (dirInfo.dwFileAttributes & Kernel32.FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (dirInfo.dwFileAttributes & Kernel32.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !PathEquals(FinalPath(dirHandle), dir))
        {
            failureReason = "Thư mục Elevation là reparse point hoặc bị chuyển hướng.";
            dirHandle.Dispose();
            return null;
        }

        _directoryHandle = dirHandle;
        _directory = dir;

        using var file = Kernel32.CreateFile(full, Kernel32.GENERIC_READ | Kernel32.DELETE, 0, 0, Kernel32.OPEN_EXISTING,
            Kernel32.FILE_FLAG_OPEN_REPARSE_POINT, 0);
        if (file.IsInvalid)
        {
            failureReason = $"Không mở được file lệnh (lỗi {Marshal.GetLastPInvokeError()}).";
            return null;
        }

        // Từ đây file luôn bị xóa (qua handle) dù kiểm tra đạt hay không.
        try
        {
            if (!Kernel32.GetFileInformationByHandle(file, out var info))
            {
                failureReason = $"Không đọc được thông tin file lệnh (lỗi {Marshal.GetLastPInvokeError()}).";
                return null;
            }

            if ((info.dwFileAttributes & (Kernel32.FILE_ATTRIBUTE_DIRECTORY | Kernel32.FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
            {
                failureReason = "File lệnh là reparse point hoặc thư mục.";
                return null;
            }

            if (info.nNumberOfLinks != 1)
            {
                failureReason = "File lệnh có hard link.";
                return null;
            }

            if (FinalPath(file) is var actual && !PathEquals(actual, full))
            {
                failureReason = $"File lệnh bị chuyển hướng ({actual ?? "?"}).";
                return null;
            }

            var size = ((long)info.nFileSizeHigh << 32) | info.nFileSizeLow;
            if (size is <= 0 or > ElevationJson.MaxFileBytes)
            {
                failureReason = "Kích thước file lệnh không hợp lệ.";
                return null;
            }

            var buffer = new byte[size];
            using (var stream = new FileStream(new SafeFileHandle(file.DangerousGetHandle(), ownsHandle: false), FileAccess.Read, bufferSize: 0))
            {
                stream.ReadExactly(buffer);
                if (stream.ReadByte() != -1)
                {
                    failureReason = "File lệnh thay đổi khi đang đọc.";
                    return null;
                }
            }

            return buffer;
        }
        finally
        {
            if (!DeleteByHandle(file))
            {
                failureReason ??= "Không xóa được file lệnh.";
            }
        }
    }

    public bool TryWriteResult(string nonce, byte[] content, out string? failureReason)
    {
        ArgumentNullException.ThrowIfNull(content);
        failureReason = null;
        if (_directory is null || _directoryHandle is null || !ElevatedRequestParser.NonceRegex().IsMatch(nonce ?? string.Empty))
        {
            failureReason = "Chưa có thư mục Elevation đã kiểm chứng hoặc nonce không hợp lệ.";
            return false;
        }

        var path = Path.Combine(_directory, ResultFileName(nonce!));
        using var file = Kernel32.CreateFile(path, Kernel32.GENERIC_WRITE | Kernel32.DELETE, 0, 0, Kernel32.CREATE_NEW,
            Kernel32.FILE_ATTRIBUTE_NORMAL | Kernel32.FILE_FLAG_OPEN_REPARSE_POINT, 0);
        if (file.IsInvalid)
        {
            failureReason = $"Không tạo được file kết quả (lỗi {Marshal.GetLastPInvokeError()}).";
            return false;
        }

        if (!PathEquals(FinalPath(file), path))
        {
            DeleteByHandle(file);
            failureReason = "File kết quả bị chuyển hướng.";
            return false;
        }

        using var stream = new FileStream(new SafeFileHandle(file.DangerousGetHandle(), ownsHandle: false), FileAccess.Write, bufferSize: 0);
        stream.Write(content);
        stream.Flush();
        return true;
    }

    public void Dispose()
    {
        _directoryHandle?.Dispose();
        _directoryHandle = null;
    }

    private static unsafe bool DeleteByHandle(SafeFileHandle handle)
    {
        byte delete = 1; // FILE_DISPOSITION_INFO.DeleteFile (BOOLEAN)
        return Kernel32.SetFileInformationByHandle(handle, Kernel32.FileDispositionInfo, &delete, 1);
    }

    private static unsafe string? FinalPath(SafeFileHandle handle)
    {
        var buffer = new char[32768];
        fixed (char* p = buffer)
        {
            var n = Kernel32.GetFinalPathNameByHandle(handle, p, (uint)buffer.Length, 0);
            if (n == 0 || n >= buffer.Length)
            {
                return null;
            }

            var s = new string(p, 0, (int)n);
            return s.StartsWith(@"\\?\UNC\", StringComparison.Ordinal) ? null
                : s.StartsWith(@"\\?\", StringComparison.Ordinal) ? s[4..] : s;
        }
    }

    private static bool PathEquals(string? actual, string expected) =>
        actual is not null && string.Equals(actual.TrimEnd('\\'), expected.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
}
