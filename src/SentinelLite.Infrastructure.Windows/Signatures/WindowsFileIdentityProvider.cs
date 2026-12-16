using System.Security.Cryptography;
using SentinelLite.Core.Abstractions;

namespace SentinelLite.Infrastructure.Windows.Signatures;

public sealed class WindowsFileIdentityProvider(IPlatformSecurityProfile profile) : IFileIdentityProvider
{
    public FileStatResult Stat(string filePath)
    {
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists)
            {
                return new FileStatResult(FileAccessOutcome.NotFound, null, "File không tồn tại");
            }

            return new FileStatResult(FileAccessOutcome.Ok,
                new FileStat(profile.NormalizePath(info.FullName), info.Length, new DateTimeOffset(info.LastWriteTimeUtc, TimeSpan.Zero)), null);
        }
        catch (UnauthorizedAccessException)
        {
            return new FileStatResult(FileAccessOutcome.AccessDenied, null, "Không đủ quyền đọc");
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or NotSupportedException)
        {
            return new FileStatResult(FileAccessOutcome.Error, null, ex.Message);
        }
    }

    public async Task<string> ComputeSha256Async(string filePath, CancellationToken cancellationToken)
    {
        var stream = new FileStream(filePath, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.ReadWrite | FileShare.Delete,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
            BufferSize = 1 << 16,
        });
        await using (stream.ConfigureAwait(false))
        {
            var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
            return Convert.ToHexString(hash);
        }
    }
}
