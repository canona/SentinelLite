using SentinelLite.Core.Model;

namespace SentinelLite.Core.Whitelisting;

/// <summary>Mục bỏ qua theo bộ ba (đường dẫn chuẩn hóa + SHA-256 + signer). Signer rỗng = file không chữ ký.</summary>
public sealed record WhitelistEntry(
    long Id,
    string NormalizedPath,
    string Sha256,
    string SignerSubject,
    string Reason,
    DateTimeOffset CreatedUtc,
    DateTimeOffset? ExpiresUtc);

public enum WhitelistMatchKind
{
    None = 0,
    Match = 1,
    /// <summary>Có mục cho đúng đường dẫn nhưng đã hết hạn.</summary>
    Expired = 2,
    /// <summary>Có mục cho đúng đường dẫn nhưng hash/signer đã đổi → whitelist mất hiệu lực, cảnh báo lại.</summary>
    FileChanged = 3,
}

public sealed record WhitelistMatch(WhitelistMatchKind Kind, WhitelistEntry? Entry)
{
    public static readonly WhitelistMatch NoMatch = new(WhitelistMatchKind.None, null);

    public string? Note => Kind switch
    {
        WhitelistMatchKind.Match => $"Đã whitelist: {Entry!.Reason}",
        WhitelistMatchKind.Expired => $"Whitelist đã hết hạn ({Entry!.ExpiresUtc:dd/MM/yyyy}) – cảnh báo lại.",
        WhitelistMatchKind.FileChanged => "File đã thay đổi (SHA-256 hoặc người ký khác) kể từ khi whitelist – whitelist mất hiệu lực, cảnh báo lại.",
        _ => null,
    };
}

public interface IWhitelistStore
{
    Task<IReadOnlyList<WhitelistEntry>> GetAllAsync(CancellationToken cancellationToken);
    Task<long> AddAsync(WhitelistEntry entry, CancellationToken cancellationToken);
    Task RemoveAsync(long id, CancellationToken cancellationToken);
}

public static class WhitelistMatcher
{
    public static WhitelistMatch Evaluate(IEnumerable<WhitelistEntry> entries, FileIdentity? file, string? signerSubject, DateTimeOffset utcNow)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (file is null)
        {
            return WhitelistMatch.NoMatch;
        }

        var signer = signerSubject ?? string.Empty;
        WhitelistEntry? changed = null;
        WhitelistEntry? expired = null;
        foreach (var e in entries)
        {
            if (!string.Equals(e.NormalizedPath, file.NormalizedPath, StringComparison.Ordinal))
            {
                continue;
            }

            var same = string.Equals(e.Sha256, file.Sha256, StringComparison.OrdinalIgnoreCase) &&
                       string.Equals(e.SignerSubject, signer, StringComparison.Ordinal);
            if (!same)
            {
                changed ??= e;
                continue;
            }

            if (e.ExpiresUtc is { } exp && exp <= utcNow)
            {
                expired ??= e;
                continue;
            }

            return new WhitelistMatch(WhitelistMatchKind.Match, e);
        }

        if (expired is not null)
        {
            return new WhitelistMatch(WhitelistMatchKind.Expired, expired);
        }

        return changed is not null ? new WhitelistMatch(WhitelistMatchKind.FileChanged, changed) : WhitelistMatch.NoMatch;
    }
}
