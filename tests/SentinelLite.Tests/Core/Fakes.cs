using System.Collections.Concurrent;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Whitelisting;

namespace SentinelLite.Tests.Core;

/// <summary>
/// Hồ sơ nền tảng giả, độc lập hệ điều hành: đường dẫn kiểu POSIX để chứng minh Core không ngầm giả định Windows.
/// /sys/ = thư mục hệ thống chuẩn; /home/u/tmp/ = người dùng ghi được; /home/ = người dùng kiểm soát.
/// </summary>
internal sealed class FakeProfile : IPlatformSecurityProfile
{
    public static readonly FakeProfile Instance = new();

    public string NormalizePath(string path) => path.Trim().ToLowerInvariant();

    public bool IsUserWritableLocation(string path) => NormalizePath(path).StartsWith("/home/u/tmp/", StringComparison.Ordinal);

    public bool IsUserControlledLocation(string path) => NormalizePath(path).StartsWith("/home/", StringComparison.Ordinal);

    public bool IsStandardSystemLocation(string path) => NormalizePath(path).StartsWith("/sys/", StringComparison.Ordinal);

    public IReadOnlyCollection<string> SystemProcessNames { get; } = new HashSet<string>(StringComparer.Ordinal) { "init", "sshd" };

    public bool IsLegitimateSystemProcessLocation(string processName, string path) => NormalizePath(path).StartsWith("/sys/bin/", StringComparison.Ordinal);

    public IReadOnlyList<string> MatchSuspiciousCommandLine(string commandLine) =>
        commandLine.Contains("EVIL", StringComparison.Ordinal) ? ["mẫu EVIL"] : [];

    public bool IsPrivilegedAccount(string? account) => account == "root";

    public bool IsCriticalProcess(string processName, string? path) => processName == "init";

    public bool IsSystemProcess(string processName, string? path) => path?.StartsWith("/sys/", StringComparison.Ordinal) == true;

    public bool IsCriticalService(string serviceName) => serviceName == "core-svc";

    public bool IsReservedProcessId(int processId) => processId == 0;
}

internal sealed class FixedClock(DateTimeOffset now) : IClock
{
    public DateTimeOffset UtcNow { get; set; } = now;
}

internal sealed class FakeAutorunProvider(string name, params AutorunItem[] items) : IAutorunProvider
{
    public string Name => name;

    public Func<IReadOnlyList<AutorunItem>>? Behavior { get; init; }

    public Task<IReadOnlyList<AutorunItem>> EnumerateAsync(CancellationToken cancellationToken) =>
        Task.FromResult(Behavior?.Invoke() ?? items);
}

internal sealed class FakeFiles : IFileIdentityProvider
{
    public Dictionary<string, FileStatResult> Stats { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, string> Hashes { get; } = new(StringComparer.OrdinalIgnoreCase);

    public int HashCalls;

    public FileStatResult Stat(string filePath) =>
        Stats.TryGetValue(filePath, out var s) ? s : new FileStatResult(FileAccessOutcome.NotFound, null, null);

    public Task<string> ComputeSha256Async(string filePath, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref HashCalls);
        return Task.FromResult(Hashes[filePath]);
    }

    public void Add(string path, string sha, long size = 100)
    {
        Stats[path] = new FileStatResult(FileAccessOutcome.Ok, new FileStat(path.ToLowerInvariant(), size, new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero)), null);
        Hashes[path] = sha;
    }
}

internal sealed class FakeVerifier : ISignatureVerifier
{
    public ConcurrentDictionary<string, SignatureInfo> Results { get; } = new(StringComparer.OrdinalIgnoreCase);

    public ConcurrentDictionary<string, int> Calls { get; } = new(StringComparer.OrdinalIgnoreCase);

    public TimeSpan Delay { get; set; }

    public async Task<SignatureInfo> VerifyAsync(string filePath, CancellationToken cancellationToken)
    {
        Calls.AddOrUpdate(filePath, 1, (_, n) => n + 1);
        if (Delay > TimeSpan.Zero)
        {
            await Task.Delay(Delay, cancellationToken);
        }

        return Results.TryGetValue(filePath, out var r) ? r : new SignatureInfo(SignatureStatus.Unsigned, null, false, null);
    }
}

internal sealed class MemoryCache : ISignatureCache
{
    public ConcurrentDictionary<string, (FileIdentity Identity, SignatureInfo Signature)> Entries { get; } = new(StringComparer.Ordinal);

    public Task<(FileIdentity Identity, SignatureInfo Signature)?> TryGetByStatAsync(FileStat stat, CancellationToken cancellationToken)
    {
        var hit = Entries.Values.FirstOrDefault(e =>
            e.Identity.NormalizedPath == stat.NormalizedPath && e.Identity.Size == stat.Size && e.Identity.LastWriteUtc == stat.LastWriteUtc);
        return Task.FromResult<(FileIdentity, SignatureInfo)?>(hit.Identity is null ? null : hit);
    }

    public Task<SignatureInfo?> TryGetAsync(FileIdentity identity, CancellationToken cancellationToken) =>
        Task.FromResult(Entries.TryGetValue(identity.Sha256, out var e) ? e.Signature : null);

    public Task StoreAsync(FileIdentity identity, SignatureInfo info, CancellationToken cancellationToken)
    {
        Entries[identity.Sha256] = (identity, info);
        return Task.CompletedTask;
    }
}

internal sealed class MemoryWhitelist : IWhitelistStore
{
    public List<WhitelistEntry> Entries { get; } = [];

    public Task<IReadOnlyList<WhitelistEntry>> GetAllAsync(CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<WhitelistEntry>>(Entries);

    public Task<long> AddAsync(WhitelistEntry entry, CancellationToken cancellationToken)
    {
        Entries.Add(entry with { Id = Entries.Count + 1 });
        return Task.FromResult((long)Entries.Count);
    }

    public Task RemoveAsync(long id, CancellationToken cancellationToken)
    {
        Entries.RemoveAll(e => e.Id == id);
        return Task.CompletedTask;
    }
}

internal sealed class FakeInventory : ISoftwareInventoryProvider
{
    public Task<IReadOnlyList<InstalledSoftware>> GetInstalledSoftwareAsync(CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<InstalledSoftware>>([new InstalledSoftware("App", "Vendor", "1.0", null, null, "test", false)]);
}

internal sealed class FakeHardening : IHardeningProvider
{
    public bool Throw { get; init; }

    public Task<IReadOnlyList<HardeningCheckResult>> CheckAllAsync(IProgress<ScanProgress>? progress, CancellationToken cancellationToken) =>
        Throw
            ? throw new InvalidOperationException("hỏng")
            : Task.FromResult<IReadOnlyList<HardeningCheckResult>>([new HardeningCheckResult("X", "X", HardeningStatus.Pass, "ok", "", false, null)]);
}

internal sealed class FakeNetwork(params NetworkEndpoint[] endpoints) : INetworkProvider
{
    public Task<IReadOnlyList<NetworkEndpoint>> GetEndpointsAsync(CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<NetworkEndpoint>>(endpoints);
}
