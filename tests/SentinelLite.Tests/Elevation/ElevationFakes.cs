using System.Text.Json;
using SentinelLite.Infrastructure.Windows.Elevation;
using SentinelLite.Infrastructure.Windows.Platform;

namespace SentinelLite.Tests.Elevation;

internal static class ElevationTestData
{
    public static readonly DateTimeOffset Now = new(2026, 12, 16, 9, 0, 0, TimeSpan.Zero);

    public const string Nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 43 ký tự base64url

    public static readonly WindowsSecurityProfile Profile = new(new WindowsPathEnvironment(
        @"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)", @"C:\Users", @"C:\Users\Public", []));

    public static ElevatedActionRequest Kill(int pid = 4242, long start = 133000000000000000, string path = @"C:\Users\u\AppData\Roaming\evil.exe") => new()
    {
        SchemaVersion = 1,
        Nonce = Nonce,
        CreatedUtc = Now.AddSeconds(-5),
        Action = ElevatedActionKind.KillProcess,
        ProcessId = pid,
        ProcessStartTimeFileTimeUtc = start,
        ProcessImagePath = path,
    };

    public static ElevatedActionRequest Service(ElevatedActionKind action, string name, string? startType = null) => new()
    {
        SchemaVersion = 1,
        Nonce = Nonce,
        CreatedUtc = Now.AddSeconds(-5),
        Action = action,
        ServiceName = name,
        ServiceStartType = startType,
    };

    public static byte[] Json(ElevatedActionRequest r) => JsonSerializer.SerializeToUtf8Bytes(r, ElevationJson.Options);
}

internal sealed class MemoryElevationFiles : IElevationFileSystem
{
    public byte[]? Request { get; set; }

    public bool RequestDeleted { get; private set; }

    public Dictionary<string, byte[]> Results { get; } = new(StringComparer.Ordinal);

    public byte[]? ReadAndDeleteRequest(string requestPath, out string? failureReason)
    {
        failureReason = Request is null ? "không có file" : null;
        var r = Request;
        Request = null;
        RequestDeleted = true;
        return r;
    }

    public bool TryWriteResult(string nonce, byte[] content, out string? failureReason)
    {
        failureReason = null;
        Results[nonce] = content;
        return true;
    }

    public ElevatedActionResult? Result(string nonce = ElevationTestData.Nonce) =>
        Results.TryGetValue(nonce, out var b) ? JsonSerializer.Deserialize<ElevatedActionResult>(b, ElevationJson.Options) : null;
}

internal sealed class MemoryNonceLedger : INonceLedger
{
    private readonly HashSet<string> _used = new(StringComparer.Ordinal);

    public bool TryConsume(string nonce, DateTimeOffset utcNow) => _used.Add(nonce);
}

internal sealed class FakePrompt(bool answer) : IElevationPrompt
{
    public List<string> Messages { get; } = [];

    public bool Confirm(string title, string message)
    {
        Messages.Add(message);
        return answer;
    }
}

/// <summary>Thao tác hệ thống GIẢ: chỉ ghi nhận lời gọi, không chạm hệ thống thật.</summary>
internal sealed class FakeOperations : IElevatedOperations
{
    public Dictionary<int, ElevatedProcessInfo> Processes { get; } = [];

    public Dictionary<string, ElevatedServiceInfo> Services { get; } = new(StringComparer.OrdinalIgnoreCase);

    public int? TcpOwner { get; set; }

    public List<string> Calls { get; } = [];

    public Exception? ThrowOnExecute { get; set; }

    public ElevatedProcessInfo? GetProcess(int processId) => Processes.GetValueOrDefault(processId);

    public OperationOutcome KillProcess(int processId, long startTimeFileTimeUtc, string imagePath) => Do($"kill:{processId}:{startTimeFileTimeUtc}");

    public ElevatedServiceInfo? GetService(string serviceName) => Services.GetValueOrDefault(serviceName);

    public OperationOutcome StopService(string serviceName) => Do($"stop:{serviceName}");

    public OperationOutcome SetServiceStartType(string serviceName, string startType)
    {
        var o = Do($"start-type:{serviceName}:{startType}");
        return o with { PreviousState = Services.TryGetValue(serviceName, out var s) ? s.StartType : null };
    }

    public int? FindTcpConnectionOwner(string localAddress, int localPort, string remoteAddress, int remotePort) => TcpOwner;

    public OperationOutcome CloseTcpConnection(string localAddress, int localPort, string remoteAddress, int remotePort) =>
        Do($"close:{localAddress}:{localPort}->{remoteAddress}:{remotePort}");

    public OperationOutcome ApplyHardening(HardeningCode code) => Do($"harden:{code}") with { BackupPath = @"C:\b\x.json", RestartRequired = true };

    public OperationOutcome RollbackHardening(HardeningCode code, string backupFile) => Do($"rollback:{code}:{backupFile}");

    public OperationOutcome InstallWindowsUpdates(IReadOnlyList<string> updateIds) => Do($"updates:{updateIds.Count}");

    private OperationOutcome Do(string call)
    {
        Calls.Add(call);
        if (ThrowOnExecute is not null)
        {
            throw ThrowOnExecute;
        }

        return new OperationOutcome(true, "ok " + call);
    }
}
