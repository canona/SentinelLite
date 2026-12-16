using System.Text;
using SentinelLite.Infrastructure.Windows.Elevation;
using static SentinelLite.Tests.Elevation.ElevationTestData;

namespace SentinelLite.Tests.Elevation;

public sealed class ElevatedRequestParserTests
{
    private static ParsedRequest P(string json) => ElevatedRequestParser.Parse(Encoding.UTF8.GetBytes(json), Now);

    private static ParsedRequest P(ElevatedActionRequest r) => ElevatedRequestParser.Parse(Json(r), Now);

    private const string ValidKillJson =
        """{"schemaVersion":1,"nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","createdUtc":"2026-12-16T08:59:55+00:00","action":"KillProcess","processId":4242,"processStartTimeFileTimeUtc":133000000000000000,"processImagePath":"C:\\x\\a.exe"}""";

    [Fact]
    public void Valid_request_round_trips()
    {
        var p = P(ValidKillJson);
        Assert.True(p.IsValid, p.Error);
        Assert.Equal(ElevatedActionKind.KillProcess, p.Request!.Action);
        Assert.Equal(4242, p.Request.ProcessId);
    }

    [Theory]
    [InlineData(ElevatedActionKind.StopService, null)]
    [InlineData(ElevatedActionKind.DisableService, null)]
    [InlineData(ElevatedActionKind.RestoreService, "AutomaticDelayed")]
    public void Valid_service_requests(ElevatedActionKind action, string? startType) =>
        Assert.True(P(Service(action, "Spooler", startType)).IsValid);

    [Fact]
    public void Valid_other_actions()
    {
        var b = Kill() with { ProcessId = null, ProcessStartTimeFileTimeUtc = null, ProcessImagePath = null };
        Assert.True(P(b with { Action = ElevatedActionKind.ApplyHardening, Hardening = HardeningCode.DisableSmbV1 }).IsValid);
        Assert.True(P(b with { Action = ElevatedActionKind.RollbackHardening, Hardening = HardeningCode.EnableUac, BackupFile = @"C:\Users\u\AppData\Local\SentinelLite\Backups\uac-20261216.json" }).IsValid);
        Assert.True(P(b with { Action = ElevatedActionKind.CloseTcpConnection, ProcessId = 9, LocalAddress = "10.0.0.2", LocalPort = 50000, RemoteAddress = "8.8.8.8", RemotePort = 443 }).IsValid);
        Assert.True(P(b with { Action = ElevatedActionKind.InstallWindowsUpdates, UpdateIds = [Guid.NewGuid().ToString()] }).IsValid);
    }

    [Theory]
    [InlineData(""",\"extra\":1}""")] // trường lạ
    [InlineData(""",\"processId\":1}""")] // trùng thuộc tính
    public void Unknown_or_duplicate_fields_rejected(string suffix)
    {
        var p = P(ValidKillJson[..^1] + suffix);
        Assert.False(p.IsValid);
        Assert.Null(p.Request);
    }

    [Theory]
    [InlineData("\"action\":\"KillProcess\"", "\"action\":1")]          // enum dạng số
    [InlineData("\"action\":\"KillProcess\"", "\"action\":\"RunCommand\"")] // ngoài allowlist
    [InlineData("\"action\":\"KillProcess\"", "\"action\":\"killprocess\"")] // sai hoa thường
    [InlineData("\"action\":\"KillProcess\"", "\"action\":\"1\"")] // chuỗi số
    [InlineData("\"action\":\"KillProcess\"", "\"action\":\"KillProcess, StopService\"")] // tổ hợp
    [InlineData("\"schemaVersion\":1", "\"schemaVersion\":2")]
    [InlineData("\"schemaVersion\":1", "\"schemaVersion\":\"1\"")]      // số dạng chuỗi
    [InlineData("\"nonce\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"", "\"nonce\":\"short\"")]
    [InlineData("\"nonce\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",", "")] // thiếu trường bắt buộc
    [InlineData("\"processId\":4242", "\"processId\":4242 /*x*/")]      // comment
    public void Schema_violations_rejected(string find, string replace)
    {
        var p = P(ValidKillJson.Replace(find, replace, StringComparison.Ordinal));
        Assert.False(p.IsValid);
        Assert.Equal(ElevatedExitCodes.InvalidRequest, p.ExitCode);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("not json")]
    public void Garbage_rejected(string json) => Assert.False(P(json).IsValid);

    [Fact]
    public void Oversized_file_rejected()
    {
        var big = new byte[ElevationJson.MaxFileBytes + 1];
        Assert.Equal(ElevatedExitCodes.InvalidRequest, ElevatedRequestParser.Parse(big, Now).ExitCode);
    }

    [Fact]
    public void Parameters_not_belonging_to_action_rejected()
    {
        var p = P(Kill() with { ServiceName = "Spooler" });
        Assert.Equal(ElevatedExitCodes.InvalidRequest, p.ExitCode);
        Assert.Contains("ServiceName", p.Error, StringComparison.Ordinal);
        Assert.NotNull(p.Request); // nonce hợp lệ → elevated vẫn ghi được kết quả từ chối
    }

    [Fact]
    public void Missing_parameters_rejected()
    {
        var p = P(Kill() with { ProcessStartTimeFileTimeUtc = null });
        Assert.Equal(ElevatedExitCodes.InvalidRequest, p.ExitCode);
        Assert.Contains("ProcessStartTimeFileTimeUtc", p.Error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(@"\\server\share\a.exe")]
    [InlineData(@"\\?\C:\a.exe")]
    [InlineData(@"a.exe")]
    [InlineData(@"C:\x\..\Windows\a.exe")]
    [InlineData("C:\\a\u0001.exe")]
    public void Bad_process_paths_rejected(string path) => Assert.False(P(Kill(path: path)).IsValid);

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Bad_pid_rejected(int pid) => Assert.False(P(Kill(pid: pid)).IsValid);

    [Theory]
    [InlineData("Spooler\\..\\x")]
    [InlineData("a/b")]
    [InlineData("")]
    public void Bad_service_names_rejected(string name) => Assert.False(P(Service(ElevatedActionKind.StopService, name)).IsValid);

    [Fact]
    public void Bad_start_type_rejected() => Assert.False(P(Service(ElevatedActionKind.RestoreService, "Spooler", "Boot")).IsValid);

    [Theory]
    [InlineData(@"C:\Windows\System32\config\SAM")]
    [InlineData(@"C:\Users\u\AppData\Local\SentinelLite\Backups\..\x.json")]
    [InlineData(@"C:\Users\u\AppData\Local\SentinelLite\Other\x.json")]
    [InlineData(@"C:\Users\u\AppData\Local\SentinelLite\Backups\x.reg")]
    public void Bad_backup_files_rejected(string file)
    {
        var r = Kill() with { ProcessId = null, ProcessStartTimeFileTimeUtc = null, ProcessImagePath = null, Action = ElevatedActionKind.RollbackHardening, Hardening = HardeningCode.EnableUac, BackupFile = file };
        Assert.False(P(r).IsValid);
    }

    [Theory]
    [InlineData("::1", "8.8.8.8", 1, 443)]
    [InlineData("10.0.0.1", "8.8.8.8", 0, 443)]
    [InlineData("10.0.0.1", "8.8.8.8", 1, 70000)]
    [InlineData("10.0.0.01", "8.8.8.8", 1, 443)]
    [InlineData("10.0.0.1", "evil.example", 1, 443)]
    public void Bad_tcp_parameters_rejected(string local, string remote, int lport, int rport)
    {
        var r = Kill() with { ProcessStartTimeFileTimeUtc = null, ProcessImagePath = null, Action = ElevatedActionKind.CloseTcpConnection, LocalAddress = local, LocalPort = lport, RemoteAddress = remote, RemotePort = rport };
        Assert.False(P(r).IsValid);
    }

    [Fact]
    public void Bad_update_ids_rejected()
    {
        var b = Kill() with { ProcessId = null, ProcessStartTimeFileTimeUtc = null, ProcessImagePath = null, Action = ElevatedActionKind.InstallWindowsUpdates };
        var g = Guid.NewGuid().ToString();
        Assert.False(P(b with { UpdateIds = [] }).IsValid);
        Assert.False(P(b with { UpdateIds = ["KB5000000"] }).IsValid);
        Assert.False(P(b with { UpdateIds = [g, g] }).IsValid);
        Assert.False(P(b with { UpdateIds = Enumerable.Range(0, 101).Select(_ => Guid.NewGuid().ToString()).ToList() }).IsValid);
    }

    [Fact]
    public void Expired_after_two_minutes()
    {
        Assert.True(P(Kill() with { CreatedUtc = Now - TimeSpan.FromMinutes(2) }).IsValid);
        var p = P(Kill() with { CreatedUtc = Now - TimeSpan.FromMinutes(2) - TimeSpan.FromSeconds(1) });
        Assert.Equal(ElevatedExitCodes.Expired, p.ExitCode);
        Assert.NotNull(p.Request);
    }

    [Fact]
    public void Future_timestamp_rejected() =>
        Assert.Equal(ElevatedExitCodes.InvalidRequest, P(Kill() with { CreatedUtc = Now.AddMinutes(5) }).ExitCode);
}
