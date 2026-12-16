using SentinelLite.Infrastructure.Windows.Elevation;
using SentinelLite.Tests.Core;
using static SentinelLite.Tests.Elevation.ElevationTestData;

namespace SentinelLite.Tests.Elevation;

public sealed class ElevatedActionExecutorTests
{
    private readonly MemoryElevationFiles _files = new();
    private readonly MemoryNonceLedger _ledger = new();
    private readonly FakeOperations _ops = new();
    private FakePrompt _prompt = new(true);

    private int Run(ElevatedActionRequest? r = null, byte[]? raw = null)
    {
        _files.Request = raw ?? Json(r!);
        return new ElevatedActionExecutor(_files, _ledger, _prompt, _ops, Profile, new FixedClock(Now)).Run(@"C:\x\SentinelLite\Elevation\req-0.json");
    }

    private void AddProcess(int pid = 4242, long start = 133000000000000000, string path = @"C:\Users\u\AppData\Roaming\evil.exe") =>
        _ops.Processes[pid] = new ElevatedProcessInfo(pid, start, path, Path.GetFileName(path));

    [Fact]
    public void Kill_happy_path_confirms_then_executes_and_writes_result()
    {
        AddProcess();
        Assert.Equal(ElevatedExitCodes.Success, Run(Kill()));
        Assert.True(_files.RequestDeleted);
        Assert.Equal(["kill:4242:133000000000000000"], _ops.Calls);
        Assert.Contains("evil.exe", Assert.Single(_prompt.Messages), StringComparison.Ordinal);
        var res = _files.Result()!;
        Assert.True(res.Success);
        Assert.Equal(Nonce, res.Nonce);
        Assert.Equal(ElevatedActionKind.KillProcess, res.Action);
    }

    [Fact]
    public void User_declines_final_dialog_nothing_executes()
    {
        AddProcess();
        _prompt = new FakePrompt(false);
        Assert.Equal(ElevatedExitCodes.UserCancelled, Run(Kill()));
        Assert.Empty(_ops.Calls);
        Assert.False(_files.Result()!.Success);
    }

    [Fact]
    public void Pid_reuse_is_detected_by_start_time()
    {
        AddProcess(start: 133000000000000001);
        Assert.Equal(ElevatedExitCodes.TargetMismatch, Run(Kill()));
        Assert.Empty(_prompt.Messages);
        Assert.Empty(_ops.Calls);
    }

    [Fact]
    public void Path_change_is_detected()
    {
        AddProcess(path: @"C:\Program Files\Other\evil.exe");
        Assert.Equal(ElevatedExitCodes.TargetMismatch, Run(Kill()));
        Assert.Empty(_ops.Calls);
    }

    [Fact]
    public void Process_gone_is_mismatch()
    {
        Assert.Equal(ElevatedExitCodes.TargetMismatch, Run(Kill()));
        Assert.Empty(_ops.Calls);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\lsass.exe")]
    [InlineData(@"C:\Windows\System32\csrss.exe")]
    [InlineData(@"C:\Windows\System32\wininit.exe")]
    [InlineData(@"C:\Windows\System32\smss.exe")]
    public void Core_processes_are_blocked_even_with_valid_request(string path)
    {
        AddProcess(path: path);
        Assert.Equal(ElevatedExitCodes.Blocked, Run(Kill(path: path)));
        Assert.Empty(_prompt.Messages);
        Assert.Empty(_ops.Calls);
    }

    [Fact]
    public void Reserved_pid_blocked()
    {
        Assert.Equal(ElevatedExitCodes.Blocked, Run(Kill(pid: 4)));
        Assert.Empty(_ops.Calls);
    }

    [Fact]
    public void Os_process_gets_strong_warning_in_dialog()
    {
        AddProcess(path: @"C:\Windows\System32\spoolsv.exe");
        Assert.Equal(ElevatedExitCodes.Success, Run(Kill(path: @"C:\Windows\System32\spoolsv.exe")));
        Assert.Contains("CẢNH BÁO", Assert.Single(_prompt.Messages), StringComparison.Ordinal);
    }

    [Fact]
    public void Nonce_cannot_be_replayed()
    {
        AddProcess();
        Assert.Equal(ElevatedExitCodes.Success, Run(Kill()));
        Assert.Equal(ElevatedExitCodes.InvalidRequest, Run(Kill()));
        Assert.Single(_ops.Calls);
    }

    [Fact]
    public void Expired_request_writes_result_but_never_prompts()
    {
        AddProcess();
        Assert.Equal(ElevatedExitCodes.Expired, Run(Kill() with { CreatedUtc = Now.AddMinutes(-3) }));
        Assert.Empty(_prompt.Messages);
        Assert.Empty(_ops.Calls);
        Assert.Equal(ElevatedExitCodes.Expired, _files.Result()!.ExitCode);
    }

    [Fact]
    public void Garbage_request_no_result_no_action()
    {
        Assert.Equal(ElevatedExitCodes.InvalidRequest, Run(raw: "{\"action\":\"KillProcess\"}"u8.ToArray()));
        Assert.Empty(_files.Results);
        Assert.Empty(_ops.Calls);
    }

    [Fact]
    public void Unreadable_request_file()
    {
        _files.Request = null;
        Assert.Equal(ElevatedExitCodes.InvalidRequest,
            new ElevatedActionExecutor(_files, _ledger, _prompt, _ops, Profile, new FixedClock(Now)).Run("x"));
    }

    [Theory]
    [InlineData(ElevatedActionKind.StopService)]
    [InlineData(ElevatedActionKind.DisableService)]
    public void Critical_services_blocked(ElevatedActionKind action)
    {
        _ops.Services["RpcSs"] = new ElevatedServiceInfo("RpcSs", "Remote Procedure Call (RPC)", "Automatic", "Running");
        Assert.Equal(ElevatedExitCodes.Blocked, Run(Service(action, "RpcSs")));
        Assert.Empty(_ops.Calls);
    }

    [Fact]
    public void Disable_service_reports_previous_start_type_for_restore()
    {
        _ops.Services["Spooler"] = new ElevatedServiceInfo("Spooler", "Print Spooler", "AutomaticDelayed", "Running");
        Assert.Equal(ElevatedExitCodes.Success, Run(Service(ElevatedActionKind.DisableService, "Spooler")));
        Assert.Equal(["start-type:Spooler:Disabled"], _ops.Calls);
        Assert.Equal("AutomaticDelayed", _files.Result()!.PreviousState);
    }

    [Fact]
    public void Restore_service_uses_requested_start_type()
    {
        _ops.Services["Spooler"] = new ElevatedServiceInfo("Spooler", "Print Spooler", "Disabled", "Stopped");
        Assert.Equal(ElevatedExitCodes.Success, Run(Service(ElevatedActionKind.RestoreService, "Spooler", "Manual")));
        Assert.Equal(["start-type:Spooler:Manual"], _ops.Calls);
    }

    [Fact]
    public void Unknown_service_is_mismatch()
    {
        Assert.Equal(ElevatedExitCodes.TargetMismatch, Run(Service(ElevatedActionKind.StopService, "NoSuchSvc")));
    }

    [Fact]
    public void Close_tcp_requires_same_owner()
    {
        var r = Kill() with
        {
            ProcessStartTimeFileTimeUtc = null, ProcessImagePath = null, Action = ElevatedActionKind.CloseTcpConnection,
            ProcessId = 9, LocalAddress = "10.0.0.2", LocalPort = 50000, RemoteAddress = "8.8.8.8", RemotePort = 443,
        };
        _ops.TcpOwner = 10;
        Assert.Equal(ElevatedExitCodes.TargetMismatch, Run(r));
        _ops.TcpOwner = null;
        Assert.Equal(ElevatedExitCodes.TargetMismatch, Run(r with { Nonce = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" }));
        _ops.TcpOwner = 9;
        Assert.Equal(ElevatedExitCodes.Success, Run(r with { Nonce = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC" }));
        Assert.Equal(["close:10.0.0.2:50000->8.8.8.8:443"], _ops.Calls);
    }

    [Fact]
    public void Hardening_result_carries_backup_and_restart_flag()
    {
        var r = Kill() with { ProcessId = null, ProcessStartTimeFileTimeUtc = null, ProcessImagePath = null, Action = ElevatedActionKind.ApplyHardening, Hardening = HardeningCode.DisableSmbV1 };
        Assert.Equal(ElevatedExitCodes.Success, Run(r));
        var res = _files.Result()!;
        Assert.Equal(@"C:\b\x.json", res.BackupPath);
        Assert.True(res.RestartRequired);
    }

    [Fact]
    public void Operation_exception_becomes_failed_result()
    {
        AddProcess();
        _ops.ThrowOnExecute = new InvalidOperationException("hỏng");
        Assert.Equal(ElevatedExitCodes.Failed, Run(Kill()));
        Assert.Contains("hỏng", _files.Result()!.Message, StringComparison.Ordinal);
    }
}
