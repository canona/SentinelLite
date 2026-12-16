using System.Diagnostics;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Actions;
using SentinelLite.Infrastructure.Windows.Elevation;
using SentinelLite.Tests.Core;
using static SentinelLite.Tests.Elevation.ElevationTestData;

namespace SentinelLite.Tests.Elevation;

/// <summary>
/// Kiểm thử hệ thống file thật nhưng CHỈ trong thư mục tạm của test (không nâng quyền, không chạm file hệ thống).
/// Junction và hard link tạo bằng mklink (không cần quyền quản trị).
/// </summary>
public sealed class SecureElevationFileSystemTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "SentinelLiteTests", Guid.NewGuid().ToString("N"));
    private readonly string _elevation;

    public SecureElevationFileSystemTests()
    {
        _elevation = Path.Combine(_root, "SentinelLite", "Elevation");
        Directory.CreateDirectory(_elevation);
    }

    public void Dispose()
    {
        // Gỡ junction trước (không đi vào bên trong), rồi xóa cả cây.
        RemoveJunctions(_root);

        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    private static void RemoveJunctions(string dir)
    {
        foreach (var d in Directory.EnumerateDirectories(dir))
        {
            if (new DirectoryInfo(d).Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                Directory.Delete(d);
            }
            else
            {
                RemoveJunctions(d);
            }
        }
    }

    private static string ReqName() => $"req-{Guid.NewGuid():N}.json";

    private string WriteRequest(string? dir = null, string? name = null, byte[]? content = null)
    {
        var path = Path.Combine(dir ?? _elevation, name ?? ReqName());
        File.WriteAllBytes(path, content ?? "{}"u8.ToArray());
        return path;
    }

    private static void Mklink(string flag, string link, string target)
    {
        var psi = new ProcessStartInfo("cmd.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in new[] { "/c", "mklink", flag, link, target })
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        p.WaitForExit();
        Assert.Equal(0, p.ExitCode);
    }

    [Fact]
    public void Reads_then_deletes_request_and_writes_result_once()
    {
        var path = WriteRequest(content: "{\"a\":1}"u8.ToArray());
        using var fs = new SecureElevationFileSystem();

        var bytes = fs.ReadAndDeleteRequest(path, out var err);

        Assert.Null(err);
        Assert.Equal("{\"a\":1}"u8.ToArray(), bytes);
        Assert.False(File.Exists(path));

        Assert.True(fs.TryWriteResult(Nonce, "{}"u8.ToArray(), out _));
        Assert.True(File.Exists(Path.Combine(_elevation, $"res-{Nonce}.json")));
        Assert.False(fs.TryWriteResult(Nonce, "{}"u8.ToArray(), out _)); // CREATE_NEW: không ghi đè
    }

    [Theory]
    [InlineData("req-123.json")]
    [InlineData("request.json")]
    [InlineData("req-0123456789ABCDEF0123456789ABCDEF.json")]
    public void Rejects_bad_file_names(string name)
    {
        var path = WriteRequest(name: name);
        using var fs = new SecureElevationFileSystem();
        Assert.Null(fs.ReadAndDeleteRequest(path, out _));
        Assert.True(File.Exists(path)); // không đụng tới file không đúng mẫu
    }

    [Fact]
    public void Rejects_requests_outside_elevation_directory()
    {
        var other = Path.Combine(_root, "SentinelLite", "Other");
        Directory.CreateDirectory(other);
        using var fs = new SecureElevationFileSystem();
        Assert.Null(fs.ReadAndDeleteRequest(WriteRequest(other), out _));
        Assert.Null(new SecureElevationFileSystem().ReadAndDeleteRequest("relative\\req-0.json", out _));
    }

    [Fact]
    public void Rejects_junctioned_elevation_directory()
    {
        var realDir = Path.Combine(_root, "real");
        Directory.CreateDirectory(realDir);
        var app = Path.Combine(_root, "J", "SentinelLite");
        Directory.CreateDirectory(app);
        var link = Path.Combine(app, "Elevation");
        Mklink("/J", link, realDir);
        var path = WriteRequest(link);

        using var fs = new SecureElevationFileSystem();
        Assert.Null(fs.ReadAndDeleteRequest(path, out var err));
        Assert.Contains("reparse", err, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(Path.Combine(realDir, Path.GetFileName(path))));
    }

    [Fact]
    public void Rejects_junction_in_ancestor()
    {
        var real = Path.Combine(_root, "real2");
        Directory.CreateDirectory(Path.Combine(real, "SentinelLite", "Elevation"));
        var link = Path.Combine(_root, "anc");
        Mklink("/J", link, real);
        var name = ReqName();
        File.WriteAllText(Path.Combine(real, "SentinelLite", "Elevation", name), "{}");
        var path = Path.Combine(link, "SentinelLite", "Elevation", name);

        using var fs = new SecureElevationFileSystem();
        Assert.Null(fs.ReadAndDeleteRequest(path, out var err));
        Assert.Contains("chuyển hướng", err, StringComparison.Ordinal);
    }

    [Fact]
    public void Rejects_and_removes_hard_linked_request()
    {
        var target = Path.Combine(_root, "victim.txt");
        File.WriteAllText(target, "quan trọng");
        var link = Path.Combine(_elevation, ReqName());
        Mklink("/H", link, target);

        using var fs = new SecureElevationFileSystem();
        Assert.Null(fs.ReadAndDeleteRequest(link, out var err));
        Assert.Contains("hard link", err, StringComparison.Ordinal);
        Assert.Equal("quan trọng", File.ReadAllText(target)); // nội dung đích không bị ảnh hưởng
    }

    [Fact]
    public void Oversized_request_rejected_and_deleted()
    {
        var path = WriteRequest(content: new byte[ElevationJson.MaxFileBytes + 1]);
        using var fs = new SecureElevationFileSystem();
        Assert.Null(fs.ReadAndDeleteRequest(path, out _));
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void Result_requires_verified_directory()
    {
        using var fs = new SecureElevationFileSystem();
        Assert.False(fs.TryWriteResult(Nonce, "{}"u8.ToArray(), out _));
    }

    /// <summary>Launcher giả: chạy executor ngay trong tiến trình test (không UAC) với thao tác hệ thống giả.</summary>
    private sealed class InProcessLauncher(Func<IElevationPrompt> prompt, FakeOperations ops, IClock clock, Action<string>? tamper = null) : IElevatedProcessLauncher
    {
        public List<IReadOnlyList<string>> Invocations { get; } = [];

        public Task<int> RunAsync(string executablePath, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
        {
            Invocations.Add(arguments);
            Assert.Equal(ElevatedActionClient.ElevatedActionSwitch, arguments[0]);
            tamper?.Invoke(arguments[1]);
            using var fs = new SecureElevationFileSystem();
            var code = new ElevatedActionExecutor(fs, new MemoryNonceLedger(), prompt(), ops, Profile, clock).Run(arguments[1]);
            return Task.FromResult(code);
        }
    }

    private sealed class DecliningLauncher : IElevatedProcessLauncher
    {
        public Task<int> RunAsync(string executablePath, IReadOnlyList<string> arguments, CancellationToken cancellationToken) =>
            throw new ElevationDeclinedException();
    }

    private static readonly IClock RealClock = new SystemClock();

    [Fact]
    public async Task Client_round_trip_through_executor()
    {
        var ops = new FakeOperations();
        ops.Services["Spooler"] = new ElevatedServiceInfo("Spooler", "Print Spooler", "Automatic", "Running");
        var launcher = new InProcessLauncher(() => new FakePrompt(true), ops, RealClock);
        var service = new WindowsPrivilegedActionService(new ElevatedActionClient(_elevation, @"C:\app\SentinelLite.App.exe", launcher, RealClock), Profile);

        var r = await service.DisableServiceAsync("Spooler", TestContext.Current.CancellationToken);

        Assert.True(r.Success, r.Message);
        Assert.Equal("Automatic", r.PreviousState);
        Assert.Equal(["start-type:Spooler:Disabled"], ops.Calls);
        Assert.Empty(Directory.EnumerateFiles(_elevation)); // không để lại file lệnh/kết quả
    }

    [Fact]
    public async Task Client_reports_cancel_from_final_dialog()
    {
        var ops = new FakeOperations();
        ops.Services["Spooler"] = new ElevatedServiceInfo("Spooler", "Print Spooler", "Automatic", "Running");
        var launcher = new InProcessLauncher(() => new FakePrompt(false), ops, RealClock);
        var client = new ElevatedActionClient(_elevation, "x.exe", launcher, RealClock);

        var r = await new WindowsPrivilegedActionService(client, Profile).StopServiceAsync("Spooler", TestContext.Current.CancellationToken);

        Assert.False(r.Success);
        Assert.True(r.Cancelled);
        Assert.Empty(ops.Calls);
    }

    [Fact]
    public async Task Client_treats_declined_uac_as_cancel()
    {
        var client = new ElevatedActionClient(_elevation, "x.exe", new DecliningLauncher(), RealClock);
        var r = await new WindowsPrivilegedActionService(client, Profile).StopServiceAsync("Spooler", TestContext.Current.CancellationToken);
        Assert.True(r.Cancelled);
        Assert.Empty(Directory.EnumerateFiles(_elevation));
    }

    [Fact]
    public async Task Client_ignores_result_with_foreign_nonce()
    {
        // Kẻ tấn công cùng quyền user đặt sẵn file kết quả giả: app không tin vì nonce không khớp.
        var forged = new FakeOperations();
        var launcher = new ForgingLauncher(_elevation);
        var client = new ElevatedActionClient(_elevation, "x.exe", launcher, RealClock);

        var r = await new WindowsPrivilegedActionService(client, Profile).StopServiceAsync("Spooler", TestContext.Current.CancellationToken);

        Assert.False(r.Success);
        Assert.Empty(forged.Calls);
    }

    private sealed class ForgingLauncher(string dir) : IElevatedProcessLauncher
    {
        public Task<int> RunAsync(string executablePath, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
        {
            // Ghi kết quả "thành công" dưới mọi tên res-*.json có thể đoán, với nonce sai.
            var fake = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new ElevatedActionResult
            {
                Nonce = Nonce, Action = ElevatedActionKind.StopService, Success = true, ExitCode = 0, Message = "giả",
            }, ElevationJson.Options);
            File.WriteAllBytes(Path.Combine(dir, $"res-{Nonce}.json"), fake);
            return Task.FromResult(ElevatedExitCodes.Failed);
        }
    }

    [Fact]
    public async Task Core_process_kill_blocked_before_any_elevation()
    {
        var launcher = new InProcessLauncher(() => new FakePrompt(true), new FakeOperations(), RealClock);
        var service = new WindowsPrivilegedActionService(new ElevatedActionClient(_elevation, "x.exe", launcher, RealClock), Profile);

        var r = await service.KillProcessAsync(new ProcessTarget(700, DateTimeOffset.UtcNow, @"C:\Windows\System32\lsass.exe", "lsass.exe"), TestContext.Current.CancellationToken);

        Assert.False(r.Success);
        Assert.Equal(ElevatedExitCodes.Blocked, r.ExitCode);
        Assert.Empty(launcher.Invocations);
    }

    [Fact]
    public void ShellExecute_passes_ArgumentList_with_spaces()
    {
        // Xác nhận .NET chuyển ArgumentList sang ShellExecuteEx đúng quoting (đường dẫn file lệnh có thể chứa dấu cách).
        // Chỉ chạy cmd "type" trên file tạm – không runas, không thay đổi hệ thống.
        var dir = Path.Combine(_root, "có dấu cách");
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, "a b.txt");
        File.WriteAllText(file, "x");
        var psi = new ProcessStartInfo("cmd.exe") { UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden };
        foreach (var a in new[] { "/c", "type", file })
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        Assert.True(p.WaitForExit(15000));
        Assert.Equal(0, p.ExitCode);
    }
}
