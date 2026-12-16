using SentinelLite.Infrastructure.Windows.Platform;

namespace SentinelLite.Tests.Windows;

public sealed class WindowsCommandLineTests
{
    private const string Windir = @"C:\Windows";

    private static readonly HashSet<string> Existing = new(StringComparer.OrdinalIgnoreCase)
    {
        @"C:\Windows\System32\svchost.exe",
        @"C:\Windows\System32\rundll32.exe",
        @"C:\Windows\System32\acproxy.dll",
        @"C:\Windows\System32\drivers\foo.sys",
        @"C:\Program Files\App\app.exe",
        @"C:\Program Files\Vendor Tool\tool.exe",
        @"C:\Users\u\AppData\Roaming\evil.dll",
        @"D:\work\local.exe",
    };

    private static ResolvedCommand R(string? cmd, string? workDir = null) =>
        WindowsCommandLine.Resolve(cmd, workDir, Existing.Contains,
            s => s.Replace("%windir%", Windir, StringComparison.OrdinalIgnoreCase).Replace("%SystemRoot%", Windir, StringComparison.OrdinalIgnoreCase),
            Windir, @"C:\Windows\System32;C:\Windows");

    [Theory]
    [InlineData("a b c", new[] { "a", "b", "c" })]
    [InlineData("\"C:\\Program Files\\x.exe\" -a \"b c\"", new[] { "C:\\Program Files\\x.exe", "-a", "b c" })]
    [InlineData("x \"a\\\"b\"", new[] { "x", "a\"b" })]
    [InlineData("x a\\\\\"b c\"", new[] { "x", "a\\b c" })]
    [InlineData("x   ", new[] { "x" })]
    public void Split_follows_CommandLineToArgvW(string input, string[] expected) => Assert.Equal(expected, WindowsCommandLine.Split(input));

    [Fact]
    public void Quoted_path_with_args()
    {
        var r = R("\"C:\\Program Files\\App\\app.exe\" --flag");
        Assert.Equal(@"C:\Program Files\App\app.exe", r.ExecutablePath);
        Assert.True(r.ExecutableExists);
        Assert.Equal("--flag", r.Arguments);
    }

    [Fact]
    public void Unquoted_path_with_spaces_resolves_like_CreateProcess()
    {
        var r = R(@"C:\Program Files\Vendor Tool\tool.exe /silent");
        Assert.Equal(@"C:\Program Files\Vendor Tool\tool.exe", r.ExecutablePath);
        Assert.Equal("/silent", r.Arguments);
    }

    [Fact]
    public void Bare_name_found_on_system_path()
    {
        var r = R("svchost -k netsvcs");
        Assert.Equal(@"C:\Windows\System32\svchost.exe", r.ExecutablePath);
        Assert.True(r.ExecutableExists);
    }

    [Theory]
    [InlineData(@"\SystemRoot\System32\drivers\foo.sys")]
    [InlineData(@"\??\C:\Windows\System32\drivers\foo.sys")]
    [InlineData(@"System32\drivers\foo.sys")]
    [InlineData(@"%SystemRoot%\System32\drivers\foo.sys")]
    public void Nt_and_relative_prefixes(string input) =>
        Assert.Equal(@"C:\Windows\System32\drivers\foo.sys", R(input).ExecutablePath);

    [Fact]
    public void Working_directory_is_searched() =>
        Assert.Equal(@"D:\work\local.exe", R("local.exe", @"D:\work").ExecutablePath);

    [Fact]
    public void Rundll32_hosted_dll_is_extracted()
    {
        var r = R(@"rundll32.exe C:\Users\u\AppData\Roaming\evil.dll,Start");
        Assert.Equal(@"C:\Windows\System32\rundll32.exe", r.ExecutablePath);
        Assert.Equal(@"C:\Users\u\AppData\Roaming\evil.dll", r.HostedModulePath);
    }

    [Fact]
    public void Rundll32_flags_are_skipped_when_finding_the_dll()
    {
        // Lỗi thật gặp khi quét: tác vụ Autochk\Proxy = "rundll32.exe /d acproxy.dll,PerformAutochkOperations".
        var r = R(@"%windir%\system32\rundll32.exe /d acproxy.dll,PerformAutochkOperations");
        Assert.Equal(@"C:\Windows\System32\acproxy.dll", r.HostedModulePath);
    }

    [Fact]
    public void Missing_file_keeps_best_guess_and_reports_not_existing()
    {
        var r = R(@"C:\Nowhere\ghost.exe -x");
        Assert.False(r.ExecutableExists);
        Assert.Equal(@"C:\Nowhere\ghost.exe", r.ExecutablePath);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Empty_command_line(string? input)
    {
        var r = R(input);
        Assert.Null(r.ExecutablePath);
        Assert.False(r.ExecutableExists);
    }
}
