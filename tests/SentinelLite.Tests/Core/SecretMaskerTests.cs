using SentinelLite.Core.Text;

namespace SentinelLite.Tests.Core;

public sealed class SecretMaskerTests
{
    [Theory]
    [InlineData("app.exe --password=hunter2", "app.exe --password=***")]
    [InlineData("app.exe --password hunter2 --verbose", "app.exe --password *** --verbose")]
    [InlineData("app.exe /token:abc.def", "app.exe /token:***")]
    [InlineData("app.exe -p 1 --api-key \"a b c\"", "app.exe -p 1 --api-key ***")]
    [InlineData("tool --client_secret='s3cr3t' x", "tool --client_secret=*** x")]
    [InlineData("run.cmd password=abc;user=me", "run.cmd password=***;user=me")]
    [InlineData("svc.exe AccountKey=Zm9vYmFy== other", "svc.exe AccountKey=*** other")]
    [InlineData("curl https://user:pa55@example.com/x", "curl https://user:***@example.com/x")]
    [InlineData("curl -H \"Authorization: Bearer eyJhbGciOi.xyz\"", "curl -H \"Authorization: Bearer ***\"")]
    [InlineData("app.exe --PASSWORD=X", "app.exe --PASSWORD=***")]
    public void Masks_secrets(string input, string expected) => Assert.Equal(expected, SecretMasker.MaskCommandLine(input));

    [Theory]
    [InlineData("C:\\Windows\\System32\\svchost.exe -k netsvcs -p")]
    [InlineData("notepad.exe C:\\Users\\a\\passwords.txt")]
    [InlineData("monkey=1 turnkey=2")]
    [InlineData("app.exe --keyboard-layout us")]
    public void Leaves_harmless_command_lines(string input) => Assert.Equal(input, SecretMasker.MaskCommandLine(input));

    [Fact]
    public void Null_and_empty_pass_through()
    {
        Assert.Null(SecretMasker.MaskCommandLine(null));
        Assert.Equal(string.Empty, SecretMasker.MaskCommandLine(string.Empty));
    }

    [Fact]
    public void Secret_value_never_survives()
    {
        const string secret = "Sup3rS3cretValue";
        var inputs = new[]
        {
            $"a --password={secret}", $"a --secret {secret}", $"a token={secret}", $"a /pwd:{secret}",
            $"a https://u:{secret}@h", $"a Bearer {secret}", $"a -apikey \"{secret}\"", $"a ConnectionString='{secret}'",
        };
        foreach (var i in inputs)
        {
            Assert.DoesNotContain(secret, SecretMasker.MaskCommandLine(i), StringComparison.Ordinal);
        }
    }
}
