using System.Text.RegularExpressions;

namespace SentinelLite.Core.Text;

/// <summary>
/// Che (mask) tham số bí mật trong command-line trước khi hiển thị, ghi log, lưu DB hay xuất báo cáo.
/// Ưu tiên che thừa hơn lộ: thà che nhầm một tham số "key" vô hại còn hơn lộ token.
/// </summary>
public static partial class SecretMasker
{
    public const string Mask = "***";

    private const string Names =
        "password|passwd|pwd|pass|passphrase|token|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|" +
        "secret|client[-_]?secret|api[-_]?key|apikey|key|private[-_]?key|account[-_]?key|accountkey|sharedaccesskey|" +
        "credential|credentials|auth|authorization|sig|signature|sas|connection[-_]?string|connectionstring";

    // --password=xxx | --password xxx | -token:xxx | /password:xxx | /p:xxx (msbuild-style property password)
    [GeneratedRegex(@"(?<key>(?<![\w])(?:--?|/)(?:" + Names + @"))(?<sep>\s*[=:]\s*|\s+)(?<val>""[^""]*""|'[^']*'|[^\s""']+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex FlagRegex();

    // password=xxx; Token=xxx& (connection string, query string, env-style)
    [GeneratedRegex(@"(?<key>(?<![\w-])(?:" + Names + @"))(?<sep>\s*=\s*)(?<val>""[^""]*""|'[^']*'|[^\s;&""',]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex AssignRegex();

    // scheme://user:password@host
    [GeneratedRegex(@"(?<pre>\b[a-z][a-z0-9+.\-]*://[^:/@\s""']+:)(?<val>[^@/\s""']+)(?=@)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex UrlUserInfoRegex();

    // Authorization: Bearer xxx / Basic xxx
    [GeneratedRegex(@"(?<pre>\b(?:Bearer|Basic)\s+)(?<val>[A-Za-z0-9\-._~+/]+=*)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex BearerRegex();

    public static string? MaskCommandLine(string? commandLine)
    {
        if (string.IsNullOrEmpty(commandLine))
        {
            return commandLine;
        }

        try
        {
            var s = UrlUserInfoRegex().Replace(commandLine, m => m.Groups["pre"].Value + Mask);
            s = BearerRegex().Replace(s, m => m.Groups["pre"].Value + Mask);
            s = FlagRegex().Replace(s, m => m.Groups["key"].Value + m.Groups["sep"].Value + Mask);
            s = AssignRegex().Replace(s, m => m.Groups["key"].Value + m.Groups["sep"].Value + Mask);
            return s;
        }
        catch (RegexMatchTimeoutException)
        {
            // Không che được an toàn → không trả bản gốc.
            return "[command-line bị ẩn: không che được bí mật an toàn]";
        }
    }
}
