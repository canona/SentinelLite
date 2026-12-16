using System.Text;

namespace SentinelLite.Infrastructure.Windows.Platform;

/// <summary>Kết quả phân giải một command-line Windows: file thực thi + tham số + module được host (rundll32 DLL).</summary>
public sealed record ResolvedCommand(string? ExecutablePath, string Arguments, string? HostedModulePath, bool ExecutableExists);

/// <summary>
/// Tách tham số theo đúng quy tắc <c>CommandLineToArgvW</c> và phân giải file thực thi như <c>CreateProcess</c>:
/// mở rộng biến môi trường, tiền tố \??\ \SystemRoot\, đường dẫn không ngoặc kép chứa khoảng trắng (thử tiền tố ngắn nhất trước),
/// tên không kèm thư mục (System32 → Windows → PATH).
/// </summary>
public static class WindowsCommandLine
{
    /// <summary>Tách argv theo quy tắc CommandLineToArgvW (argv[0] không xử lý backslash).</summary>
    public static IReadOnlyList<string> Split(string commandLine)
    {
        var args = new List<string>();
        if (string.IsNullOrEmpty(commandLine))
        {
            return args;
        }

        var i = 0;
        var n = commandLine.Length;
        while (i < n && IsWs(commandLine[i]))
        {
            i++;
        }

        // argv[0]: quote → tới quote kế tiếp; ngược lại tới khoảng trắng.
        var sb = new StringBuilder();
        if (i < n && commandLine[i] == '"')
        {
            i++;
            while (i < n && commandLine[i] != '"')
            {
                sb.Append(commandLine[i++]);
            }

            if (i < n)
            {
                i++;
            }
        }
        else
        {
            while (i < n && !IsWs(commandLine[i]))
            {
                sb.Append(commandLine[i++]);
            }
        }

        args.Add(sb.ToString());

        while (true)
        {
            while (i < n && IsWs(commandLine[i]))
            {
                i++;
            }

            if (i >= n)
            {
                break;
            }

            sb.Clear();
            var inQuotes = false;
            while (i < n && (inQuotes || !IsWs(commandLine[i])))
            {
                var backslashes = 0;
                while (i < n && commandLine[i] == '\\')
                {
                    backslashes++;
                    i++;
                }

                if (i < n && commandLine[i] == '"')
                {
                    sb.Append('\\', backslashes / 2);
                    if (backslashes % 2 == 1)
                    {
                        sb.Append('"');
                        i++;
                    }
                    else if (inQuotes && i + 1 < n && commandLine[i + 1] == '"')
                    {
                        // "" trong vùng ngoặc kép → một dấu " (hành vi msvcrt 2008+).
                        sb.Append('"');
                        i += 2;
                    }
                    else
                    {
                        inQuotes = !inQuotes;
                        i++;
                    }
                }
                else
                {
                    sb.Append('\\', backslashes);
                    if (i < n && (inQuotes || !IsWs(commandLine[i])))
                    {
                        sb.Append(commandLine[i++]);
                    }
                }
            }

            args.Add(sb.ToString());
        }

        return args;
    }

    public static ResolvedCommand Resolve(string? commandLine, string? workingDirectory = null) =>
        Resolve(commandLine, workingDirectory, File.Exists, Environment.ExpandEnvironmentVariables,
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), Environment.GetEnvironmentVariable("PATH"));

    /// <summary>Phân giải với hàm kiểm tra tồn tại file tiêm vào (để test không phụ thuộc máy).</summary>
    public static ResolvedCommand Resolve(
        string? commandLine,
        string? workingDirectory,
        Func<string, bool> fileExists,
        Func<string, string> expand,
        string windowsDirectory,
        string? pathVariable)
    {
        ArgumentNullException.ThrowIfNull(fileExists);
        ArgumentNullException.ThrowIfNull(expand);
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return new ResolvedCommand(null, string.Empty, null, false);
        }

        var s = NormalizePrefixes(expand(commandLine.Trim()), windowsDirectory);
        string candidate;
        string rest;

        if (s.StartsWith('"'))
        {
            var close = s.IndexOf('"', 1);
            candidate = close > 0 ? s[1..close] : s[1..];
            rest = close > 0 ? s[(close + 1)..].TrimStart() : string.Empty;
        }
        else
        {
            // Giống CreateProcess: thử tiền tố ngắn nhất trước (C:\Program.exe trước C:\Program Files\...).
            (candidate, rest) = SplitUnquoted(s, p => Locate(p, workingDirectory, fileExists, windowsDirectory, pathVariable) is not null);
        }

        var exe = Locate(candidate, workingDirectory, fileExists, windowsDirectory, pathVariable);
        var exists = exe is not null;
        exe ??= AppendExe(candidate);

        string? hosted = null;
        if (string.Equals(Path.GetFileName(exe), "rundll32.exe", StringComparison.OrdinalIgnoreCase) && rest.Length > 0)
        {
            // Bỏ qua cờ của rundll32 (vd. "/d acproxy.dll,Entry"): DLL là tham số đầu tiên không phải cờ.
            var args = Split("x " + rest);
            var dllArg = args.Skip(1).FirstOrDefault(a => a.Length > 0 && a[0] is not ('/' or '-'));
            if (dllArg is not null)
            {
                var dll = dllArg.Split(',')[0].Trim().Trim('"');
                if (dll.Length > 0)
                {
                    dll = NormalizePrefixes(expand(dll), windowsDirectory);
                    hosted = LocateModule(dll, workingDirectory, fileExists, windowsDirectory, pathVariable) ?? dll;
                }
            }
        }

        return new ResolvedCommand(exe, rest, hosted, exists);
    }

    private static (string Candidate, string Remainder) SplitUnquoted(string s, Func<string, bool> exists)
    {
        for (var i = 0; i < s.Length; i++)
        {
            if (!IsWs(s[i]))
            {
                continue;
            }

            var prefix = s[..i];
            if (exists(prefix))
            {
                return (prefix, s[(i + 1)..].TrimStart());
            }
        }

        if (exists(s))
        {
            return (s, string.Empty);
        }

        // Không tìm thấy file nào: lấy token đầu làm đường dẫn (file thiếu sẽ được báo).
        var ws = s.IndexOfAny([' ', '\t']);
        return ws < 0 ? (s, string.Empty) : (s[..ws], s[(ws + 1)..].TrimStart());
    }

    private static string? Locate(string candidate, string? workingDirectory, Func<string, bool> exists, string windowsDirectory, string? pathVariable)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return null;
        }

        var names = Path.HasExtension(candidate) ? new[] { candidate } : new[] { candidate, candidate + ".exe" };
        var hasDir = candidate.Contains('\\', StringComparison.Ordinal) || candidate.Contains('/', StringComparison.Ordinal);
        foreach (var name in names)
        {
            if (hasDir)
            {
                if (Path.IsPathFullyQualified(name))
                {
                    if (exists(name))
                    {
                        return name;
                    }
                }
                else if (workingDirectory is not null && exists(Path.Combine(workingDirectory, name)))
                {
                    return Path.GetFullPath(Path.Combine(workingDirectory, name));
                }

                continue;
            }

            foreach (var dir in SearchDirectories(workingDirectory, windowsDirectory, pathVariable))
            {
                var full = Path.Combine(dir, name);
                if (exists(full))
                {
                    return full;
                }
            }
        }

        return null;
    }

    private static string? LocateModule(string dll, string? workingDirectory, Func<string, bool> exists, string windowsDirectory, string? pathVariable)
    {
        if (Path.IsPathFullyQualified(dll))
        {
            return exists(dll) ? dll : null;
        }

        var names = Path.HasExtension(dll) ? new[] { dll } : new[] { dll + ".dll", dll };
        foreach (var name in names)
        {
            foreach (var dir in SearchDirectories(workingDirectory, windowsDirectory, pathVariable))
            {
                var full = Path.Combine(dir, name);
                if (exists(full))
                {
                    return full;
                }
            }
        }

        return null;
    }

    private static IEnumerable<string> SearchDirectories(string? workingDirectory, string windowsDirectory, string? pathVariable)
    {
        if (!string.IsNullOrWhiteSpace(workingDirectory))
        {
            yield return workingDirectory;
        }

        yield return Path.Combine(windowsDirectory, "System32");
        yield return windowsDirectory;
        foreach (var p in (pathVariable ?? string.Empty).Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (Path.IsPathFullyQualified(p))
            {
                yield return p;
            }
        }
    }

    private static string NormalizePrefixes(string s, string windowsDirectory)
    {
        if (s.StartsWith(@"\??\", StringComparison.Ordinal) || s.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            s = s[4..];
        }

        if (s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            s = Path.Combine(windowsDirectory, s[12..]);
        }
        else if (s.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || s.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase))
        {
            s = Path.Combine(windowsDirectory, s);
        }

        return s;
    }

    private static string AppendExe(string p) => Path.HasExtension(p) ? p : p + ".exe";

    private static bool IsWs(char c) => c is ' ' or '\t';
}
