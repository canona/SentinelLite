using System.Text.RegularExpressions;
using SentinelLite.Core.Abstractions;

namespace SentinelLite.Infrastructure.Windows.Platform;

/// <summary>Tri thức bảo mật riêng Windows cho RiskEngine của Core.</summary>
public sealed partial class WindowsSecurityProfile : IPlatformSecurityProfile
{
    private readonly string _windir;
    private readonly string _system32;
    private readonly string _sysWow64;
    private readonly string _winSxs;
    private readonly string _windowsTemp;
    private readonly string[] _standardRoots;
    private readonly string _usersRoot;
    private readonly string? _public;
    private readonly string[] _extraTemps;

    private static readonly HashSet<string> MasqueradeNames = new(StringComparer.Ordinal)
    {
        "svchost", "lsass", "csrss", "smss", "winlogon", "explorer", "dllhost", "rundll32", "services", "wininit",
        "spoolsv", "taskhostw", "lsaiso", "conhost", "sihost", "dwm", "fontdrvhost", "ctfmon", "wuauclt", "searchindexer",
        "runtimebroker", "taskmgr", "regsvr32", "msiexec", "powershell", "cmd", "wmiprvse", "audiodg",
    };

    // Tiến trình lõi: kill gây sập/khởi động lại hệ thống. Chỉ áp khi file nằm đúng System32.
    private static readonly HashSet<string> CriticalNames = new(StringComparer.Ordinal)
    {
        "system", "idle", "registry", "secure system", "memory compression", "smss", "csrss", "wininit", "winlogon",
        "services", "lsass", "lsaiso", "svchost",
    };

    private static readonly HashSet<string> CriticalServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "RpcSs", "RpcEptMapper", "DcomLaunch", "LSM", "SamSs", "BrokerInfrastructure", "Power", "PlugPlay", "ProfSvc",
        "gpsvc", "EventLog", "CoreMessagingRegistrar", "SystemEventsBroker", "Schedule", "Winmgmt", "mpssvc", "BFE",
        "WinDefend", "CryptSvc", "TrustedInstaller", "UserManager", "StateRepository", "AppXSvc", "camsvc", "Dhcp", "Dnscache",
        "nsi", "Netman", "TokenBroker", "WdNisSvc", "SecurityHealthService", "wscsvc", "TimeBrokerSvc", "SENS", "Wcmsvc",
    };

    private static readonly HashSet<string> PrivilegedAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        "LocalSystem", "SYSTEM", @"NT AUTHORITY\SYSTEM", "S-1-5-18", @".\LocalSystem",
    };

    public WindowsSecurityProfile(WindowsPathEnvironment env)
    {
        ArgumentNullException.ThrowIfNull(env);
        _windir = Dir(env.WindowsDirectory);
        _system32 = _windir + @"SYSTEM32\";
        _sysWow64 = _windir + @"SYSWOW64\";
        _winSxs = _windir + @"WINSXS\";
        _windowsTemp = _windir + @"TEMP\";
        _standardRoots = new[] { env.ProgramFiles, env.ProgramFilesX86 }.OfType<string>().Select(Dir).Prepend(_windir).ToArray();
        _usersRoot = Dir(env.UsersRoot);
        _public = env.PublicDirectory is null ? null : Dir(env.PublicDirectory);
        _extraTemps = env.ExtraTempDirectories.Select(Dir).Distinct(StringComparer.Ordinal).ToArray();
    }

    public static WindowsSecurityProfile ForCurrentMachine() => new(WindowsPathEnvironment.FromCurrentMachine());

    public IReadOnlyCollection<string> SystemProcessNames => MasqueradeNames;

    public string NormalizePath(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var p = path.Trim().Trim('"');
        if (p.StartsWith(@"\\?\UNC\", StringComparison.Ordinal))
        {
            p = @"\\" + p[8..];
        }
        else if (p.StartsWith(@"\\?\", StringComparison.Ordinal) || p.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            p = p[4..];
        }

        try
        {
            p = Path.GetFullPath(p);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            // Giữ chuỗi gốc đã cắt nếu không chuẩn hóa được.
        }

        return p.ToUpperInvariant();
    }

    public bool IsUserWritableLocation(string path)
    {
        var p = SafeNormalize(path);
        if (p is null)
        {
            return false;
        }

        if (_extraTemps.Any(t => p.StartsWith(t, StringComparison.Ordinal)) || p.StartsWith(_windowsTemp, StringComparison.Ordinal))
        {
            return true;
        }

        if (_public is not null && p.StartsWith(_public, StringComparison.Ordinal))
        {
            return true;
        }

        if (!p.StartsWith(_usersRoot, StringComparison.Ordinal))
        {
            return false;
        }

        // C:\Users\<user>\(AppData\Roaming | AppData\Local\Temp | Downloads)\...
        var rest = p[_usersRoot.Length..];
        var slash = rest.IndexOf('\\', StringComparison.Ordinal);
        if (slash < 0)
        {
            return false;
        }

        var sub = rest[(slash + 1)..];
        return sub.StartsWith(@"APPDATA\ROAMING\", StringComparison.Ordinal) ||
               sub.StartsWith(@"APPDATA\LOCAL\TEMP\", StringComparison.Ordinal) ||
               sub.StartsWith(@"DOWNLOADS\", StringComparison.Ordinal);
    }

    public bool IsUserControlledLocation(string path)
    {
        var p = SafeNormalize(path);
        if (p is null)
        {
            return false;
        }

        return IsUserWritableLocation(path) || p.StartsWith(_usersRoot, StringComparison.Ordinal) || p.StartsWith(_windowsTemp, StringComparison.Ordinal);
    }

    public bool IsStandardSystemLocation(string path)
    {
        var p = SafeNormalize(path);
        return p is not null && !p.StartsWith(_windowsTemp, StringComparison.Ordinal) &&
               _standardRoots.Any(r => p.StartsWith(r, StringComparison.Ordinal));
    }

    public bool IsLegitimateSystemProcessLocation(string processName, string path)
    {
        var p = SafeNormalize(path);
        if (p is null)
        {
            return false;
        }

        var dir = (Path.GetDirectoryName(p) ?? string.Empty) + @"\";
        if (dir == _system32 || dir == _sysWow64 || p.StartsWith(_winSxs, StringComparison.Ordinal))
        {
            return true;
        }

        // explorer.exe chuẩn nằm ngay %windir%.
        return processName is "explorer" && dir == _windir;
    }

    public IReadOnlyList<string> MatchSuspiciousCommandLine(string commandLine)
    {
        var hits = new List<string>();
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return hits;
        }

        if (PowerShellEncoded().IsMatch(commandLine))
        {
            hits.Add("PowerShell chạy lệnh mã hóa base64 (-EncodedCommand)");
        }

        if (MshtaRemote().IsMatch(commandLine))
        {
            hits.Add("mshta tải/chạy script từ xa hoặc script nội tuyến");
        }

        if (CertutilUrlCache().IsMatch(commandLine))
        {
            hits.Add("certutil -urlcache (thường dùng để tải mã độc)");
        }

        var rundll = Rundll32Dll().Match(commandLine);
        if (rundll.Success)
        {
            var dll = rundll.Groups["dll"].Value.Trim().Trim('"');
            dll = Environment.ExpandEnvironmentVariables(dll);
            if (IsUserControlledLocation(dll))
            {
                hits.Add($"rundll32 nạp DLL từ thư mục người dùng ({dll})");
            }
        }

        return hits;
    }

    public bool IsPrivilegedAccount(string? account) => account is not null && PrivilegedAccounts.Contains(account.Trim());

    public bool IsCriticalProcess(string processName, string? path)
    {
        var name = processName.ToLowerInvariant();
        if (name is "system" or "idle" or "registry" or "secure system" or "memory compression")
        {
            return true;
        }

        return CriticalNames.Contains(name) && path is not null && IsLegitimateSystemProcessLocation(name, path);
    }

    public bool IsSystemProcess(string processName, string? path) =>
        path is not null && SafeNormalize(path) is { } p && p.StartsWith(_windir, StringComparison.Ordinal);

    public bool IsCriticalService(string serviceName) => CriticalServices.Contains(serviceName);

    /// <summary>PID 0 (System Idle) và 4 (System).</summary>
    public bool IsReservedProcessId(int processId) => processId is 0 or 4;

    private string? SafeNormalize(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        try
        {
            return NormalizePath(path);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static string Dir(string d) => d.TrimEnd('\\').ToUpperInvariant() + @"\";

    // powershell[.exe] ... -e/-ec/-enc/-encodedcommand <base64 ≥ 16 ký tự>
    [GeneratedRegex(@"\b(?:powershell|pwsh)(?:\.exe)?\b.*?\s[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+[""']?[A-Za-z0-9+/=]{8,}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline, matchTimeoutMilliseconds: 500)]
    private static partial Regex PowerShellEncoded();

    [GeneratedRegex(@"\bmshta(?:\.exe)?[""']?\s+[""']?(?:https?://|ftp://|javascript:|vbscript:|about:)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex MshtaRemote();

    [GeneratedRegex(@"\bcertutil(?:\.exe)?\b.*?[-/]urlcache\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline, matchTimeoutMilliseconds: 500)]
    private static partial Regex CertutilUrlCache();

    // rundll32[.exe] "<dll>",Entry  |  rundll32 <dll>,Entry
    [GeneratedRegex(@"\brundll32(?:\.exe)?[""']?\s+(?<dll>""[^""]+""|[^,\s]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Rundll32Dll();
}
