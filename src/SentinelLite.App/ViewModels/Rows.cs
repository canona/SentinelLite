using System.Globalization;
using System.Windows.Media;
using SentinelLite.App.Ui;
using SentinelLite.Core.Model;
using SentinelLite.Core.Network;
using SentinelLite.Core.Patching;
using SentinelLite.Core.Vulnerabilities;

namespace SentinelLite.App.ViewModels;

public enum ProcessFilter
{
    All = 0,
    Background = 1,
    Unverified = 2,
    HighRisk = 3,
    Whitelisted = 4,
}

/// <summary>Một dòng của bảng tiến trình/dịch vụ/khởi động. Tiến trình nhiều phiên bản (cùng file) gộp một dòng.</summary>
public sealed class ProcessRow
{
    public ProcessRow(string key, IReadOnlyList<Finding> instances)
    {
        ArgumentNullException.ThrowIfNull(instances);
        Key = key;
        Instances = instances;
        Primary = instances.OrderByDescending(f => f.Risk.Score).ThenBy(f => f.Item.ProcessId ?? int.MaxValue).First();
    }

    public string Key { get; }
    public Finding Primary { get; }
    public IReadOnlyList<Finding> Instances { get; }
    public AutorunItem Item => Primary.Item;

    public string Name => Item.Kind == AutorunKind.Process ? Item.Name : Item.DisplayName ?? Item.Name;
    public string KindText => Display.Kind(Item.Kind);
    public string Path => Item.EffectiveBinaryPath ?? "(không xác định)";
    public string SignatureText => Display.Signature(Primary.Signature);
    public int Score => Primary.Risk.Score;
    public RiskLevel Level => Primary.Risk.Level;
    public string RiskText => $"{Display.Risk(Level)} ({Score.ToString(CultureInfo.InvariantCulture)})";
    public Brush RiskBrush => Palette.ForRisk(Level);
    public bool IsBackground => Instances.Any(f => f.Item.IsBackground);
    public bool IsWhitelisted => Primary.IsWhitelisted;
    public bool IsUnverified => !Primary.Signature.IsValid && !Primary.Signature.NotAccessible;
    public bool IsHighRisk => Level >= RiskLevel.High;
    public IEnumerable<int> ProcessIds => Instances.Where(f => f.Item.ProcessId is not null).Select(f => f.Item.ProcessId!.Value);

    public string PidText
    {
        get
        {
            var pids = ProcessIds.OrderBy(p => p).ToList();
            return pids.Count switch
            {
                0 => "—",
                1 => pids[0].ToString(CultureInfo.InvariantCulture),
                <= 3 => string.Join(", ", pids.Select(p => p.ToString(CultureInfo.InvariantCulture))),
                _ => $"{string.Join(", ", pids.Take(2).Select(p => p.ToString(CultureInfo.InvariantCulture)))} (+{(pids.Count - 2).ToString(CultureInfo.InvariantCulture)})",
            };
        }
    }

    public bool Matches(ProcessFilter filter) => filter switch
    {
        ProcessFilter.Background => IsBackground,
        ProcessFilter.Unverified => IsUnverified,
        ProcessFilter.HighRisk => IsHighRisk,
        ProcessFilter.Whitelisted => IsWhitelisted,
        _ => true,
    };

    public bool MatchesSearch(string? search)
    {
        if (string.IsNullOrWhiteSpace(search))
        {
            return true;
        }

        var q = search.Trim();
        if (int.TryParse(q, NumberStyles.None, CultureInfo.InvariantCulture, out var pid) && ProcessIds.Contains(pid))
        {
            return true;
        }

        return Contains(Item.Name, q) || Contains(Item.DisplayName, q) || Contains(Item.EffectiveBinaryPath, q) ||
               Contains(Primary.Signature.SignerSubject, q) || Contains(Item.Mechanism, q);
    }

    internal static bool Contains(string? haystack, string needle) =>
        haystack is not null && haystack.Contains(needle, StringComparison.CurrentCultureIgnoreCase);

    /// <summary>Gộp tiến trình cùng file thực thi; dịch vụ/tác vụ/khởi động giữ từng dòng riêng.</summary>
    public static IReadOnlyList<ProcessRow> Build(IEnumerable<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);
        var rows = new List<ProcessRow>();
        var index = 0;
        foreach (var g in findings.GroupBy(f => f.Item.Kind == AutorunKind.Process
                     ? "P|" + (f.Item.EffectiveBinaryPath ?? f.Item.Name).ToUpperInvariant()
                     : $"O|{index++.ToString(CultureInfo.InvariantCulture)}"))
        {
            rows.Add(new ProcessRow(g.Key, g.ToList()));
        }

        return rows.OrderByDescending(r => r.Score).ThenBy(r => r.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
    }
}

public enum NetworkProtocolFilter
{
    All = 0,
    Tcp = 1,
    Udp = 2,
}

public enum NetworkStateFilter
{
    All = 0,
    Listening = 1,
    Established = 2,
}

public sealed class NetworkRow(NetworkAssessment a)
{
    public NetworkAssessment Assessment { get; } = a;
    public NetworkEndpoint Endpoint => Assessment.Endpoint;
    public string ProtocolText => Endpoint.Protocol == NetProtocol.Tcp ? (Endpoint.IsIPv6 ? "TCPv6" : "TCP") : (Endpoint.IsIPv6 ? "UDPv6" : "UDP");
    public string Local => Display.Endpoint(Endpoint.LocalAddress, Endpoint.LocalPort, Endpoint.IsIPv6);
    public string Remote => Endpoint.RemoteAddress is null ? "*" : Display.Endpoint(Endpoint.RemoteAddress, Endpoint.RemotePort, Endpoint.IsIPv6);
    public string State => Endpoint.State ?? string.Empty;
    public string ProcessText => $"{Endpoint.ProcessName ?? "?"} ({Endpoint.ProcessId.ToString(CultureInfo.InvariantCulture)})";
    public string FlagsText => Assessment.Flags.Count == 0 ? string.Empty : string.Join("; ", Assessment.Flags.Select(f => f.Description));
    public RiskLevel Level => Assessment.Flags.Count == 0 ? RiskLevel.Safe : Assessment.Flags.Max(f => f.Level);
    public Brush LevelBrush => Assessment.Flags.Count == 0 ? Palette.Muted : Palette.ForRisk(Level);
    public bool IsListening => string.Equals(Endpoint.State, "LISTENING", StringComparison.OrdinalIgnoreCase);
    public bool IsEstablished => string.Equals(Endpoint.State, "ESTABLISHED", StringComparison.OrdinalIgnoreCase);

    /// <summary>Windows chỉ đóng được kết nối TCP IPv4 đang ESTABLISHED (SetTcpEntry). UDP không có nút đóng.</summary>
    public bool CanClose => Endpoint.Protocol == NetProtocol.Tcp && !Endpoint.IsIPv6 && IsEstablished && Endpoint.RemoteAddress is not null;

    public bool Matches(NetworkProtocolFilter protocol, NetworkStateFilter state, bool outboundOnly, string? search)
    {
        if (protocol == NetworkProtocolFilter.Tcp && Endpoint.Protocol != NetProtocol.Tcp ||
            protocol == NetworkProtocolFilter.Udp && Endpoint.Protocol != NetProtocol.Udp ||
            state == NetworkStateFilter.Listening && !IsListening ||
            state == NetworkStateFilter.Established && !IsEstablished ||
            outboundOnly && !Assessment.IsOutbound)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(search))
        {
            return true;
        }

        var q = search.Trim();
        if (int.TryParse(q, NumberStyles.None, CultureInfo.InvariantCulture, out var n))
        {
            return Endpoint.LocalPort == n || Endpoint.RemotePort == n || Endpoint.ProcessId == n;
        }

        return ProcessRow.Contains(Endpoint.ProcessName, q) || ProcessRow.Contains(Endpoint.ProcessPath, q) ||
               ProcessRow.Contains(Endpoint.LocalAddress, q) || ProcessRow.Contains(Endpoint.RemoteAddress, q);
    }

    public static int CountOpenPorts(IEnumerable<NetworkAssessment> network) =>
        network.Select(n => new NetworkRow(n))
            .Where(r => r.IsListening && !IpClassifier.IsLoopback(r.Endpoint.LocalAddress))
            .Select(r => (r.Endpoint.Protocol, r.Endpoint.LocalPort))
            .Distinct()
            .Count();
}

/// <summary>Một CVE kèm sản phẩm trên máy và khả năng vá.</summary>
public sealed class CveRow(CveMatch cve, SoftwareMatch? match, string productName, string? packageId)
{
    public CveMatch Cve { get; } = cve;
    public SoftwareMatch? Match { get; } = match;
    public string ProductName { get; } = productName;
    public string? PackageId { get; } = packageId;
    public string CveId => Cve.CveId;
    public string InstalledVersion => Cve.InstalledVersion;
    public string CvssText => Display.Cvss(Cve.CvssScore, Cve.CvssSeverity);
    public Brush CvssBrush => Palette.ForCvss(Cve.CvssScore);
    public bool IsKev => Cve.InCisaKev;
    public string FixedText => Cve.FixedVersionHint ?? "—";
    public string ConfidenceText => Display.Confidence(Cve.Confidence);
    public bool IsConfirmed => Cve.Confidence == MatchConfidence.Confirmed;

    /// <summary>"Vá ngay" chỉ khi Confirmed + có Package ID đã kiểm chứng.</summary>
    public bool CanPatch => IsConfirmed && Match is not null && PackageId is not null;

    public string? OfficialUrl => Match?.Product.VerifiedOfficialUrl is { } u && Uri.TryCreate(u, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps ? u : null;
    public bool ShowOfficialPage => !CanPatch && OfficialUrl is not null;
    public bool IsUrgent => IsConfirmed && (IsKev || Cve.CvssScore >= 7.0);
    public string NvdUrl => "https://nvd.nist.gov/vuln/detail/" + Uri.EscapeDataString(CveId);

    public static SoftwareMatch? FindMatch(CveMatch cve, IEnumerable<SoftwareMatch> matches)
    {
        ArgumentNullException.ThrowIfNull(cve);
        var same = matches.Where(m => m.Product.Id == cve.ProductId).ToList();
        return same.FirstOrDefault(m => m.Software.DisplayVersion == cve.InstalledVersion) ?? same.FirstOrDefault();
    }

    /// <summary>"Vá tất cả khẩn cấp": Confirmed và (KEV hoặc CVSS ≥ 7) và vá được; mỗi phần mềm một lần.</summary>
    public static IReadOnlyList<SoftwareMatch> UrgentTargets(IEnumerable<CveRow> rows) =>
        rows.Where(r => r.IsUrgent && r.CanPatch)
            .Select(r => r.Match!)
            .DistinctBy(m => (m.Product.Id, m.Software.DisplayName, m.Software.DisplayVersion))
            .ToList();
}

public sealed class OsUpdateRow(OsUpdate update)
{
    public OsUpdate Update { get; } = update;
    public bool IsSelected { get; set; } = update.IsSecurity;
    public string Title => Update.Title;
    public string Kb => Update.KbArticleIds.Count == 0 ? "—" : string.Join(", ", Update.KbArticleIds.Select(k => "KB" + k));
    public string Kind => Update.IsSecurity ? $"Bảo mật{(Update.Severity is null ? string.Empty : " – " + Update.Severity)}" : "Khác";
    public string Size => Update.MaxDownloadBytes is { } b && b > 0 ? Display.Bytes(b) : "—";
}
