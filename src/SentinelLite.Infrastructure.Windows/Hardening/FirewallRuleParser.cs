using System.Net;

namespace SentinelLite.Infrastructure.Windows.Hardening;

/// <summary>Một rule Windows Firewall đọc từ registry (định dạng "v2.xx|Action=Allow|Active=TRUE|Dir=In|...").</summary>
public sealed record FirewallRule(string Id, IReadOnlyDictionary<string, IReadOnlyList<string>> Fields)
{
    public string? Get(string key) => Fields.TryGetValue(key, out var v) && v.Count > 0 ? v[0] : null;

    public IReadOnlyList<string> GetAll(string key) => Fields.TryGetValue(key, out var v) ? v : [];

    public bool IsActive => string.Equals(Get("Active"), "TRUE", StringComparison.OrdinalIgnoreCase);

    public bool IsInbound => string.Equals(Get("Dir"), "In", StringComparison.OrdinalIgnoreCase);

    public bool IsAllow => string.Equals(Get("Action"), "Allow", StringComparison.OrdinalIgnoreCase);

    public bool IsBlock => string.Equals(Get("Action"), "Block", StringComparison.OrdinalIgnoreCase);

    public string Name => Get("Name") ?? Id;
}

public enum RdpExposure
{
    /// <summary>Không có rule cho phép vào cổng RDP.</summary>
    NotAllowed = 0,
    /// <summary>Chỉ cho phép từ mạng nội bộ (LocalSubnet / dải riêng).</summary>
    LanOnly = 1,
    /// <summary>Có rule cho phép từ mọi địa chỉ/địa chỉ công cộng (và không bị rule chặn của SentinelLite che).</summary>
    External = 2,
    /// <summary>Có rule cho phép từ ngoài nhưng đã bị rule chặn mạng ngoài của SentinelLite vô hiệu.</summary>
    ExternalBlockedBySentinel = 3,
}

public static class FirewallRuleParser
{
    public const string SentinelRdpBlockRuleName = "SentinelLite-BlockRDP-External";

    public static FirewallRule Parse(string id, string raw)
    {
        var fields = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in (raw ?? string.Empty).Split('|', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0)
            {
                continue; // "v2.31" (phiên bản)
            }

            var key = part[..eq];
            var value = part[(eq + 1)..];
            if (!fields.TryGetValue(key, out var list))
            {
                fields[key] = list = [];
            }

            list.Add(value);
        }

        return new FirewallRule(id, fields.ToDictionary(kv => kv.Key, kv => (IReadOnlyList<string>)kv.Value, StringComparer.OrdinalIgnoreCase));
    }

    /// <summary>Rule có áp lên lưu lượng TCP vào cổng <paramref name="port"/> không.</summary>
    public static bool AppliesToTcpPort(FirewallRule rule, int port)
    {
        ArgumentNullException.ThrowIfNull(rule);
        if (!rule.IsActive || !rule.IsInbound)
        {
            return false;
        }

        var proto = rule.Get("Protocol");
        if (proto is not null && proto != "6")
        {
            return false;
        }

        var lports = rule.GetAll("LPort");
        if (lports.Count == 0)
        {
            // Không giới hạn cổng: chỉ tính khi gắn với dịch vụ Remote Desktop.
            return string.Equals(rule.Get("Svc"), "termservice", StringComparison.OrdinalIgnoreCase);
        }

        return lports.Any(p => PortMatches(p, port));
    }

    private static bool PortMatches(string spec, int port)
    {
        foreach (var token in spec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var dash = token.IndexOf('-', StringComparison.Ordinal);
            if (dash > 0 && int.TryParse(token[..dash], out var a) && int.TryParse(token[(dash + 1)..], out var b))
            {
                if (port >= a && port <= b)
                {
                    return true;
                }
            }
            else if (int.TryParse(token, out var p) && p == port)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Rule chỉ cho phép từ mạng nội bộ? (RA4/RA6 toàn LocalSubnet hoặc dải riêng.)</summary>
    public static bool IsLanOnly(FirewallRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var addrs = rule.GetAll("RA4").Concat(rule.GetAll("RA6")).SelectMany(a => a.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToList();
        if (addrs.Count == 0)
        {
            return false; // không giới hạn = mọi địa chỉ
        }

        return addrs.All(IsPrivateSpec);
    }

    private static bool IsPrivateSpec(string a)
    {
        if (a.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase) || a.Equals("LocalSubnet4", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("LocalSubnet6", StringComparison.OrdinalIgnoreCase) || a.Equals("Intranet", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (a.Equals("*", StringComparison.Ordinal) || a.Equals("Any", StringComparison.OrdinalIgnoreCase) || a.Equals("Internet", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Dải "a-b", subnet "ip/len" hoặc ip đơn: riêng tư khi cả hai đầu đều không công cộng.
        var parts = a.Split('-', 2);
        foreach (var raw in parts)
        {
            var ip = raw.Split('/')[0];
            if (!IPAddress.TryParse(ip, out _) || Core.Network.IpClassifier.IsPublic(ip))
            {
                return false;
            }
        }

        if (a.Contains('/', StringComparison.Ordinal))
        {
            var slash = a.Split('/');
            // Subnet quá rộng (vd 0.0.0.0/0, 10.0.0.0/1) có thể bao địa chỉ công cộng.
            if (int.TryParse(slash[1], out var len) && ((IPAddress.TryParse(slash[0], out var b) && b.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && len < 8) || len < 7))
            {
                return false;
            }
        }

        return true;
    }

    public static (RdpExposure Exposure, IReadOnlyList<string> Evidence) EvaluateRdp(IEnumerable<FirewallRule> rules, int port)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var applicable = rules.Where(r => AppliesToTcpPort(r, port)).ToList();
        var evidence = new List<string>();
        var external = applicable.Where(r => r.IsAllow && !IsLanOnly(r)).ToList();
        var lan = applicable.Where(r => r.IsAllow && IsLanOnly(r)).ToList();
        var sentinelBlock = applicable.Any(r => r.IsBlock && string.Equals(r.Name, SentinelRdpBlockRuleName, StringComparison.Ordinal));

        foreach (var r in external)
        {
            evidence.Add($"Cho phép từ mọi địa chỉ: \"{r.Name}\"");
        }

        foreach (var r in lan)
        {
            evidence.Add($"Cho phép chỉ trong mạng nội bộ: \"{r.Name}\"");
        }

        if (sentinelBlock)
        {
            evidence.Add($"Rule chặn mạng ngoài \"{SentinelRdpBlockRuleName}\" đang bật");
        }

        if (external.Count > 0)
        {
            return (sentinelBlock ? RdpExposure.ExternalBlockedBySentinel : RdpExposure.External, evidence);
        }

        return (lan.Count > 0 ? RdpExposure.LanOnly : RdpExposure.NotAllowed, evidence);
    }
}
