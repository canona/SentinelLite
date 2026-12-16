using System.Net;
using System.Net.Sockets;
using SentinelLite.Core.Model;

namespace SentinelLite.Core.Network;

public sealed record NetworkFlag(string Code, string Description, RiskLevel Level);

public sealed record NetworkAssessment(NetworkEndpoint Endpoint, Finding? Process, IReadOnlyList<NetworkFlag> Flags, bool IsOutbound, bool RemoteIsPublic);

/// <summary>Gắn cờ kết nối mạng dựa trên kết quả chấm điểm tiến trình (Module 1). Không tự chặn IP.</summary>
public static class NetworkRiskEvaluator
{
    public static IReadOnlyList<NetworkAssessment> Evaluate(
        IEnumerable<NetworkEndpoint> endpoints,
        IReadOnlyDictionary<int, Finding> processFindings,
        Func<int, bool> isReservedProcessId)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(isReservedProcessId);
        ArgumentNullException.ThrowIfNull(processFindings);
        var list = new List<NetworkAssessment>();
        foreach (var ep in endpoints)
        {
            processFindings.TryGetValue(ep.ProcessId, out var finding);
            var flags = new List<NetworkFlag>();
            var established = string.Equals(ep.State, "ESTABLISHED", StringComparison.OrdinalIgnoreCase);
            var listening = string.Equals(ep.State, "LISTENING", StringComparison.OrdinalIgnoreCase) ||
                            (ep.Protocol == NetProtocol.Udp && ep.RemoteAddress is null);
            var remotePublic = ep.RemoteAddress is not null && IpClassifier.IsPublic(ep.RemoteAddress);

            if (established && remotePublic && finding is not null && !finding.IsWhitelisted &&
                (finding.Signature.Status is SignatureStatus.Unsigned or SignatureStatus.Invalid || finding.Risk.Level >= RiskLevel.High))
            {
                flags.Add(new("NET_RISKY_OUTBOUND",
                    $"Tiến trình {(finding.Signature.Status is SignatureStatus.Unsigned ? "chưa ký số" : finding.Risk.Level >= RiskLevel.High ? "rủi ro cao" : "chữ ký không hợp lệ")} đang kết nối ra IP công cộng {ep.RemoteAddress}:{ep.RemotePort}.",
                    RiskLevel.High));
            }

            if (listening && !isReservedProcessId(ep.ProcessId) && (finding is null || IsUnknownOrigin(finding)))
            {
                flags.Add(new("NET_UNKNOWN_LISTENER",
                    finding is null
                        ? $"Cổng {ep.LocalPort} đang mở bởi tiến trình không xác định được (PID {ep.ProcessId})."
                        : $"Cổng {ep.LocalPort} đang mở bởi tiến trình không rõ nguồn gốc ({finding.Signature.Status}).",
                    RiskLevel.Medium));
            }

            list.Add(new NetworkAssessment(ep, finding, flags, established && ep.RemoteAddress is not null && !IpClassifier.IsLoopback(ep.RemoteAddress), remotePublic));
        }

        return list;
    }

    private static bool IsUnknownOrigin(Finding f) =>
        !f.IsWhitelisted &&
        (f.Signature.Status is SignatureStatus.Unsigned or SignatureStatus.Invalid ||
         (f.Signature.Status is SignatureStatus.Unknown && !f.Signature.NotAccessible));
}

/// <summary>Phân loại địa chỉ IP (IPv4 + IPv6) – thuần .NET, trung lập nền tảng.</summary>
public static class IpClassifier
{
    public static bool IsLoopback(string address) => IPAddress.TryParse(address, out var ip) && IPAddress.IsLoopback(Unmap(ip));

    public static bool IsPublic(string address)
    {
        if (!IPAddress.TryParse(address, out var ip))
        {
            return false;
        }

        ip = Unmap(ip);
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return !(b[0] == 0 || b[0] == 10 || b[0] == 127 ||
                     (b[0] == 100 && b[1] >= 64 && b[1] <= 127) ||   // CGNAT 100.64/10
                     (b[0] == 169 && b[1] == 254) ||
                     (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                     (b[0] == 192 && b[1] == 168) ||
                     (b[0] == 192 && b[1] == 0 && b[2] == 0) ||     // 192.0.0/24
                     (b[0] == 198 && (b[1] == 18 || b[1] == 19)) || // benchmarking
                     b[0] >= 224);                                   // multicast + reserved + broadcast
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.IPv6Loopback) || ip.IsIPv6LinkLocal ||
                ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal)
            {
                return false;
            }

            var b = ip.GetAddressBytes();
            return !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8); // 2001:db8::/32 documentation
        }

        return false;
    }

    private static IPAddress Unmap(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
}
