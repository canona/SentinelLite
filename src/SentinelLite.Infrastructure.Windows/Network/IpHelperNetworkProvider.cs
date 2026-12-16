using System.Buffers.Binary;
using System.Net;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Infrastructure.Windows.Autoruns;
using SentinelLite.Infrastructure.Windows.Native;

namespace SentinelLite.Infrastructure.Windows.Network;

/// <summary>TCP/UDP IPv4 + IPv6 kèm PID qua GetExtendedTcpTable/GetExtendedUdpTable.</summary>
public sealed unsafe class IpHelperNetworkProvider : INetworkProvider
{
    public Task<IReadOnlyList<NetworkEndpoint>> GetEndpointsAsync(CancellationToken cancellationToken) => Task.Run(() =>
    {
        var names = new Dictionary<int, (string Name, string? Path)>();
        foreach (var (pid, _, name) in ProcessReader.EnumerateIds())
        {
            names[pid] = (name, null);
        }

        var list = new List<NetworkEndpoint>();
        list.AddRange(ReadTcp(IpHlpApi.AF_INET));
        list.AddRange(ReadTcp(IpHlpApi.AF_INET6));
        list.AddRange(ReadUdp(IpHlpApi.AF_INET));
        list.AddRange(ReadUdp(IpHlpApi.AF_INET6));
        cancellationToken.ThrowIfCancellationRequested();

        var paths = new Dictionary<int, string?>();
        return (IReadOnlyList<NetworkEndpoint>)list.Select(e =>
        {
            var name = names.TryGetValue(e.ProcessId, out var n) ? n.Name : null;
            if (!paths.TryGetValue(e.ProcessId, out var path))
            {
                path = QueryPath(e.ProcessId);
                paths[e.ProcessId] = path;
            }

            return e with { ProcessName = e.ProcessId == 4 ? "System" : name, ProcessPath = path };
        }).ToList();
    }, cancellationToken);

    private static string? QueryPath(int pid)
    {
        if (pid is 0 or 4)
        {
            return null;
        }

        var h = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (h == 0)
        {
            return null;
        }

        try
        {
            return ProcessReader.QueryImagePath(h);
        }
        finally
        {
            Kernel32.CloseHandle(h);
        }
    }

    private static byte[] Fetch(Func<nint, uint, (uint Err, uint Size)> call)
    {
        var (err, size) = call(0, 0);
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var buf = new byte[size + 1024];
            fixed (byte* p = buf)
            {
                (err, size) = call((nint)p, (uint)buf.Length);
            }

            if (err == 0)
            {
                return buf;
            }

            if (err != Kernel32.ERROR_INSUFFICIENT_BUFFER)
            {
                throw new InvalidOperationException($"IP Helper API lỗi {err}");
            }
        }

        throw new InvalidOperationException("IP Helper API: bảng thay đổi liên tục, không đọc được.");
    }

    internal static List<NetworkEndpoint> ReadTcp(int af)
    {
        var buf = Fetch((p, len) =>
        {
            var size = len;
            var err = IpHlpApi.GetExtendedTcpTable((void*)p, ref size, false, af, IpHlpApi.TCP_TABLE_OWNER_PID_ALL, 0);
            return (err, size);
        });
        var count = BinaryPrimitives.ReadUInt32LittleEndian(buf);
        var v6 = af == IpHlpApi.AF_INET6;
        var rowSize = v6 ? 56 : 24;
        var list = new List<NetworkEndpoint>((int)count);
        for (var i = 0; i < count; i++)
        {
            var r = buf.AsSpan(4 + (i * rowSize), rowSize);
            if (!v6)
            {
                // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid
                var state = BinaryPrimitives.ReadUInt32LittleEndian(r);
                var local = new IPAddress(r.Slice(4, 4)).ToString();
                var lport = Port(r.Slice(8, 4));
                var remote = new IPAddress(r.Slice(12, 4)).ToString();
                var rport = Port(r.Slice(16, 4));
                var pid = (int)BinaryPrimitives.ReadUInt32LittleEndian(r.Slice(20, 4));
                list.Add(Tcp(false, local, lport, remote, rport, state, pid));
            }
            else
            {
                // MIB_TCP6ROW_OWNER_PID: localAddr[16], scope, localPort, remoteAddr[16], scope, remotePort, state, pid
                var local = new IPAddress(r[..16].ToArray()).ToString();
                var lport = Port(r.Slice(20, 4));
                var remote = new IPAddress(r.Slice(24, 16).ToArray()).ToString();
                var rport = Port(r.Slice(44, 4));
                var state = BinaryPrimitives.ReadUInt32LittleEndian(r.Slice(48, 4));
                var pid = (int)BinaryPrimitives.ReadUInt32LittleEndian(r.Slice(52, 4));
                list.Add(Tcp(true, local, lport, remote, rport, state, pid));
            }
        }

        return list;
    }

    private static NetworkEndpoint Tcp(bool v6, string local, int lport, string remote, int rport, uint state, int pid)
    {
        var listening = state == 2;
        return new NetworkEndpoint(NetProtocol.Tcp, v6, local, lport, listening ? null : remote, listening ? null : rport, TcpState(state), pid, null, null);
    }

    private static List<NetworkEndpoint> ReadUdp(int af)
    {
        var buf = Fetch((p, len) =>
        {
            var size = len;
            var err = IpHlpApi.GetExtendedUdpTable((void*)p, ref size, false, af, IpHlpApi.UDP_TABLE_OWNER_PID, 0);
            return (err, size);
        });
        var count = BinaryPrimitives.ReadUInt32LittleEndian(buf);
        var v6 = af == IpHlpApi.AF_INET6;
        var rowSize = v6 ? 28 : 12;
        var list = new List<NetworkEndpoint>((int)count);
        for (var i = 0; i < count; i++)
        {
            var r = buf.AsSpan(4 + (i * rowSize), rowSize);
            string local;
            int lport, pid;
            if (!v6)
            {
                local = new IPAddress(r[..4]).ToString();
                lport = Port(r.Slice(4, 4));
                pid = (int)BinaryPrimitives.ReadUInt32LittleEndian(r.Slice(8, 4));
            }
            else
            {
                local = new IPAddress(r[..16].ToArray()).ToString();
                lport = Port(r.Slice(20, 4));
                pid = (int)BinaryPrimitives.ReadUInt32LittleEndian(r.Slice(24, 4));
            }

            list.Add(new NetworkEndpoint(NetProtocol.Udp, v6, local, lport, null, null, "LISTENING", pid, null, null));
        }

        return list;
    }

    // Cổng lưu ở 2 byte thấp theo thứ tự mạng (big-endian).
    private static int Port(ReadOnlySpan<byte> dword) => (dword[0] << 8) | dword[1];

    public static string TcpState(uint s) => s switch
    {
        1 => "CLOSED",
        2 => "LISTENING",
        3 => "SYN_SENT",
        4 => "SYN_RECEIVED",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT_1",
        7 => "FIN_WAIT_2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    };
}
