using System.Runtime.InteropServices;

namespace SentinelLite.Infrastructure.Windows.Hardening;

internal static partial class MachineInfo
{
    // NETSETUP_JOIN_STATUS: 3 = NetSetupDomainName
    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetGetJoinInformation(string? server, out nint nameBuffer, out int bufferType);

    [LibraryImport("netapi32.dll")]
    private static partial int NetApiBufferFree(nint buffer);

    /// <summary>Máy có gia nhập domain AD không (khi đó cấu hình có thể bị GPO domain quản lý).</summary>
    public static bool IsDomainJoined()
    {
        try
        {
            if (NetGetJoinInformation(null, out var buf, out var type) != 0)
            {
                return false;
            }

            _ = NetApiBufferFree(buf);
            return type == 3;
        }
        catch (DllNotFoundException)
        {
            return false;
        }
    }
}
