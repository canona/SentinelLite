using System.Runtime.InteropServices;

namespace SentinelLite.Infrastructure.Windows.Autoruns;

/// <summary>Tiện ích late-binding COM (IDispatch) qua dynamic, không cần COM Interop assembly.</summary>
internal static class ComDispatch
{
    public static dynamic Create(string progId)
    {
        var type = Type.GetTypeFromProgID(progId, throwOnError: false)
                   ?? throw new InvalidOperationException($"Không tìm thấy COM ProgID {progId}.");
        return Activator.CreateInstance(type) ?? throw new InvalidOperationException($"Không tạo được {progId}.");
    }

    public static void Release(object? o)
    {
        if (o is not null && Marshal.IsComObject(o))
        {
            Marshal.FinalReleaseComObject(o);
        }
    }

    public static bool IsAccessDenied(COMException ex) => ex.HResult == unchecked((int)0x80070005);
}
