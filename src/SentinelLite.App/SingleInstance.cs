using System.Diagnostics;
using System.Runtime.InteropServices;

namespace SentinelLite.App;

/// <summary>Mở lần hai: đưa cửa sổ của phiên đang chạy lên trước rồi thoát.</summary>
internal static partial class SingleInstance
{
    public static void ActivateExistingWindow()
    {
        using var current = Process.GetCurrentProcess();
        foreach (var p in Process.GetProcessesByName(current.ProcessName))
        {
            using (p)
            {
                if (p.Id == current.Id || p.SessionId != current.SessionId)
                {
                    continue;
                }

                var hwnd = p.MainWindowHandle;
                if (hwnd == IntPtr.Zero)
                {
                    continue;
                }

                if (IsIconic(hwnd))
                {
                    ShowWindow(hwnd, SwRestore);
                }

                SetForegroundWindow(hwnd);
                return;
            }
        }
    }

    private const int SwRestore = 9;

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(IntPtr hWnd);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsIconic(IntPtr hWnd);
}
