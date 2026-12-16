using System.Runtime.InteropServices;
using System.Security.Principal;
using SentinelLite.Infrastructure.Windows.Native;

namespace SentinelLite.Infrastructure.Windows.Autoruns;

/// <summary>Ảnh chụp một tiến trình đọc qua Win32. Trường null kèm lý do khi không đủ quyền.</summary>
internal sealed record ProcessSnapshot(
    int ProcessId,
    int ParentProcessId,
    string Name,
    string? ImagePath,
    string? CommandLine,
    string? CommandLineUnavailableReason,
    DateTimeOffset? StartTime,
    long? StartTimeFileTime,
    string? Owner,
    int? SessionId,
    string? AccessNote);

internal static unsafe class ProcessReader
{
    public static List<(int Pid, int ParentPid, string Name)> EnumerateIds()
    {
        var list = new List<(int, int, string)>();
        var snap = Kernel32.CreateToolhelp32Snapshot(Kernel32.TH32CS_SNAPPROCESS, 0);
        if (snap == Kernel32.INVALID_HANDLE_VALUE || snap == 0)
        {
            throw new InvalidOperationException($"CreateToolhelp32Snapshot lỗi {Marshal.GetLastPInvokeError()}");
        }

        try
        {
            var e = new Kernel32.PROCESSENTRY32W { dwSize = (uint)sizeof(Kernel32.PROCESSENTRY32W) };
            if (!Kernel32.Process32FirstW(snap, &e))
            {
                return list;
            }

            do
            {
                list.Add(((int)e.th32ProcessID, (int)e.th32ParentProcessID, new string(e.szExeFile)));
            }
            while (Kernel32.Process32NextW(snap, &e));
        }
        finally
        {
            Kernel32.CloseHandle(snap);
        }

        return list;
    }

    public static ProcessSnapshot Read(int pid, int parentPid, string name)
    {
        uint? session = Kernel32.ProcessIdToSessionId((uint)pid, out var s) ? s : null;
        if (pid is 0 or 4)
        {
            return new ProcessSnapshot(pid, parentPid, name, null, null, "Tiến trình hệ thống đặc biệt (không có file thực thi)", null, null, @"NT AUTHORITY\SYSTEM", (int?)session, null);
        }

        var h = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (h == 0)
        {
            var err = Marshal.GetLastPInvokeError();
            var note = err == Kernel32.ERROR_ACCESS_DENIED ? "Không đủ quyền đọc" : $"Không mở được tiến trình (lỗi {err})";
            return new ProcessSnapshot(pid, parentPid, name, null, null, note, null, null, null, (int?)session, note);
        }

        try
        {
            var image = QueryImagePath(h);
            var (cmd, cmdReason) = QueryCommandLine(h);
            DateTimeOffset? start = null;
            long? startFt = null;
            if (Kernel32.GetProcessTimes(h, out var creation, out _, out _, out _) && creation > 0)
            {
                startFt = creation;
                start = DateTimeOffset.FromFileTime(creation).ToUniversalTime();
            }

            var owner = QueryOwner(h);
            return new ProcessSnapshot(pid, parentPid, name, image, cmd, cmdReason, start, startFt, owner, (int?)session,
                image is null ? "Không đọc được đường dẫn file" : null);
        }
        finally
        {
            Kernel32.CloseHandle(h);
        }
    }

    public static string? QueryImagePath(nint h)
    {
        var size = 32768u;
        var buf = new char[size];
        fixed (char* p = buf)
        {
            return Kernel32.QueryFullProcessImageNameW(h, 0, p, ref size) ? new string(p, 0, (int)size) : null;
        }
    }

    public static (string? CommandLine, string? Reason) QueryCommandLine(nint h)
    {
        var status = NtDll.NtQueryInformationProcess(h, NtDll.ProcessCommandLineInformation, null, 0, out var needed);
        if (needed == 0 || needed > 1 << 20)
        {
            return (null, ReasonFor(status));
        }

        var buffer = new byte[needed];
        fixed (byte* p = buffer)
        {
            status = NtDll.NtQueryInformationProcess(h, NtDll.ProcessCommandLineInformation, p, needed, out _);
            if (status < 0)
            {
                return (null, ReasonFor(status));
            }

            var us = (NtDll.UNICODE_STRING*)p;
            if (us->Buffer == null || us->Length == 0)
            {
                return (string.Empty, null);
            }

            return (new string(us->Buffer, 0, us->Length / 2), null);
        }
    }

    private static string ReasonFor(int status) => status switch
    {
        unchecked((int)0xC0000022) => "Không đủ quyền đọc command-line (tiến trình được bảo vệ hoặc của tài khoản khác)",
        unchecked((int)0xC0000005) => "Không đủ quyền đọc command-line",
        unchecked((int)0xC000010A) => "Tiến trình đang thoát",
        _ => $"Không đọc được command-line (NTSTATUS 0x{status:X8})",
    };

    public static string? QueryOwner(nint h)
    {
        if (!Advapi32.OpenProcessToken(h, Advapi32.TOKEN_QUERY, out var token))
        {
            return null;
        }

        try
        {
            Advapi32.GetTokenInformation(token, Advapi32.TokenUser, null, 0, out var len);
            if (len == 0 || len > 4096)
            {
                return null;
            }

            var buf = stackalloc byte[(int)len];
            if (!Advapi32.GetTokenInformation(token, Advapi32.TokenUser, buf, len, out _))
            {
                return null;
            }

            // TOKEN_USER { SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; } }
            var sidPtr = *(nint*)buf;
            var sid = new SecurityIdentifier(sidPtr);
            try
            {
                return sid.Translate(typeof(NTAccount)).Value;
            }
            catch (IdentityNotMappedException)
            {
                return sid.Value;
            }
        }
        finally
        {
            Kernel32.CloseHandle(token);
        }
    }

    /// <summary>PID có cửa sổ hiển thị (để phân biệt tiến trình chạy ngầm).</summary>
    public static HashSet<int> PidsWithVisibleWindows()
    {
        var set = new HashSet<int>();
        var gch = GCHandle.Alloc(set);
        try
        {
            if (User32.EnumWindows(&EnumCallback, GCHandle.ToIntPtr(gch)) == 0)
            {
                set.Clear(); // không liệt kê được cửa sổ: coi như không biết, không suy diễn
            }
        }
        finally
        {
            gch.Free();
        }

        return set;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvStdcall)])]
    private static int EnumCallback(nint hwnd, nint lParam)
    {
        // Chỉ cửa sổ hiển thị, không có owner (cửa sổ chính).
        if (User32.IsWindowVisible(hwnd) && User32.GetWindow(hwnd, 4 /* GW_OWNER */) == 0)
        {
            User32.GetWindowThreadProcessId(hwnd, out var pid);
            ((HashSet<int>)GCHandle.FromIntPtr(lParam).Target!).Add((int)pid);
        }

        return 1;
    }
}
