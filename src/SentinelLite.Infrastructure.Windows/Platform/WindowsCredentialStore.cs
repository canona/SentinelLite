using System.Runtime.InteropServices;
using SentinelLite.Core.Abstractions;

namespace SentinelLite.Infrastructure.Windows.Platform;

/// <summary>
/// Lưu secret (NVD API key) trong Windows Credential Manager (generic credential, phạm vi user, DPAPI bảo vệ).
/// Không ghi secret vào DB/log/file cấu hình. Tên đích: <c>SentinelLite/{name}</c>.
/// </summary>
public sealed unsafe partial class WindowsCredentialStore : ISecretStore
{
    public const string TargetPrefix = "SentinelLite/";
    private const uint CredTypeGeneric = 1;
    private const uint CredPersistLocalMachine = 2;
    private const int ErrorNotFound = 1168;
    private const int MaxBlobBytes = 2560; // CRED_MAX_CREDENTIAL_BLOB_SIZE = 5 * 512

    public string? Read(string name)
    {
        var target = Target(name);
        if (!CredRead(target, CredTypeGeneric, 0, out var ptr))
        {
            var err = Marshal.GetLastPInvokeError();
            if (err == ErrorNotFound)
            {
                return null;
            }

            throw new InvalidOperationException($"Không đọc được thông tin xác thực từ Credential Manager (lỗi {err}).");
        }

        try
        {
            var cred = (CREDENTIALW*)ptr;
            if (cred->CredentialBlob is null || cred->CredentialBlobSize == 0)
            {
                return null;
            }

            return new string((char*)cred->CredentialBlob, 0, (int)(cred->CredentialBlobSize / 2));
        }
        finally
        {
            CredFree(ptr);
        }
    }

    public void Write(string name, string secret)
    {
        ArgumentException.ThrowIfNullOrEmpty(secret);
        var target = Target(name);
        var bytes = secret.Length * 2;
        if (bytes > MaxBlobBytes)
        {
            throw new ArgumentException("Secret quá dài.", nameof(secret));
        }

        var blob = (byte*)NativeMemory.Alloc((nuint)bytes);
        try
        {
            fixed (char* s = secret)
            fixed (char* t = target)
            fixed (char* user = "SentinelLite")
            {
                Buffer.MemoryCopy(s, blob, bytes, bytes);
                var cred = new CREDENTIALW
                {
                    Type = CredTypeGeneric,
                    TargetName = t,
                    CredentialBlobSize = (uint)bytes,
                    CredentialBlob = blob,
                    Persist = CredPersistLocalMachine,
                    UserName = user,
                };
                if (!CredWrite(&cred, 0))
                {
                    throw new InvalidOperationException($"Không lưu được vào Credential Manager (lỗi {Marshal.GetLastPInvokeError()}).");
                }
            }
        }
        finally
        {
            NativeMemory.Clear(blob, (nuint)bytes);
            NativeMemory.Free(blob);
        }
    }

    public bool Delete(string name)
    {
        if (CredDelete(Target(name), CredTypeGeneric, 0))
        {
            return true;
        }

        var err = Marshal.GetLastPInvokeError();
        return err == ErrorNotFound ? false : throw new InvalidOperationException($"Không xóa được khỏi Credential Manager (lỗi {err}).");
    }

    private static string Target(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (name.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')))
        {
            throw new ArgumentException("Tên secret chỉ gồm chữ, số, '-', '_', '.'.", nameof(name));
        }

        return TargetPrefix + name;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CREDENTIALW
    {
        public uint Flags;
        public uint Type;
        public char* TargetName;
        public char* Comment;
        public uint LastWrittenLow;
        public uint LastWrittenHigh;
        public uint CredentialBlobSize;
        public byte* CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public nint Attributes;
        public char* TargetAlias;
        public char* UserName;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "CredReadW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredRead(string target, uint type, uint flags, out nint credential);

    [LibraryImport("advapi32.dll", EntryPoint = "CredWriteW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredWrite(CREDENTIALW* credential, uint flags);

    [LibraryImport("advapi32.dll", EntryPoint = "CredDeleteW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredDelete(string target, uint type, uint flags);

    [LibraryImport("advapi32.dll")]
    private static partial void CredFree(nint buffer);
}
