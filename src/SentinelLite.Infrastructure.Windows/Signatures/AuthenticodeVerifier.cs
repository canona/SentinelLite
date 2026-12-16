using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using static SentinelLite.Infrastructure.Windows.Native.WinTrust;

namespace SentinelLite.Infrastructure.Windows.Signatures;

/// <summary>
/// Kiểm tra chữ ký Authenticode 5 trạng thái: nhúng (WinVerifyTrust) → catalog (CryptCATAdmin, SHA256 rồi SHA1).
/// Lỗi API/không đọc được trả <see cref="SignatureStatus.Unknown"/>, KHÔNG BAO GIỜ trả Unsigned khi chưa chắc chắn.
/// Không truy cập mạng (không kiểm tra thu hồi, chỉ dùng cache URL) để không kết nối ra ngoài ngoài các feed cho phép.
/// </summary>
public sealed unsafe class AuthenticodeVerifier : ISignatureVerifier
{
    // HRESULT
    private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
    private const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);
    private const int TRUST_E_CERT_SIGNATURE = unchecked((int)0x80096004);
    private const int TRUST_E_NO_SIGNER_CERT = unchecked((int)0x80096002);
    private const int TRUST_E_EXPLICIT_DISTRUST = unchecked((int)0x800B0111);
    private const int CERT_E_REVOKED = unchecked((int)0x800B010C);
    private const int CERT_E_UNTRUSTEDROOT = unchecked((int)0x800B0109);
    private const int CERT_E_CHAINING = unchecked((int)0x800B010A);
    private const int CERT_E_EXPIRED = unchecked((int)0x800B0101);
    private const int CERT_E_UNTRUSTEDTESTROOT = unchecked((int)0x800B010D);
    private const int CERT_E_WRONG_USAGE = unchecked((int)0x800B0110);
    private const int CRYPT_E_SECURITY_SETTINGS = unchecked((int)0x80092026);

    private static readonly nint NoUiWindow = -1;

    public Task<SignatureInfo> VerifyAsync(string filePath, CancellationToken cancellationToken) =>
        Task.Run(() => Verify(filePath), cancellationToken);

    public static SignatureInfo Verify(string filePath)
    {
        SafeFileHandle handle;
        try
        {
            handle = File.OpenHandle(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }
        catch (UnauthorizedAccessException)
        {
            return SignatureInfo.Inaccessible("Không đủ quyền đọc");
        }
        catch (FileNotFoundException)
        {
            return SignatureInfo.Error("File không tồn tại");
        }
        catch (DirectoryNotFoundException)
        {
            return SignatureInfo.Error("File không tồn tại");
        }
        catch (IOException ex)
        {
            return SignatureInfo.Error("Không mở được file: " + ex.Message);
        }

        using (handle)
        {
            var embedded = VerifyEmbedded(filePath, handle);
            if (embedded.Status != SignatureStatus.Unsigned)
            {
                return embedded;
            }

            // Không có chữ ký nhúng → tra catalog. Chỉ kết luận Unsigned khi tra catalog THÀNH CÔNG mà không thấy.
            return VerifyCatalog(filePath, handle);
        }
    }

    private static SignatureInfo VerifyEmbedded(string filePath, SafeFileHandle handle)
    {
        fixed (char* pPath = filePath)
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)sizeof(WINTRUST_FILE_INFO),
                pcwszFilePath = pPath,
                hFile = handle.DangerousGetHandle(),
            };
            var data = NewData(WTD_CHOICE_FILE, &fileInfo);
            var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            var hr = WinVerifyTrust(NoUiWindow, &action, &data);
            try
            {
                return hr switch
                {
                    0 => Valid(SignatureStatus.ValidEmbedded, data.hWVTStateData, null),
                    TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN =>
                        new SignatureInfo(SignatureStatus.Unsigned, null, false, null),
                    _ => Classify(hr, data.hWVTStateData),
                };
            }
            finally
            {
                Close(&data, &action);
            }
        }
    }

    private static SignatureInfo VerifyCatalog(string filePath, SafeFileHandle handle)
    {
        string? lastError = null;
        var hash = stackalloc byte[128];
        foreach (var algorithm in new[] { "SHA256", "SHA1" })
        {
            var subsystem = DRIVER_ACTION_VERIFY;
            if (!CryptCATAdminAcquireContext2(out var catAdmin, &subsystem, algorithm, 0, 0))
            {
                lastError = $"CryptCATAdminAcquireContext2({algorithm}) lỗi {Marshal.GetLastPInvokeError()}";
                continue;
            }

            try
            {
                uint cbHash = 0;
                CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle.DangerousGetHandle(), ref cbHash, null, 0);
                if (cbHash == 0 || cbHash > 128)
                {
                    lastError = $"Không tính được hash catalog ({algorithm}), lỗi {Marshal.GetLastPInvokeError()}";
                    continue;
                }

                if (!CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle.DangerousGetHandle(), ref cbHash, hash, 0))
                {
                    lastError = $"Không tính được hash catalog ({algorithm}), lỗi {Marshal.GetLastPInvokeError()}";
                    continue;
                }

                var catInfo = CryptCATAdminEnumCatalogFromHash(catAdmin, hash, cbHash, 0, null);
                if (catInfo == 0)
                {
                    continue; // không có trong catalog với thuật toán này
                }

                try
                {
                    var info = new CATALOG_INFO { cbStruct = (uint)sizeof(CATALOG_INFO) };
                    if (!CryptCATCatalogInfoFromContext(catInfo, &info, 0))
                    {
                        lastError = $"CryptCATCatalogInfoFromContext lỗi {Marshal.GetLastPInvokeError()}";
                        continue;
                    }

                    var tag = Convert.ToHexString(new ReadOnlySpan<byte>(hash, (int)cbHash));
                    fixed (char* pPath = filePath)
                    fixed (char* pTag = tag)
                    {
                        var catalogInfo = new WINTRUST_CATALOG_INFO
                        {
                            cbStruct = (uint)sizeof(WINTRUST_CATALOG_INFO),
                            pcwszCatalogFilePath = info.wszCatalogFile,
                            pcwszMemberTag = pTag,
                            pcwszMemberFilePath = pPath,
                            hMemberFile = handle.DangerousGetHandle(),
                            pbCalculatedFileHash = hash,
                            cbCalculatedFileHash = cbHash,
                            hCatAdmin = catAdmin,
                        };
                        var data = NewData(WTD_CHOICE_CATALOG, &catalogInfo);
                        var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                        var hr = WinVerifyTrust(NoUiWindow, &action, &data);
                        try
                        {
                            var catalogName = Path.GetFileName(new string(info.wszCatalogFile));
                            return hr == 0
                                ? Valid(SignatureStatus.ValidCatalog, data.hWVTStateData, "catalog " + catalogName)
                                : Classify(hr, data.hWVTStateData);
                        }
                        finally
                        {
                            Close(&data, &action);
                        }
                    }
                }
                finally
                {
                    CryptCATAdminReleaseCatalogContext(catAdmin, catInfo, 0);
                }
            }
            finally
            {
                CryptCATAdminReleaseContext(catAdmin, 0);
            }
        }

        if (lastError is null && PackageCatalogPath(filePath) is { } packageCatalog)
        {
            // Ứng dụng MSIX/Store: file được ký qua catalog của chính gói (AppxMetadata\CodeIntegrity.cat).
            return VerifyPackageCatalog(filePath, handle, packageCatalog);
        }

        return lastError is null
            ? new SignatureInfo(SignatureStatus.Unsigned, null, false, "Không có chữ ký nhúng và không có trong catalog hệ thống")
            : SignatureInfo.Error(lastError);
    }

    /// <summary>
    /// File nằm trong <c>...\WindowsApps\&lt;gói&gt;\</c> → đường dẫn catalog của gói nếu tồn tại.
    /// Catalog đó chỉ được tin khi WinVerifyTrust xác minh được chữ ký của chính catalog.
    /// </summary>
    internal static string? PackageCatalogPath(string filePath)
    {
        const string marker = @"\WindowsApps\";
        var idx = filePath.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            return null;
        }

        var start = idx + marker.Length;
        var end = filePath.IndexOf('\\', start);
        if (end <= start)
        {
            return null;
        }

        var catalog = Path.Combine(filePath[..end], "AppxMetadata", "CodeIntegrity.cat");
        return File.Exists(catalog) ? catalog : null;
    }

    private static SignatureInfo VerifyPackageCatalog(string filePath, SafeFileHandle handle, string catalogPath)
    {
        const string unsignedDetail = "Không có chữ ký nhúng, không có trong catalog hệ thống lẫn catalog của gói MSIX";
        var hash = stackalloc byte[128];
        var subsystem = DRIVER_ACTION_VERIFY;
        if (!CryptCATAdminAcquireContext2(out var catAdmin, &subsystem, "SHA256", 0, 0))
        {
            return SignatureInfo.Error($"CryptCATAdminAcquireContext2(SHA256) lỗi {Marshal.GetLastPInvokeError()}");
        }

        try
        {
            uint cbHash = 128;
            if (!CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle.DangerousGetHandle(), ref cbHash, hash, 0) || cbHash == 0)
            {
                return SignatureInfo.Error($"Không tính được hash catalog gói, lỗi {Marshal.GetLastPInvokeError()}");
            }

            var tag = Convert.ToHexString(new ReadOnlySpan<byte>(hash, (int)cbHash));
            fixed (char* pCat = catalogPath)
            fixed (char* pPath = filePath)
            fixed (char* pTag = tag)
            {
                var catalogInfo = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)sizeof(WINTRUST_CATALOG_INFO),
                    pcwszCatalogFilePath = pCat,
                    pcwszMemberTag = pTag,
                    pcwszMemberFilePath = pPath,
                    hMemberFile = handle.DangerousGetHandle(),
                    pbCalculatedFileHash = hash,
                    cbCalculatedFileHash = cbHash,
                    hCatAdmin = catAdmin,
                };
                var data = NewData(WTD_CHOICE_CATALOG, &catalogInfo);
                var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                var hr = WinVerifyTrust(NoUiWindow, &action, &data);
                try
                {
                    return hr switch
                    {
                        0 => Valid(SignatureStatus.ValidCatalog, data.hWVTStateData, "catalog gói MSIX"),
                        TRUST_E_NOSIGNATURE => new SignatureInfo(SignatureStatus.Unsigned, null, false, unsignedDetail),
                        _ => Classify(hr, data.hWVTStateData),
                    };
                }
                finally
                {
                    Close(&data, &action);
                }
            }
        }
        finally
        {
            CryptCATAdminReleaseContext(catAdmin, 0);
        }
    }

    private static WINTRUST_DATA NewData(uint unionChoice, void* union) => new()
    {
        cbStruct = (uint)sizeof(WINTRUST_DATA),
        dwUIChoice = WTD_UI_NONE,
        fdwRevocationChecks = WTD_REVOKE_NONE,
        dwUnionChoice = unionChoice,
        pUnion = union,
        dwStateAction = WTD_STATEACTION_VERIFY,
        dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
    };

    private static void Close(WINTRUST_DATA* data, Guid* action)
    {
        data->dwStateAction = WTD_STATEACTION_CLOSE;
        _ = WinVerifyTrust(NoUiWindow, action, data);
    }

    private static SignatureInfo Valid(SignatureStatus status, nint stateData, string? detail)
    {
        var (subject, org) = ReadSigner(stateData);
        var isMicrosoft = string.Equals(org, "Microsoft Corporation", StringComparison.Ordinal);
        return new SignatureInfo(status, subject, isMicrosoft, detail);
    }

    private static SignatureInfo Classify(int hr, nint stateData)
    {
        var code = $"0x{hr:X8}";
        return hr switch
        {
            TRUST_E_BAD_DIGEST => Invalid(stateData, $"nội dung file không khớp chữ ký ({code})"),
            CERT_E_REVOKED => Invalid(stateData, $"chứng thư đã bị thu hồi ({code})"),
            TRUST_E_EXPLICIT_DISTRUST => Invalid(stateData, $"chứng thư bị đánh dấu không tin cậy ({code})"),
            CERT_E_UNTRUSTEDROOT or CERT_E_UNTRUSTEDTESTROOT => Invalid(stateData, $"chứng thư gốc không được tin cậy ({code})"),
            CERT_E_CHAINING => Invalid(stateData, $"không dựng được chuỗi chứng thư tin cậy ({code})"),
            CERT_E_EXPIRED => Invalid(stateData, $"chứng thư hết hạn và không có dấu thời gian ({code})"),
            TRUST_E_CERT_SIGNATURE or TRUST_E_NO_SIGNER_CERT or CERT_E_WRONG_USAGE => Invalid(stateData, $"chữ ký/chứng thư không hợp lệ ({code})"),
            CRYPT_E_SECURITY_SETTINGS => SignatureInfo.Error($"chính sách bảo mật chặn kiểm tra ({code})"),
            _ => SignatureInfo.Error($"WinVerifyTrust trả {code}"),
        };
    }

    private static SignatureInfo Invalid(nint stateData, string detail)
    {
        var (subject, _) = ReadSigner(stateData);
        return new SignatureInfo(SignatureStatus.Invalid, subject, false, detail);
    }

    /// <summary>Đọc subject + O= của chứng thư người ký từ state data của WinVerifyTrust.</summary>
    private static (string? Subject, string? Organization) ReadSigner(nint stateData)
    {
        if (stateData == 0)
        {
            return (null, null);
        }

        var provData = WTHelperProvDataFromStateData(stateData);
        if (provData == 0)
        {
            return (null, null);
        }

        var signer = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
        if (signer == 0)
        {
            return (null, null);
        }

        // CRYPT_PROVIDER_SGNR: cbStruct(4) FILETIME(8) csCertChain(4) pasCertChain(ptr, offset 16 trên x64)
        var chainCount = Marshal.ReadInt32(signer, 12);
        var chain = Marshal.ReadIntPtr(signer, 16);
        if (chainCount <= 0 || chain == 0)
        {
            return (null, null);
        }

        // CRYPT_PROVIDER_CERT: cbStruct(4) + padding → pCert ở offset 8
        var cert = Marshal.ReadIntPtr(chain, IntPtr.Size);
        if (cert == 0)
        {
            return (null, null);
        }

        return (GetName(cert, Native.Crypt32.CERT_NAME_RDN_TYPE), GetOrganization(cert));
    }

    private static string? GetName(nint cert, uint type)
    {
        var strType = Native.Crypt32.CERT_X500_NAME_STR | Native.Crypt32.CERT_NAME_STR_REVERSE_FLAG;
        var len = Native.Crypt32.CertGetNameString(cert, type, 0, &strType, null, 0);
        if (len <= 1)
        {
            return null;
        }

        var buf = stackalloc char[(int)len];
        var written = Native.Crypt32.CertGetNameString(cert, type, 0, &strType, buf, len);
        return written <= 1 ? null : new string(buf, 0, (int)written - 1);
    }

    private static string? GetOrganization(nint cert)
    {
        var oid = "2.5.4.10"u8; // szOID_ORGANIZATION_NAME
        Span<byte> z = stackalloc byte[oid.Length + 1];
        oid.CopyTo(z);
        z[^1] = 0;
        fixed (byte* pOid = z)
        {
            var len = Native.Crypt32.CertGetNameString(cert, Native.Crypt32.CERT_NAME_ATTR_TYPE, 0, pOid, null, 0);
            if (len <= 1)
            {
                return null;
            }

            var buf = stackalloc char[(int)len];
            var written = Native.Crypt32.CertGetNameString(cert, Native.Crypt32.CERT_NAME_ATTR_TYPE, 0, pOid, buf, len);
            return written <= 1 ? null : new string(buf, 0, (int)written - 1);
        }
    }
}
