using SentinelLite.Core.Model;
using SentinelLite.Infrastructure.Windows.Signatures;

namespace SentinelLite.Tests.Windows;

/// <summary>
/// Kiểm tra chữ ký trên file thật (chỉ ĐỌC, không thay đổi hệ thống): file hệ thống ký bằng catalog,
/// file ký nhúng, file unsigned tự tạo, bản sao bị sửa 1 byte, file không tồn tại.
/// </summary>
public sealed class AuthenticodeVerifierTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "SentinelLiteSigTests", Guid.NewGuid().ToString("N"));

    public AuthenticodeVerifierTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, true);
        }
        catch (IOException)
        {
        }
    }

    private static string System32(string f) => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), f);

    private static string DotnetHost =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");

    [Fact]
    public void Catalog_signed_system_file_is_ValidCatalog_and_Microsoft()
    {
        var r = AuthenticodeVerifier.Verify(System32("cmd.exe"));
        Assert.Equal(SignatureStatus.ValidCatalog, r.Status);
        Assert.True(r.IsOsVendorSigner, r.SignerSubject);
        Assert.Contains("Microsoft", r.SignerSubject ?? string.Empty, StringComparison.Ordinal);
    }

    [Fact]
    public void Embedded_signed_file_is_ValidEmbedded()
    {
        Assert.SkipUnless(File.Exists(DotnetHost), "Không có dotnet.exe tại Program Files.");
        var r = AuthenticodeVerifier.Verify(DotnetHost);
        Assert.Equal(SignatureStatus.ValidEmbedded, r.Status);
        Assert.True(r.IsOsVendorSigner, r.SignerSubject);
    }

    [Fact]
    public void Self_built_unsigned_file_is_Unsigned()
    {
        // Assembly build cục bộ không ký → bản sao vào thư mục tạm là file PE không chữ ký và không có trong catalog.
        var src = typeof(SentinelLite.Core.Model.AutorunItem).Assembly.Location;
        var copy = Path.Combine(_dir, "unsigned-sample.dll");
        File.Copy(src, copy);
        var r = AuthenticodeVerifier.Verify(copy);
        Assert.Equal(SignatureStatus.Unsigned, r.Status);
        Assert.Null(r.SignerSubject);
    }

    [Fact]
    public void Tampered_copy_of_signed_file_is_Invalid()
    {
        Assert.SkipUnless(File.Exists(DotnetHost), "Không có dotnet.exe tại Program Files.");
        var copy = Path.Combine(_dir, "tampered.exe");
        var bytes = File.ReadAllBytes(DotnetHost);
        bytes[bytes.Length / 3] ^= 0xFF; // sửa 1 byte trong phần code, ngoài vùng chữ ký
        File.WriteAllBytes(copy, bytes);
        var r = AuthenticodeVerifier.Verify(copy);
        Assert.Equal(SignatureStatus.Invalid, r.Status);
    }

    [Fact]
    public void Missing_file_is_Unknown_not_Unsigned()
    {
        var r = AuthenticodeVerifier.Verify(Path.Combine(_dir, "khong-ton-tai.exe"));
        Assert.Equal(SignatureStatus.Unknown, r.Status);
        Assert.False(r.NotAccessible);
    }

    [Fact]
    public void Non_pe_text_file_without_catalog_entry_is_Unsigned()
    {
        var txt = Path.Combine(_dir, "note.txt");
        File.WriteAllText(txt, "SentinelLite " + Guid.NewGuid());
        Assert.Equal(SignatureStatus.Unsigned, AuthenticodeVerifier.Verify(txt).Status);
    }
}
