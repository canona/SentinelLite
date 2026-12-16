using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Runtime.Versioning;

namespace SentinelLite.Tests.Architecture;

/// <summary>
/// Ràng buộc kiến trúc: Core và Data không tham chiếu API riêng của Windows. Mọi thứ riêng hệ điều hành
/// đi qua interface trong Core, hiện thực ở Infrastructure.Windows – để v2 thêm bản Linux mà không sửa Core.
/// Kiểm tra trên metadata đã biên dịch (không chỉ dựa vào code review).
/// </summary>
public sealed class PlatformNeutralityTests
{
    public static TheoryData<string> NeutralAssemblies => new()
    {
        typeof(SentinelLite.Core.Model.AutorunItem).Assembly.Location,
        typeof(SentinelLite.Data.SqliteDatabase).Assembly.Location,
    };

    private static readonly string[] ForbiddenAssemblyPrefixes =
    [
        "Microsoft.Win32", "System.Management", "System.ServiceProcess", "System.DirectoryServices",
        "System.Windows", "PresentationFramework", "PresentationCore", "WindowsBase", "Microsoft.Windows",
        "Windows", "WinRT", "System.Diagnostics.EventLog", "System.Security.AccessControl",
        "SentinelLite.Infrastructure", "SentinelLite.App",
    ];

    private static readonly string[] ForbiddenNamespacePrefixes =
    [
        "Microsoft.Win32", "System.Management", "System.ServiceProcess", "System.DirectoryServices",
        "System.Windows", "Windows.", "WinRT", "System.Security.AccessControl", "System.Security.Principal.Windows",
    ];

    private static readonly string[] ForbiddenMembers =
    [
        "GetTypeFromProgID", "GetTypeFromCLSID", "GetActiveObject", "LoadLibrary",
    ];

    [Theory]
    [MemberData(nameof(NeutralAssemblies))]
    public void Assembly_targets_platform_neutral_framework(string path)
    {
        var asm = Assembly.LoadFrom(path);
        Assert.Null(asm.GetCustomAttribute<TargetPlatformAttribute>());
        Assert.Empty(asm.GetCustomAttributes<SupportedOSPlatformAttribute>());
    }

    [Theory]
    [MemberData(nameof(NeutralAssemblies))]
    public void Assembly_has_no_windows_specific_references(string path)
    {
        using var stream = File.OpenRead(path);
        using var pe = new PEReader(stream);
        var md = pe.GetMetadataReader();
        var violations = new List<string>();

        foreach (var h in md.AssemblyReferences)
        {
            var name = md.GetString(md.GetAssemblyReference(h).Name);
            if (ForbiddenAssemblyPrefixes.Any(p => name.Equals(p, StringComparison.Ordinal) || name.StartsWith(p + ".", StringComparison.Ordinal)))
            {
                violations.Add($"assembly ref: {name}");
            }
        }

        foreach (var h in md.TypeReferences)
        {
            var tr = md.GetTypeReference(h);
            var ns = md.GetString(tr.Namespace);
            if (ForbiddenNamespacePrefixes.Any(p => ns.StartsWith(p, StringComparison.Ordinal)))
            {
                violations.Add($"type ref: {ns}.{md.GetString(tr.Name)}");
            }
        }

        foreach (var h in md.MemberReferences)
        {
            var name = md.GetString(md.GetMemberReference(h).Name);
            if (ForbiddenMembers.Contains(name, StringComparer.Ordinal))
            {
                violations.Add($"member ref: {name}");
            }
        }

        // P/Invoke (DllImport/LibraryImport) sinh dòng trong bảng ImplMap.
        if (md.GetTableRowCount(TableIndex.ImplMap) > 0)
        {
            violations.Add($"P/Invoke: {md.GetTableRowCount(TableIndex.ImplMap)} phương thức");
        }

        Assert.True(violations.Count == 0, $"{Path.GetFileName(path)} vi phạm ràng buộc trung lập nền tảng:\n" + string.Join('\n', violations));
    }
}
