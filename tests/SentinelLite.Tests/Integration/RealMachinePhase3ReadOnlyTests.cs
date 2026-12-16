using System.Diagnostics;
using SentinelLite.Infrastructure.Windows.Hardening;
using SentinelLite.Infrastructure.Windows.Patching;
using SentinelLite.Infrastructure.Windows.Platform;

namespace SentinelLite.Tests.Integration;

/// <summary>
/// Kiểm chứng trên máy thật các thành phần Giai đoạn 3 – CHỈ ĐỌC: tìm bản cập nhật Windows (không tải/không cài),
/// liệt kê rule firewall (không thêm/xóa), đọc một credential không tồn tại (không ghi), đọc registry.
/// Chạy khi đặt SENTINELLITE_INTEGRATION=1.
/// </summary>
public sealed class RealMachinePhase3ReadOnlyTests
{
    /// <summary>Ghi ra output của test; nếu đặt SENTINELLITE_INTEGRATION_LOG thì ghi thêm vào file đó.</summary>
    private static void Log(string line)
    {
        TestContext.Current.TestOutputHelper?.WriteLine(line);
        if (Environment.GetEnvironmentVariable("SENTINELLITE_INTEGRATION_LOG") is { Length: > 0 } path)
        {
            File.AppendAllText(path, line + Environment.NewLine);
        }
    }

    [Fact]
    public void Platform_identity_and_registry_read()
    {
        Assert.SkipUnless(RealMachineScanTests.Enabled, "Đặt SENTINELLITE_INTEGRATION=1 để chạy.");
        var id = WindowsPlatformIdentity.ForCurrentMachine();
        Log($"Windows {id.Generation}, release {id.Release}");
        Assert.True(id.Generation is 10 or 11);

        var reg = new RegistryMachineRegistry();
        var lua = reg.Read(HardeningFixer.UacPolicy, "EnableLUA");
        Log($"EnableLUA: exists={lua.Exists} kind={lua.Kind} value={lua.DWord}");
        Assert.True(!lua.Exists || lua.Kind == RegValueState.KindDWord);
        var fixer = new HardeningFixer(reg, new ComFirewallRuleStore(), new RegistryHardeningBackupVault(), new WindowsHardeningEnvironment(), () => DateTimeOffset.UtcNow);
        Log(
            $"Compliant: SMBv1={fixer.IsCompliant(Infrastructure.Windows.Elevation.HardeningCode.DisableSmbV1)}, UAC={fixer.IsCompliant(Infrastructure.Windows.Elevation.HardeningCode.EnableUac)}, RDP rule={fixer.IsCompliant(Infrastructure.Windows.Elevation.HardeningCode.BlockRdpExternal)}");
    }

    [Fact]
    public void Firewall_enumeration_and_credential_read_are_read_only()
    {
        Assert.SkipUnless(RealMachineScanTests.Enabled, "Đặt SENTINELLITE_INTEGRATION=1 để chạy.");
        Assert.False(new ComFirewallRuleStore().RuleExists("SentinelLite-Nonexistent-Rule-" + Guid.NewGuid().ToString("N")));
        Assert.Null(new WindowsCredentialStore().Read("IntegrationProbe-" + Guid.NewGuid().ToString("N")));
    }

    [Fact]
    public async Task Windows_update_search_only()
    {
        Assert.SkipUnless(RealMachineScanTests.Enabled, "Đặt SENTINELLITE_INTEGRATION=1 để chạy.");
        var sw = Stopwatch.StartNew();
        var client = new WindowsUpdateClient();
        var updates = await client.SearchAsync(null, TestContext.Current.CancellationToken);
        Log($"WUA search: {updates.Count} bản chưa cài ({updates.Count(u => u.IsSecurity)} bảo mật) trong {sw.ElapsedMilliseconds} ms");
        foreach (var u in updates.Take(10))
        {
            Log($"  {u.UpdateId} | {string.Join(",", u.KbArticleIds)} | sec={u.IsSecurity} | {u.Title}");
        }

        Assert.NotNull(client.GetLatest());
    }
}
