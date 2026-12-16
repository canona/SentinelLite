using System.Net;
using System.Text.Json;
using SentinelLite.Core.Network;
using SentinelLite.Infrastructure.Windows.Elevation;
using SentinelLite.Infrastructure.Windows.Hardening;

namespace SentinelLite.Tests.Hardening;

/// <summary>Registry giả trong bộ nhớ – test KHÔNG chạm registry/firewall thật.</summary>
internal sealed class MemoryRegistry : IMachineRegistry
{
    public HashSet<string> Keys { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<(string, string), object> Values { get; } = [];
    public bool FailWrites { get; set; }

    public bool KeyExists(string key) => Keys.Contains(key);

    public RegValueState Read(string key, string name) => Values.TryGetValue((key.ToUpperInvariant(), name.ToUpperInvariant()), out var v)
        ? v switch
        {
            int i => new RegValueState(key, name, true, RegValueState.KindDWord, i, null),
            string[] m => new RegValueState(key, name, true, RegValueState.KindMultiString, null, m),
            _ => new RegValueState(key, name, true, RegValueState.KindOther, null, null),
        }
        : new RegValueState(key, name, false, null, null, null);

    public void SetDWord(string key, string name, int value) => Put(key, name, value);

    public void SetMultiString(string key, string name, IReadOnlyList<string> value) => Put(key, name, value.ToArray());

    public void DeleteValue(string key, string name) => Values.Remove((key.ToUpperInvariant(), name.ToUpperInvariant()));

    public void Put(string key, string name, object value)
    {
        if (FailWrites)
        {
            throw new UnauthorizedAccessException("denied");
        }

        Keys.Add(key);
        Values[(key.ToUpperInvariant(), name.ToUpperInvariant())] = value;
    }
}

internal sealed class MemoryFirewall : IFirewallRuleStore
{
    public List<(string Name, int Port, string Remote)> Rules { get; } = [];

    public bool RuleExists(string name) => Rules.Any(r => r.Name == name);

    public void AddInboundTcpBlock(string name, string description, int localPort, string remoteAddresses) => Rules.Add((name, localPort, remoteAddresses));

    public int RemoveRules(string name) => Rules.RemoveAll(r => r.Name == name);
}

internal sealed class MemoryVault : IHardeningBackupVault
{
    public Dictionary<HardeningCode, string> Items { get; } = [];

    public string? Load(HardeningCode code) => Items.GetValueOrDefault(code);

    public void Save(HardeningCode code, string json) => Items[code] = json;

    public void Remove(HardeningCode code) => Items.Remove(code);
}

internal sealed class FakeEnv : IHardeningEnvironment
{
    public bool IsDomainJoined { get; set; }
    public int RdpPort { get; set; } = 3389;
    public bool RdpManagedByPolicy { get; set; }
}

public sealed class HardeningFixerTests
{
    private readonly MemoryRegistry _reg = new();
    private readonly MemoryFirewall _fw = new();
    private readonly MemoryVault _vault = new();
    private readonly FakeEnv _env = new();
    private readonly HardeningFixer _fixer;
    private static readonly Guid Id = Guid.Parse("0123456789abcdef0123456789abcdef");

    public HardeningFixerTests() =>
        _fixer = new HardeningFixer(_reg, _fw, _vault, _env, () => new DateTimeOffset(2026, 12, 16, 0, 0, 0, TimeSpan.Zero), () => Id);

    private void VulnerableSmb()
    {
        _reg.Keys.Add(HardeningFixer.SrvDriver);
        _reg.Put(HardeningFixer.Mrxsmb10, "Start", 2);
        _reg.Put(HardeningFixer.LanmanWorkstation, "DependOnService", new[] { "Bowser", "MRxSmb20", "MRxSmb10", "NSI" });
    }

    private static string BackupFile(HardeningCode code) => $@"C:\Users\u\AppData\Local\SentinelLite\Backups\{HardeningBackup.FileNameFor(code, Id.ToString("N"))}";

    [Fact]
    public void Smb_apply_backs_up_changes_verifies_and_rolls_back_exactly()
    {
        VulnerableSmb();
        Assert.False(_fixer.IsCompliant(HardeningCode.DisableSmbV1));

        var o = _fixer.Apply(HardeningCode.DisableSmbV1);
        Assert.True(o.Success, o.Message);
        Assert.True(o.RestartRequired);
        Assert.Equal(0, _reg.Read(HardeningFixer.LanmanServerParameters, "SMB1").DWord);
        Assert.Equal(4, _reg.Read(HardeningFixer.Mrxsmb10, "Start").DWord);
        Assert.Equal(["Bowser", "MRxSmb20", "NSI"], _reg.Read(HardeningFixer.LanmanWorkstation, "DependOnService").Multi!);
        Assert.True(_vault.Items.ContainsKey(HardeningCode.DisableSmbV1));
        var backup = JsonSerializer.Deserialize<HardeningBackup>(o.PreviousState!, HardeningBackup.Json)!;
        Assert.Equal(Id.ToString("N"), backup.BackupId);
        Assert.False(backup.Values.Single(v => v.Name == "SMB1").Exists);

        // Idempotent.
        var again = _fixer.Apply(HardeningCode.DisableSmbV1);
        Assert.True(again.Success);
        Assert.Null(again.PreviousState);

        var r = _fixer.Rollback(HardeningCode.DisableSmbV1, BackupFile(HardeningCode.DisableSmbV1));
        Assert.True(r.Success, r.Message);
        Assert.False(_reg.Read(HardeningFixer.LanmanServerParameters, "SMB1").Exists);
        Assert.Equal(2, _reg.Read(HardeningFixer.Mrxsmb10, "Start").DWord);
        Assert.Equal(["Bowser", "MRxSmb20", "MRxSmb10", "NSI"], _reg.Read(HardeningFixer.LanmanWorkstation, "DependOnService").Multi!);
        Assert.Empty(_vault.Items);

        // Hoàn tác lần hai: không còn bản sao lưu.
        Assert.False(_fixer.Rollback(HardeningCode.DisableSmbV1, BackupFile(HardeningCode.DisableSmbV1)).Success);
    }

    [Fact]
    public void Reapply_keeps_original_backup()
    {
        VulnerableSmb();
        Assert.True(_fixer.Apply(HardeningCode.DisableSmbV1).Success);
        var first = _vault.Items[HardeningCode.DisableSmbV1];
        _reg.Put(HardeningFixer.Mrxsmb10, "Start", 3); // bị đổi ngược bởi phần mềm khác
        Assert.True(_fixer.Apply(HardeningCode.DisableSmbV1).Success);
        Assert.Equal(first, _vault.Items[HardeningCode.DisableSmbV1]);
        Assert.True(_fixer.Rollback(HardeningCode.DisableSmbV1, BackupFile(HardeningCode.DisableSmbV1)).Success);
        Assert.Equal(2, _reg.Read(HardeningFixer.Mrxsmb10, "Start").DWord);
    }

    [Fact]
    public void Rollback_refuses_mismatched_backup_file_name()
    {
        VulnerableSmb();
        Assert.True(_fixer.Apply(HardeningCode.DisableSmbV1).Success);
        Assert.False(_fixer.Rollback(HardeningCode.DisableSmbV1, @"C:\x\Backups\hardening-DisableSmbV1-ffffffffffffffffffffffffffffffff.json").Success);
        Assert.False(_fixer.Rollback(HardeningCode.DisableSmbV1, BackupFile(HardeningCode.EnableUac)).Success);
        Assert.Equal(4, _reg.Read(HardeningFixer.Mrxsmb10, "Start").DWord);
    }

    [Fact]
    public void Tampered_vault_backup_is_rejected()
    {
        VulnerableSmb();
        Assert.True(_fixer.Apply(HardeningCode.DisableSmbV1).Success);
        var b = JsonSerializer.Deserialize<HardeningBackup>(_vault.Items[HardeningCode.DisableSmbV1], HardeningBackup.Json)!;

        // Thêm giá trị ngoài danh sách cố định.
        var evil = b with { Values = [.. b.Values, new RegValueState(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "x", true, RegValueState.KindDWord, 1, null)] };
        _vault.Items[HardeningCode.DisableSmbV1] = JsonSerializer.Serialize(evil, HardeningBackup.Json);
        Assert.False(_fixer.Rollback(HardeningCode.DisableSmbV1, BackupFile(HardeningCode.DisableSmbV1)).Success);

        // Giá trị ngoài miền hợp lệ.
        var bad = b with { Values = b.Values.Select(v => v.Name == "Start" ? v with { Exists = true, Kind = RegValueState.KindDWord, DWord = 99 } : v).ToList() };
        _vault.Items[HardeningCode.DisableSmbV1] = JsonSerializer.Serialize(bad, HardeningBackup.Json);
        Assert.False(_fixer.Rollback(HardeningCode.DisableSmbV1, BackupFile(HardeningCode.DisableSmbV1)).Success);

        // Tên dịch vụ phụ thuộc chứa ký tự lạ.
        var inj = b with { Values = b.Values.Select(v => v.Name == "DependOnService" ? v with { Multi = ["NSI", "x y\0z"] } : v).ToList() };
        _vault.Items[HardeningCode.DisableSmbV1] = JsonSerializer.Serialize(inj, HardeningBackup.Json);
        Assert.False(_fixer.Rollback(HardeningCode.DisableSmbV1, BackupFile(HardeningCode.DisableSmbV1)).Success);

        _vault.Items[HardeningCode.DisableSmbV1] = "{not json";
        Assert.False(_fixer.Rollback(HardeningCode.DisableSmbV1, BackupFile(HardeningCode.DisableSmbV1)).Success);
        Assert.Equal(4, _reg.Read(HardeningFixer.Mrxsmb10, "Start").DWord);
    }

    [Fact]
    public void Write_failure_restores_previous_state()
    {
        VulnerableSmb();
        _reg.FailWrites = true;
        var o = _fixer.Apply(HardeningCode.DisableSmbV1);
        Assert.False(o.Success);
        Assert.Equal(2, _reg.Read(HardeningFixer.Mrxsmb10, "Start").DWord);
    }

    [Fact]
    public void Uac_apply_and_rollback()
    {
        _reg.Put(HardeningFixer.UacPolicy, "EnableLUA", 0);
        _reg.Put(HardeningFixer.UacPolicy, "ConsentPromptBehaviorAdmin", 0);
        var o = _fixer.Apply(HardeningCode.EnableUac);
        Assert.True(o.Success, o.Message);
        Assert.True(o.RestartRequired);
        Assert.Equal(1, _reg.Read(HardeningFixer.UacPolicy, "EnableLUA").DWord);
        Assert.Equal(5, _reg.Read(HardeningFixer.UacPolicy, "ConsentPromptBehaviorAdmin").DWord);

        var r = _fixer.Rollback(HardeningCode.EnableUac, BackupFile(HardeningCode.EnableUac));
        Assert.True(r.Success, r.Message);
        Assert.True(r.RestartRequired);
        Assert.Equal(0, _reg.Read(HardeningFixer.UacPolicy, "EnableLUA").DWord);
    }

    [Fact]
    public void Uac_only_consent_change_needs_no_restart()
    {
        _reg.Put(HardeningFixer.UacPolicy, "EnableLUA", 1);
        _reg.Put(HardeningFixer.UacPolicy, "ConsentPromptBehaviorAdmin", 0);
        var o = _fixer.Apply(HardeningCode.EnableUac);
        Assert.True(o.Success);
        Assert.False(o.RestartRequired);
    }

    [Fact]
    public void Uac_on_domain_machine_is_refused()
    {
        _env.IsDomainJoined = true;
        _reg.Put(HardeningFixer.UacPolicy, "EnableLUA", 0);
        Assert.False(_fixer.Apply(HardeningCode.EnableUac).Success);
        Assert.Equal(0, _reg.Read(HardeningFixer.UacPolicy, "EnableLUA").DWord);
        Assert.Empty(_vault.Items);
    }

    [Fact]
    public void Rdp_block_rule_is_idempotent_and_removed_on_rollback()
    {
        _env.RdpPort = 3390;
        var o = _fixer.Apply(HardeningCode.BlockRdpExternal);
        Assert.True(o.Success, o.Message);
        var rule = Assert.Single(_fw.Rules);
        Assert.Equal("SentinelLite-BlockRDP-External", rule.Name);
        Assert.Equal(3390, rule.Port);
        Assert.Equal(HardeningFixer.PublicRemoteAddresses, rule.Remote);

        Assert.True(_fixer.Apply(HardeningCode.BlockRdpExternal).Success);
        Assert.Single(_fw.Rules);

        Assert.True(_fixer.Rollback(HardeningCode.BlockRdpExternal, BackupFile(HardeningCode.BlockRdpExternal)).Success);
        Assert.Empty(_fw.Rules);
    }

    [Fact]
    public void Rdp_managed_by_policy_is_refused()
    {
        _env.RdpManagedByPolicy = true;
        Assert.False(_fixer.Apply(HardeningCode.BlockRdpExternal).Success);
        Assert.Empty(_fw.Rules);
    }

    [Fact]
    public void Unexpected_registry_type_is_not_touched()
    {
        VulnerableSmb();
        _reg.Put(HardeningFixer.Mrxsmb10, "Start", "weird");
        var o = _fixer.Apply(HardeningCode.DisableSmbV1);
        Assert.False(o.Success);
        Assert.Empty(_vault.Items);
    }

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("1.0.0.1", true)]
    [InlineData("100.63.255.255", true)]
    [InlineData("100.128.0.0", true)]
    [InlineData("169.253.1.1", true)]
    [InlineData("169.255.0.1", true)]
    [InlineData("172.15.0.1", true)]
    [InlineData("172.32.0.1", true)]
    [InlineData("192.167.1.1", true)]
    [InlineData("192.169.0.1", true)]
    [InlineData("223.255.255.255", true)]
    [InlineData("10.1.2.3", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("169.254.10.10", false)]
    [InlineData("172.16.5.5", false)]
    [InlineData("172.31.255.255", false)]
    [InlineData("192.168.1.10", false)]
    [InlineData("0.1.2.3", false)]
    [InlineData("224.0.0.1", false)]
    public void Block_ranges_cover_public_ipv4_and_spare_private(string ip, bool blocked)
    {
        Assert.Equal(blocked, InBlockedRanges(ip));
        Assert.Equal(IpClassifier.IsPublic(ip), blocked);
    }

    [Fact]
    public void Block_ranges_match_ip_classifier_on_a_sweep()
    {
        for (long a = 0; a <= 0xFFFFFFFFL; a += 0x00FF_F1D3L)
        {
            var u = (uint)a;
            byte[] bytes = [(byte)(u >> 24), (byte)(u >> 16), (byte)(u >> 8), (byte)u];
            var ip = new IPAddress(bytes).ToString();
            var docRange = (bytes[0] == 192 && bytes[1] == 0 && bytes[2] == 0) || (bytes[0] == 198 && bytes[1] is 18 or 19);
            if (!docRange)
            {
                Assert.True(IpClassifier.IsPublic(ip) == InBlockedRanges(ip), ip);
            }
        }
    }

    private static bool InBlockedRanges(string ip)
    {
        var v = ToUInt(IPAddress.Parse(ip));
        foreach (var part in HardeningFixer.PublicRemoteAddresses.Split(','))
        {
            if (part.Contains(':', StringComparison.Ordinal))
            {
                continue;
            }

            var ends = part.Split('-');
            if (v >= ToUInt(IPAddress.Parse(ends[0])) && v <= ToUInt(IPAddress.Parse(ends[1])))
            {
                return true;
            }
        }

        return false;
    }

    private static uint ToUInt(IPAddress a)
    {
        var b = a.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }
}
