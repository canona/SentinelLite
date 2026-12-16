using Microsoft.Win32;
using SentinelLite.Infrastructure.Windows.Autoruns;
using SentinelLite.Infrastructure.Windows.Elevation;

namespace SentinelLite.Infrastructure.Windows.Hardening;

/// <summary>HKLM view 64-bit thật. Chỉ dùng trong tiến trình elevated (ghi) hoặc để đọc.</summary>
public sealed class RegistryMachineRegistry : IMachineRegistry
{
    private static RegistryKey Root() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

    public bool KeyExists(string key)
    {
        using var root = Root();
        using var k = root.OpenSubKey(key);
        return k is not null;
    }

    public RegValueState Read(string key, string name)
    {
        using var root = Root();
        using var k = root.OpenSubKey(key);
        if (k is null || k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not { } v)
        {
            return new RegValueState(key, name, false, null, null, null);
        }

        return k.GetValueKind(name) switch
        {
            RegistryValueKind.DWord => new RegValueState(key, name, true, RegValueState.KindDWord, (int)v, null),
            RegistryValueKind.MultiString => new RegValueState(key, name, true, RegValueState.KindMultiString, null, (string[])v),
            _ => new RegValueState(key, name, true, RegValueState.KindOther, null, null),
        };
    }

    public void SetDWord(string key, string name, int value)
    {
        using var root = Root();
        using var k = root.CreateSubKey(key, writable: true);
        k.SetValue(name, value, RegistryValueKind.DWord);
    }

    public void SetMultiString(string key, string name, IReadOnlyList<string> value)
    {
        using var root = Root();
        using var k = root.CreateSubKey(key, writable: true);
        k.SetValue(name, value.ToArray(), RegistryValueKind.MultiString);
    }

    public void DeleteValue(string key, string name)
    {
        using var root = Root();
        using var k = root.OpenSubKey(key, writable: true);
        k?.DeleteValue(name, throwOnMissingValue: false);
    }
}

/// <summary>Kho bản sao lưu hardening trong HKLM\SOFTWARE\SentinelLite\HardeningBackups (chỉ admin ghi được).</summary>
public sealed class RegistryHardeningBackupVault : IHardeningBackupVault
{
    public const string KeyPath = @"SOFTWARE\SentinelLite\HardeningBackups";

    private static RegistryKey Root() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

    public string? Load(HardeningCode code)
    {
        using var root = Root();
        using var k = root.OpenSubKey(KeyPath);
        return k?.GetValue(code.ToString()) as string;
    }

    public void Save(HardeningCode code, string json)
    {
        using var root = Root();
        using var k = root.CreateSubKey(KeyPath, writable: true);
        k.SetValue(code.ToString(), json, RegistryValueKind.String);
    }

    public void Remove(HardeningCode code)
    {
        using var root = Root();
        using var k = root.OpenSubKey(KeyPath, writable: true);
        k?.DeleteValue(code.ToString(), throwOnMissingValue: false);
    }
}

/// <summary>Windows Firewall qua COM <c>HNetCfg.FwPolicy2</c> (không gọi netsh qua shell).</summary>
public sealed class ComFirewallRuleStore : IFirewallRuleStore
{
    private const int NetFwIpProtocolTcp = 6;
    private const int NetFwRuleDirIn = 1;
    private const int NetFwActionBlock = 0;
    private const int NetFwProfile2All = 0x7FFFFFFF;
    public const string Prefix = "SentinelLite-";

    public bool RuleExists(string name)
    {
        dynamic policy = ComDispatch.Create("HNetCfg.FwPolicy2");
        try
        {
            foreach (dynamic rule in policy.Rules)
            {
                if (string.Equals((string)rule.Name, name, StringComparison.Ordinal))
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            ComDispatch.Release(policy);
        }
    }

    public void AddInboundTcpBlock(string name, string description, int localPort, string remoteAddresses)
    {
        RequirePrefix(name);
        dynamic policy = ComDispatch.Create("HNetCfg.FwPolicy2");
        dynamic rule = ComDispatch.Create("HNetCfg.FWRule");
        try
        {
            rule.Name = name;
            rule.Description = description;
            rule.Grouping = "SentinelLite";
            rule.Protocol = NetFwIpProtocolTcp;
            rule.LocalPorts = localPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
            rule.RemoteAddresses = remoteAddresses;
            rule.Direction = NetFwRuleDirIn;
            rule.Action = NetFwActionBlock;
            rule.Profiles = NetFwProfile2All;
            rule.Enabled = true;
            policy.Rules.Add(rule);
        }
        finally
        {
            ComDispatch.Release(rule);
            ComDispatch.Release(policy);
        }
    }

    public int RemoveRules(string name)
    {
        RequirePrefix(name);
        var removed = 0;
        while (RuleExists(name) && removed < 100)
        {
            dynamic policy = ComDispatch.Create("HNetCfg.FwPolicy2");
            try
            {
                policy.Rules.Remove(name);
            }
            finally
            {
                ComDispatch.Release(policy);
            }

            removed++;
        }

        return removed;
    }

    private static void RequirePrefix(string name)
    {
        if (!name.StartsWith(Prefix, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Chỉ được thao tác rule do SentinelLite tạo.");
        }
    }
}

public sealed class WindowsHardeningEnvironment : IHardeningEnvironment
{
    public bool IsDomainJoined => MachineInfo.IsDomainJoined();

    public int RdpPort
    {
        get
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var k = root.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp");
            return k?.GetValue("PortNumber") is int p and > 0 and < 65536 ? p : 3389;
        }
    }

    public bool RdpManagedByPolicy
    {
        get
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var k = root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services");
            if (k?.GetValue("fDenyTSConnections") is not null)
            {
                return true;
            }

            WindowsHardeningProvider.ReadFirewallRules(out var policyRules);
            return policyRules;
        }
    }

    /// <summary>Bộ sửa hardening thật – CHỈ tạo trong tiến trình elevated.</summary>
    public static HardeningFixer CreateFixer() =>
        new(new RegistryMachineRegistry(), new ComFirewallRuleStore(), new RegistryHardeningBackupVault(), new WindowsHardeningEnvironment(),
            () => DateTimeOffset.UtcNow);
}
