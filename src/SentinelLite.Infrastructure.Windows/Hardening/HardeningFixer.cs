using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SentinelLite.Infrastructure.Windows.Elevation;

namespace SentinelLite.Infrastructure.Windows.Hardening;

/// <summary>Trạng thái một giá trị registry HKLM (chỉ hỗ trợ DWORD và MULTI_SZ – đủ cho các mục hardening).</summary>
public sealed record RegValueState(string Key, string Name, bool Exists, string? Kind, int? DWord, IReadOnlyList<string>? Multi)
{
    public const string KindDWord = "DWord";
    public const string KindMultiString = "MultiString";
    public const string KindOther = "Other";
}

/// <summary>Truy cập registry HKLM (view 64-bit). Test dùng bản giả trong bộ nhớ.</summary>
public interface IMachineRegistry
{
    bool KeyExists(string key);

    RegValueState Read(string key, string name);

    void SetDWord(string key, string name, int value);

    void SetMultiString(string key, string name, IReadOnlyList<string> value);

    void DeleteValue(string key, string name);
}

/// <summary>Rule Windows Firewall do SentinelLite tạo (tên luôn có tiền tố <c>SentinelLite-</c>).</summary>
public interface IFirewallRuleStore
{
    bool RuleExists(string name);

    void AddInboundTcpBlock(string name, string description, int localPort, string remoteAddresses);

    /// <summary>Xóa mọi rule có đúng tên này; trả số rule đã xóa.</summary>
    int RemoveRules(string name);
}

/// <summary>Kho bản sao lưu ĐÁNG TIN CẬY (HKLM, chỉ admin ghi được). File trong thư mục Backups chỉ là bản sao để người dùng xem.</summary>
public interface IHardeningBackupVault
{
    string? Load(HardeningCode code);

    void Save(HardeningCode code, string json);

    void Remove(HardeningCode code);
}

/// <summary>Thông tin máy để kiểm tra lại "do chính sách tổ chức quản lý" ngay trong tiến trình elevated.</summary>
public interface IHardeningEnvironment
{
    bool IsDomainJoined { get; }

    int RdpPort { get; }

    bool RdpManagedByPolicy { get; }
}

public sealed record HardeningBackup
{
    public const int CurrentSchema = 1;

    public required int Schema { get; init; }
    public required string BackupId { get; init; }
    public required HardeningCode Code { get; init; }
    public required DateTimeOffset CreatedUtc { get; init; }
    public required IReadOnlyList<RegValueState> Values { get; init; }
    public bool FirewallRuleAdded { get; init; }

    public static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        Converters = { new JsonStringEnumConverter() },
        MaxDepth = 8,
    };

    public string FileName => FileNameFor(Code, BackupId);

    public static string FileNameFor(HardeningCode code, string backupId) => $"hardening-{code}-{backupId}.json";
}

/// <summary>
/// Áp dụng / hoàn tác 3 mục hardening cố định (chạy trong tiến trình elevated sau khi người dùng xác nhận):
/// <list type="bullet">
/// <item><b>DisableSmbV1</b>: LanmanServer\Parameters\SMB1=0; mrxsmb10 Start=4; bỏ MRxSmb10 khỏi DependOnService của LanmanWorkstation
/// (tương đương hướng dẫn của Microsoft dùng <c>sc.exe config</c>). Cần khởi động lại.</item>
/// <item><b>EnableUac</b>: EnableLUA=1 (và ConsentPromptBehaviorAdmin=5 nếu đang 0 – "không bao giờ hỏi"). Không áp dụng trên máy domain.</item>
/// <item><b>BlockRdpExternal</b>: rule chặn inbound TCP cổng RDP từ các dải địa chỉ công cộng; mạng nội bộ vẫn dùng được.</item>
/// </list>
/// Nguyên tắc: kiểm tra lại GPO; đã đạt → không làm gì (idempotent); sao lưu giá trị cũ trước khi đổi (giữ bản gốc nếu áp dụng lại);
/// kiểm chứng lại sau khi đổi, lỗi → tự khôi phục; hoàn tác chỉ khôi phục đúng các giá trị cố định của mục đó và kiểm chứng lại.
/// </summary>
public sealed partial class HardeningFixer(
    IMachineRegistry registry,
    IFirewallRuleStore firewall,
    IHardeningBackupVault vault,
    IHardeningEnvironment environment,
    Func<DateTimeOffset> utcNow,
    Func<Guid>? newId = null)
{
    public const string LanmanServerParameters = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
    public const string SrvDriver = @"SYSTEM\CurrentControlSet\Services\srv";
    public const string Mrxsmb10 = @"SYSTEM\CurrentControlSet\Services\mrxsmb10";
    public const string LanmanWorkstation = @"SYSTEM\CurrentControlSet\Services\LanmanWorkstation";
    public const string UacPolicy = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    public const string RdpBlockRuleName = FirewallRuleParser.SentinelRdpBlockRuleName;

    /// <summary>Mọi IPv4 công cộng (phần bù của 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, ≥ 224) + IPv6 global unicast 2000::/3.</summary>
    public const string PublicRemoteAddresses =
        "1.0.0.0-9.255.255.255,11.0.0.0-100.63.255.255,100.128.0.0-126.255.255.255,128.0.0.0-169.253.255.255," +
        "169.255.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255,2000::/3";

    private static readonly (string Key, string Name)[] SmbValues =
        [(LanmanServerParameters, "SMB1"), (Mrxsmb10, "Start"), (LanmanWorkstation, "DependOnService")];

    private static readonly (string Key, string Name)[] UacValues =
        [(UacPolicy, "EnableLUA"), (UacPolicy, "ConsentPromptBehaviorAdmin")];

    [GeneratedRegex(@"(?:^|[\\/])hardening-(?<code>[A-Za-z0-9]{1,32})-(?<id>[0-9a-f]{32})\.json$", RegexOptions.CultureInvariant)]
    private static partial Regex BackupFileRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_.\-]{1,256}$", RegexOptions.CultureInvariant)]
    private static partial Regex ServiceNameRegex();

    private static (string Key, string Name)[] ValuesFor(HardeningCode code) => code switch
    {
        HardeningCode.DisableSmbV1 => SmbValues,
        HardeningCode.EnableUac => UacValues,
        _ => [],
    };

    // ───────────────────────── Apply ─────────────────────────
    public OperationOutcome Apply(HardeningCode code)
    {
        if (PolicyBlock(code) is { } blocked)
        {
            return OperationOutcome.Fail(blocked);
        }

        if (IsCompliant(code))
        {
            return new OperationOutcome(true, "Mục này đã ở trạng thái an toàn – không cần thay đổi.");
        }

        // Giữ bản sao lưu gốc nếu đã có (áp dụng lại sau khi bị đổi ngược không được ghi đè trạng thái ban đầu).
        HardeningBackup backup;
        if (TryLoadBackup(code) is { } existing)
        {
            backup = existing;
        }
        else
        {
            backup = new HardeningBackup
            {
                Schema = HardeningBackup.CurrentSchema,
                BackupId = (newId?.Invoke() ?? Guid.NewGuid()).ToString("N"),
                Code = code,
                CreatedUtc = utcNow(),
                Values = ValuesFor(code).Select(v => registry.Read(v.Key, v.Name)).ToList(),
                FirewallRuleAdded = code == HardeningCode.BlockRdpExternal,
            };
            if (backup.Values.Any(v => v.Exists && v.Kind == RegValueState.KindOther))
            {
                return OperationOutcome.Fail("Giá trị registry hiện tại có kiểu không mong đợi – không thay đổi để tránh hỏng cấu hình.");
            }

            vault.Save(code, JsonSerializer.Serialize(backup, HardeningBackup.Json));
        }

        var backupJson = JsonSerializer.Serialize(backup, HardeningBackup.Json);
        bool restart;
        try
        {
            restart = ApplyChanges(code);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException or InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            var restored = TryRestore(backup, out _);
            return OperationOutcome.Fail($"Không áp dụng được: {ex.Message}." + (restored ? " Đã khôi phục trạng thái cũ." : " CẢNH BÁO: khôi phục chưa trọn vẹn – dùng Hoàn tác."));
        }

        if (!IsCompliant(code))
        {
            var restored = TryRestore(backup, out _);
            return OperationOutcome.Fail("Kiểm chứng lại sau khi thay đổi không đạt." + (restored ? " Đã khôi phục trạng thái cũ." : " CẢNH BÁO: khôi phục chưa trọn vẹn."));
        }

        var message = code switch
        {
            HardeningCode.DisableSmbV1 => "Đã tắt SMBv1. Khởi động lại máy để có hiệu lực.",
            HardeningCode.EnableUac => restart ? "Đã bật UAC. Khởi động lại máy để có hiệu lực." : "Đã đặt UAC về mức thông báo mặc định.",
            _ => $"Đã tạo rule \"{RdpBlockRuleName}\" chặn RDP (TCP {environment.RdpPort}) từ mạng ngoài.",
        };
        return new OperationOutcome(true, message, null, restart, backupJson);
    }

    private string? PolicyBlock(HardeningCode code) => code switch
    {
        HardeningCode.EnableUac when environment.IsDomainJoined => "Máy thuộc domain: UAC do chính sách tổ chức quản lý – SentinelLite không thay đổi.",
        HardeningCode.BlockRdpExternal when environment.RdpManagedByPolicy => "Remote Desktop/Firewall do Group Policy quản lý – SentinelLite không thay đổi.",
        _ => null,
    };

    public bool IsCompliant(HardeningCode code)
    {
        switch (code)
        {
            case HardeningCode.DisableSmbV1:
            {
                var serverOff = !registry.KeyExists(SrvDriver) || registry.Read(LanmanServerParameters, "SMB1") is { Exists: true, DWord: 0 };
                var clientOff = !registry.KeyExists(Mrxsmb10) || registry.Read(Mrxsmb10, "Start") is { Exists: true, DWord: 4 };
                return serverOff && clientOff && !DependsOnMrxSmb10();
            }

            case HardeningCode.EnableUac:
            {
                var lua = registry.Read(UacPolicy, "EnableLUA");
                var consent = registry.Read(UacPolicy, "ConsentPromptBehaviorAdmin");
                return (!lua.Exists || lua.DWord == 1) && !(consent.Exists && consent.DWord == 0);
            }

            case HardeningCode.BlockRdpExternal:
                return firewall.RuleExists(RdpBlockRuleName);
            default:
                return false;
        }
    }

    private bool DependsOnMrxSmb10() =>
        registry.Read(LanmanWorkstation, "DependOnService") is { Exists: true, Multi: { } deps } &&
        deps.Any(d => d.Equals("MRxSmb10", StringComparison.OrdinalIgnoreCase));

    private bool ApplyChanges(HardeningCode code)
    {
        switch (code)
        {
            case HardeningCode.DisableSmbV1:
                if (registry.KeyExists(SrvDriver) && registry.Read(LanmanServerParameters, "SMB1") is not { DWord: 0 })
                {
                    registry.SetDWord(LanmanServerParameters, "SMB1", 0);
                }

                // Bỏ phụ thuộc TRƯỚC khi tắt driver – nếu không, dịch vụ Workstation sẽ không khởi động được.
                if (registry.Read(LanmanWorkstation, "DependOnService") is { Exists: true, Multi: { } deps } &&
                    deps.Any(d => d.Equals("MRxSmb10", StringComparison.OrdinalIgnoreCase)))
                {
                    registry.SetMultiString(LanmanWorkstation, "DependOnService",
                        deps.Where(d => !d.Equals("MRxSmb10", StringComparison.OrdinalIgnoreCase)).ToList());
                }

                if (registry.KeyExists(Mrxsmb10) && registry.Read(Mrxsmb10, "Start") is not { DWord: 4 })
                {
                    registry.SetDWord(Mrxsmb10, "Start", 4);
                }

                return true;

            case HardeningCode.EnableUac:
            {
                var restart = false;
                if (registry.Read(UacPolicy, "EnableLUA") is { Exists: true } lua && lua.DWord != 1)
                {
                    registry.SetDWord(UacPolicy, "EnableLUA", 1);
                    restart = true;
                }

                if (registry.Read(UacPolicy, "ConsentPromptBehaviorAdmin") is { Exists: true, DWord: 0 })
                {
                    registry.SetDWord(UacPolicy, "ConsentPromptBehaviorAdmin", 5);
                }

                return restart;
            }

            case HardeningCode.BlockRdpExternal:
                firewall.AddInboundTcpBlock(RdpBlockRuleName,
                    "Do SentinelLite tạo: chặn Remote Desktop từ địa chỉ Internet, vẫn cho phép mạng nội bộ. Gỡ bằng Hoàn tác trong SentinelLite.",
                    environment.RdpPort, PublicRemoteAddresses);
                return false;
            default:
                throw new InvalidOperationException("Mã hardening không được hỗ trợ.");
        }
    }

    // ───────────────────────── Rollback ─────────────────────────
    public OperationOutcome Rollback(HardeningCode code, string backupFile)
    {
        var backup = TryLoadBackup(code);
        if (backup is null)
        {
            return OperationOutcome.Fail("Không có bản sao lưu hợp lệ cho mục này (có thể đã hoàn tác trước đó).");
        }

        var m = BackupFileRegex().Match(backupFile ?? string.Empty);
        if (!m.Success || m.Groups["code"].Value != code.ToString() || m.Groups["id"].Value != backup.BackupId)
        {
            return OperationOutcome.Fail("File sao lưu không khớp bản sao lưu đáng tin cậy đã lưu khi áp dụng – từ chối hoàn tác.");
        }

        if (!TryRestore(backup, out var error))
        {
            return OperationOutcome.Fail("Hoàn tác chưa trọn vẹn: " + error);
        }

        vault.Remove(code);
        var restart = code is HardeningCode.DisableSmbV1 ||
                      (code is HardeningCode.EnableUac && backup.Values.Any(v => v is { Name: "EnableLUA", Exists: true } && v.DWord != 1));
        return new OperationOutcome(true, "Đã khôi phục cấu hình trước khi áp dụng." + (restart ? " Khởi động lại máy để có hiệu lực." : string.Empty),
            null, restart, JsonSerializer.Serialize(backup, HardeningBackup.Json));
    }

    private HardeningBackup? TryLoadBackup(HardeningCode code)
    {
        var json = vault.Load(code);
        if (json is null)
        {
            return null;
        }

        try
        {
            var b = JsonSerializer.Deserialize<HardeningBackup>(json, HardeningBackup.Json);
            return b is not null && b.Schema == HardeningBackup.CurrentSchema && b.Code == code && Validate(b) ? b : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Bản sao lưu chỉ được chứa đúng các giá trị cố định của mục, với giá trị hợp lệ.</summary>
    private static bool Validate(HardeningBackup b)
    {
        if (!Regex.IsMatch(b.BackupId, "^[0-9a-f]{32}$", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)))
        {
            return false;
        }

        var allowed = ValuesFor(b.Code);
        if (b.Values.Count != allowed.Length || b.Values.Select(v => (v.Key, v.Name)).Except(allowed).Any())
        {
            return false;
        }

        foreach (var v in b.Values.Where(v => v.Exists))
        {
            var ok = (v.Key, v.Name) switch
            {
                (LanmanServerParameters, "SMB1") => v is { Kind: RegValueState.KindDWord, DWord: 0 or 1 },
                (Mrxsmb10, "Start") => v is { Kind: RegValueState.KindDWord, DWord: >= 0 and <= 4 },
                (LanmanWorkstation, "DependOnService") => v is { Kind: RegValueState.KindMultiString, Multi: { Count: <= 32 } list } && list.All(s => ServiceNameRegex().IsMatch(s)),
                (UacPolicy, "EnableLUA") => v is { Kind: RegValueState.KindDWord, DWord: 0 or 1 },
                (UacPolicy, "ConsentPromptBehaviorAdmin") => v is { Kind: RegValueState.KindDWord, DWord: >= 0 and <= 5 },
                _ => false,
            };
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }

    private bool TryRestore(HardeningBackup backup, out string? error)
    {
        error = null;
        var failures = new List<string>();
        foreach (var v in backup.Values)
        {
            try
            {
                if (!v.Exists)
                {
                    if (registry.Read(v.Key, v.Name).Exists)
                    {
                        registry.DeleteValue(v.Key, v.Name);
                    }
                }
                else if (v.Kind == RegValueState.KindDWord)
                {
                    registry.SetDWord(v.Key, v.Name, v.DWord!.Value);
                }
                else
                {
                    registry.SetMultiString(v.Key, v.Name, v.Multi!);
                }

                var now = registry.Read(v.Key, v.Name);
                if (now.Exists != v.Exists || (v.Exists && (now.DWord != v.DWord || !(now.Multi ?? []).SequenceEqual(v.Multi ?? []))))
                {
                    failures.Add($"{v.Key}\\{v.Name}");
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                failures.Add($"{v.Key}\\{v.Name}: {ex.Message}");
            }
        }

        if (backup.FirewallRuleAdded)
        {
            try
            {
                firewall.RemoveRules(RdpBlockRuleName);
                if (firewall.RuleExists(RdpBlockRuleName))
                {
                    failures.Add($"rule {RdpBlockRuleName} vẫn còn");
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidOperationException or System.Runtime.InteropServices.COMException)
            {
                failures.Add($"rule {RdpBlockRuleName}: {ex.Message}");
            }
        }

        if (failures.Count > 0)
        {
            error = string.Join("; ", failures);
            return false;
        }

        return true;
    }

    public static string DescribeBackup(string json)
    {
        var b = JsonSerializer.Deserialize<HardeningBackup>(json, HardeningBackup.Json)!;
        return string.Join(", ", b.Values.Select(v => $"{v.Name}={(v.Exists ? v.DWord?.ToString(CultureInfo.InvariantCulture) ?? string.Join("/", v.Multi ?? []) : "(không có)")}"));
    }
}
