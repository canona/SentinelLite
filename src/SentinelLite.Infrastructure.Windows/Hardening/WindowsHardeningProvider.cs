using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Infrastructure.Windows.Autoruns;

namespace SentinelLite.Infrastructure.Windows.Hardening;

/// <summary>Mã sửa tự động hợp lệ – trùng tên với enum allowlist của elevator.</summary>
public static class HardeningFixCodes
{
    public const string DisableSmbV1 = "DisableSmbV1";
    public const string BlockRdpExternal = "BlockRdpExternal";
    public const string EnableUac = "EnableUac";
}

/// <summary>Kết quả lần tìm bản vá Windows gần nhất (do màn hình Lỗ hổng chạy WUA search và lưu lại).</summary>
public sealed record WindowsUpdateSnapshot(DateTimeOffset SearchedUtc, int MissingSecurityUpdates, IReadOnlyList<string> MissingTitles);

/// <summary>Nguồn kết quả WUA đã lưu; quét nhanh không tự chạy WUA search (có thể mất vài phút).</summary>
public interface IWindowsUpdateSnapshotSource
{
    WindowsUpdateSnapshot? GetLatest();
}

/// <summary>
/// Kiểm tra cấu hình bảo mật Windows: mỗi mục trả Đạt / Chưa đạt / Không xác định + bằng chứng đọc được + cách khắc phục.
/// Chỉ ĐỌC. Mục bị Group Policy quản lý → ManagedByPolicy, không cấp FixCode.
/// </summary>
public sealed class WindowsHardeningProvider(IWindowsUpdateSnapshotSource? updateSource = null) : IHardeningProvider
{
    public Task<IReadOnlyList<HardeningCheckResult>> CheckAllAsync(IProgress<ScanProgress>? progress, CancellationToken cancellationToken) => Task.Run(() =>
    {
        var domainJoined = MachineInfo.IsDomainJoined();
        var checks = new List<Func<HardeningCheckResult>>
        {
            CheckWindowsUpdate,
            CheckDefender,
            CheckFirewall,
            () => CheckUac(domainJoined),
            CheckSmbV1,
            CheckRdp,
            CheckBitLocker,
            CheckSecureBoot,
        };
        var results = new List<HardeningCheckResult>();
        for (var i = 0; i < checks.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report(new ScanProgress("Đang kiểm tra cấu hình bảo mật…", null, 100.0 * i / checks.Count));
            try
            {
                results.Add(checks[i]());
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                results.Add(new HardeningCheckResult($"Check{i}", "Kiểm tra cấu hình", HardeningStatus.Undetermined,
                    "Lỗi khi đọc: " + ex.Message, "Thử lại; nếu vẫn lỗi, kiểm tra thủ công.", false, null));
            }
        }

        return (IReadOnlyList<HardeningCheckResult>)results;
    }, cancellationToken);

    // ───────────────────────── Windows build + Windows Update ─────────────────────────
    private HardeningCheckResult CheckWindowsUpdate()
    {
        using var cv = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var build = int.TryParse(cv?.GetValue("CurrentBuild") as string, out var b) ? b : 0;
        var ubr = cv?.GetValue("UBR") is int u ? u : 0;
        var product = cv?.GetValue("ProductName") as string ?? "Windows";
        if (build >= 22000)
        {
            product = product.Replace("Windows 10", "Windows 11", StringComparison.Ordinal); // ProductName vẫn ghi "Windows 10" trên Win11
        }

        var display = cv?.GetValue("DisplayVersion") as string ?? cv?.GetValue("ReleaseId") as string;
        var os = $"{product} {display} (build {build}.{ubr})";

        DateTimeOffset? lastSearch = null, lastInstall = null;
        string? wuaError = null;
        try
        {
            dynamic au = ComDispatch.Create("Microsoft.Update.AutoUpdate");
            try
            {
                dynamic r = au.Results;
                lastSearch = ToDate(r.LastSearchSuccessDate);
                lastInstall = ToDate(r.LastInstallationSuccessDate);
            }
            finally
            {
                ComDispatch.Release(au);
            }
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
        {
            wuaError = ex.Message;
        }

        var managed = PolicyValueExists(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate") ||
                      PolicyValueExists(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "WUServer");
        var snap = updateSource?.GetLatest();
        var evidence = $"{os}. Lần tìm bản cập nhật thành công gần nhất: {Fmt(lastSearch)}; lần cài thành công gần nhất: {Fmt(lastInstall)}.";
        if (snap is not null)
        {
            evidence += $" Kết quả tìm bản vá bảo mật lúc {snap.SearchedUtc.ToLocalTime():HH:mm dd/MM}: còn thiếu {snap.MissingSecurityUpdates} bản.";
        }

        if (managed)
        {
            evidence += " Windows Update do chính sách tổ chức (WSUS/GPO) cấu hình.";
        }

        HardeningStatus status;
        if (snap is not null && snap.MissingSecurityUpdates > 0)
        {
            status = HardeningStatus.Fail;
        }
        else if (lastSearch is null)
        {
            status = HardeningStatus.Undetermined;
            evidence += wuaError is null ? string.Empty : $" (Không đọc được trạng thái WUA: {wuaError})";
        }
        else
        {
            status = DateTimeOffset.UtcNow - lastSearch.Value > TimeSpan.FromDays(14) ? HardeningStatus.Fail : HardeningStatus.Pass;
        }

        return new HardeningCheckResult("WindowsUpdate", "Phiên bản Windows & Windows Update", status, evidence,
            "Mở Lỗ hổng & Bảo mật → Windows Update để tìm và cài bản vá bảo mật còn thiếu; đảm bảo Windows Update hoạt động và máy đang dùng phiên bản Windows còn được hỗ trợ.",
            managed, null);
    }

    // ───────────────────────── Defender / AV khác ─────────────────────────
    private static HardeningCheckResult CheckDefender()
    {
        var avs = new List<(string Name, bool Enabled, bool UpToDate)>();
        string? scError = null;
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct");
            foreach (ManagementObject mo in searcher.Get())
            {
                using (mo)
                {
                    var state = Convert.ToUInt32(mo["productState"], CultureInfo.InvariantCulture);
                    avs.Add(((string)mo["displayName"], (state & 0x1000) != 0, (state & 0x10) == 0));
                }
            }
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            scError = ex.Message;
        }

        bool? defEnabled = null, defRtp = null;
        int? sigAge = null;
        string? mode = null;
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender",
                "SELECT AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureAge, AMRunningMode FROM MSFT_MpComputerStatus");
            foreach (ManagementObject mo in searcher.Get())
            {
                using (mo)
                {
                    defEnabled = mo["AntivirusEnabled"] as bool?;
                    defRtp = mo["RealTimeProtectionEnabled"] as bool?;
                    sigAge = mo["AntivirusSignatureAge"] is { } age ? Convert.ToInt32(age, CultureInfo.InvariantCulture) : null;
                    mode = mo["AMRunningMode"] as string;
                }
            }
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            // Defender không có/không đọc được: dựa vào Security Center.
        }

        var managed = PolicyValueExists(@"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware") ||
                      PolicyValueExists(@"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring");
        var others = avs.Where(a => !a.Name.Contains("Defender", StringComparison.OrdinalIgnoreCase)).ToList();
        var activeOther = others.FirstOrDefault(a => a.Enabled);
        var defOn = defEnabled == true && defRtp == true && !string.Equals(mode, "Passive Mode", StringComparison.OrdinalIgnoreCase);

        var evidence = defEnabled is null
            ? "Không đọc được trạng thái Microsoft Defender."
            : $"Microsoft Defender: {(defEnabled == true ? "bật" : "tắt")}, bảo vệ thời gian thực: {(defRtp == true ? "bật" : "tắt")}, chế độ: {mode ?? "?"}, tuổi định nghĩa virus: {(sigAge is null ? "?" : sigAge + " ngày")}.";
        if (avs.Count > 0)
        {
            evidence += " Security Center: " + string.Join("; ", avs.Select(a => $"{a.Name} ({(a.Enabled ? "đang bật" : "tắt")}, {(a.UpToDate ? "định nghĩa mới" : "định nghĩa cũ")})")) + ".";
        }
        else if (scError is not null)
        {
            evidence += " Không đọc được Windows Security Center.";
        }

        HardeningStatus status;
        string remediation;
        if (defOn)
        {
            status = sigAge is > 7 ? HardeningStatus.Fail : HardeningStatus.Pass;
            remediation = "Cập nhật định nghĩa virus: Windows Security → Virus & threat protection → Check for updates.";
        }
        else if (activeOther != default)
        {
            status = activeOther.UpToDate ? HardeningStatus.Pass : HardeningStatus.Fail;
            evidence += $" Defender tắt vì có phần mềm diệt virus khác đang bảo vệ: {activeOther.Name}.";
            remediation = $"Đảm bảo {activeOther.Name} luôn bật và cập nhật định nghĩa.";
        }
        else if (defEnabled is null && avs.Count == 0)
        {
            status = HardeningStatus.Undetermined;
            remediation = "Kiểm tra thủ công trong Windows Security.";
        }
        else
        {
            status = HardeningStatus.Fail;
            evidence += " Không phát hiện phần mềm chống mã độc nào đang bảo vệ.";
            remediation = "Bật Microsoft Defender (Windows Security → Virus & threat protection) hoặc cài một phần mềm diệt virus đáng tin cậy.";
        }

        var noProtection = status == HardeningStatus.Fail && !defOn && activeOther == default;
        return new HardeningCheckResult("Defender", "Chống mã độc (Microsoft Defender / AV khác)", status, evidence, remediation, managed, null, CriticalGap: noProtection);
    }

    // ───────────────────────── Firewall ─────────────────────────
    private static HardeningCheckResult CheckFirewall()
    {
        var profiles = new[] { ("Domain", "DomainProfile", "DomainProfile"), ("Private", "StandardProfile", "PrivateProfile"), ("Public", "PublicProfile", "PublicProfile") };
        var states = new List<(string Name, bool? On, bool Policy)>();
        foreach (var (name, local, policy) in profiles)
        {
            var pol = ReadDword(Registry.LocalMachine, $@"SOFTWARE\Policies\Microsoft\WindowsFirewall\{policy}", "EnableFirewall");
            var loc = ReadDword(Registry.LocalMachine, $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{local}", "EnableFirewall");
            var eff = pol ?? loc;
            states.Add((name, eff is null ? null : eff == 1, pol is not null));
        }

        var thirdParty = new List<string>();
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM FirewallProduct");
            foreach (ManagementObject mo in searcher.Get())
            {
                using (mo)
                {
                    var state = Convert.ToUInt32(mo["productState"], CultureInfo.InvariantCulture);
                    if ((state & 0x1000) != 0)
                    {
                        thirdParty.Add((string)mo["displayName"]);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            // không bắt buộc
        }

        var evidence = "Windows Firewall – " + string.Join(", ", states.Select(s => $"{s.Name}: {(s.On is null ? "?" : s.On.Value ? "bật" : "TẮT")}{(s.Policy ? " (GPO)" : string.Empty)}")) + ".";
        var managed = states.Any(s => s.Policy);
        HardeningStatus status;
        if (states.Any(s => s.On is null))
        {
            status = HardeningStatus.Undetermined;
        }
        else if (states.All(s => s.On == true))
        {
            status = HardeningStatus.Pass;
        }
        else if (thirdParty.Count > 0)
        {
            status = HardeningStatus.Pass;
            evidence += $" Có tường lửa khác đang bật: {string.Join(", ", thirdParty)}.";
        }
        else
        {
            status = HardeningStatus.Fail;
        }

        return new HardeningCheckResult("Firewall", "Windows Firewall (Domain / Private / Public)", status, evidence,
            "Bật Windows Firewall cho cả 3 profile: Windows Security → Firewall & network protection.", managed, null,
            CriticalGap: status == HardeningStatus.Fail && states.All(s => s.On == false));
    }

    // ───────────────────────── UAC ─────────────────────────
    private static HardeningCheckResult CheckUac(bool domainJoined)
    {
        const string key = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        var lua = ReadDword(Registry.LocalMachine, key, "EnableLUA") ?? 1;
        var consent = ReadDword(Registry.LocalMachine, key, "ConsentPromptBehaviorAdmin") ?? 5;
        var secure = ReadDword(Registry.LocalMachine, key, "PromptOnSecureDesktop") ?? 1;
        var level = lua == 0 ? "TẮT hoàn toàn" : consent switch
        {
            0 => "Không bao giờ thông báo (tự nâng quyền không hỏi)",
            2 => "Luôn thông báo",
            5 when secure == 1 => "Mặc định (thông báo khi ứng dụng thay đổi máy, làm mờ màn hình)",
            5 => "Thông báo nhưng không làm mờ màn hình",
            _ => $"Tùy chỉnh (ConsentPromptBehaviorAdmin={consent})",
        };
        var fail = lua == 0 || consent == 0;
        var evidence = $"EnableLUA={lua}, ConsentPromptBehaviorAdmin={consent}, PromptOnSecureDesktop={secure} → {level}.";
        if (domainJoined)
        {
            evidence += " Máy thuộc domain: cấu hình UAC có thể do Group Policy của tổ chức quản lý.";
        }

        return new HardeningCheckResult("Uac", "Kiểm soát tài khoản người dùng (UAC)",
            fail ? HardeningStatus.Fail : HardeningStatus.Pass, evidence,
            "Bật UAC ở mức mặc định: Control Panel → User Accounts → Change User Account Control settings.",
            domainJoined, fail && !domainJoined ? HardeningFixCodes.EnableUac : null, FixRequiresRestart: lua == 0);
    }

    // ───────────────────────── SMBv1 ─────────────────────────
    private static HardeningCheckResult CheckSmbV1()
    {
        var lm = Registry.LocalMachine;
        var serverDriver = SubKeyExists(@"SYSTEM\CurrentControlSet\Services\srv");
        var serverValue = ReadDword(lm, @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");
        var clientDriver = SubKeyExists(@"SYSTEM\CurrentControlSet\Services\mrxsmb10");
        var clientStart = ReadDword(lm, @"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start");

        var serverOn = serverDriver && serverValue != 0;
        var clientOn = clientDriver && clientStart != 4;
        var evidence = $"SMBv1 server: {(serverDriver ? $"driver srv có, LanmanServer\\Parameters\\SMB1={(serverValue?.ToString(CultureInfo.InvariantCulture) ?? "(mặc định bật)")}" : "thành phần chưa cài")}; " +
                       $"SMBv1 client: {(clientDriver ? $"driver mrxsmb10 có, Start={clientStart}" : "thành phần chưa cài")}.";
        var fail = serverOn || clientOn;
        return new HardeningCheckResult("SmbV1", "Giao thức SMBv1",
            fail ? HardeningStatus.Fail : HardeningStatus.Pass, evidence,
            "Tắt SMBv1 (giao thức cũ, bị WannaCry khai thác). Cần khởi động lại máy để có hiệu lực.",
            false, fail ? HardeningFixCodes.DisableSmbV1 : null, FixRequiresRestart: true);
    }

    // ───────────────────────── RDP ─────────────────────────
    private static HardeningCheckResult CheckRdp()
    {
        var policyDeny = ReadDword(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "fDenyTSConnections");
        var localDeny = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
        var deny = policyDeny ?? localDeny ?? 1;
        var port = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "PortNumber") ?? 3389;
        var managedRdp = policyDeny is not null;

        if (deny == 1)
        {
            return new HardeningCheckResult("Rdp", "Remote Desktop (RDP)", HardeningStatus.Pass,
                $"Remote Desktop đang TẮT (fDenyTSConnections=1{(managedRdp ? ", do GPO" : string.Empty)}).",
                "Không cần thao tác.", managedRdp, null);
        }

        var rules = ReadFirewallRules(out var policyRulesPresent);
        var (exposure, ruleEvidence) = FirewallRuleParser.EvaluateRdp(rules, port);
        var evidence = $"Remote Desktop đang BẬT, cổng TCP {port}. " +
                       (ruleEvidence.Count == 0 ? "Không có rule firewall nào cho phép kết nối vào cổng này." : string.Join("; ", ruleEvidence) + ".");
        var managed = managedRdp || policyRulesPresent;
        return exposure switch
        {
            RdpExposure.External => new HardeningCheckResult("Rdp", "Remote Desktop (RDP)", HardeningStatus.Fail,
                evidence + " Firewall cho phép kết nối RDP từ mọi địa chỉ: nếu máy có IP công cộng hoặc được mở cổng trên router thì RDP lộ ra Internet.",
                "Chặn RDP từ mạng ngoài (chỉ cho mạng nội bộ) hoặc tắt Remote Desktop nếu không dùng.",
                managed, managed ? null : HardeningFixCodes.BlockRdpExternal),
            RdpExposure.ExternalBlockedBySentinel => new HardeningCheckResult("Rdp", "Remote Desktop (RDP)", HardeningStatus.Pass,
                evidence + " Kết nối từ mạng ngoài đã bị rule chặn của SentinelLite chặn; RDP chỉ dùng được trong mạng nội bộ.",
                "Có thể hoàn tác để gỡ rule chặn.", managed, null),
            RdpExposure.LanOnly => new HardeningCheckResult("Rdp", "Remote Desktop (RDP)", HardeningStatus.Pass,
                evidence + " RDP bật trong mạng nội bộ (LAN), không cho phép từ mạng ngoài.", "Không cần thao tác.", managed, null),
            _ => new HardeningCheckResult("Rdp", "Remote Desktop (RDP)", HardeningStatus.Pass,
                evidence + " Firewall không cho phép kết nối RDP vào máy.", "Không cần thao tác.", managed, null),
        };
    }

    internal static List<FirewallRule> ReadFirewallRules(out bool policyRulesPresent)
    {
        var rules = new List<FirewallRule>();
        policyRulesPresent = false;
        foreach (var (path, isPolicy) in new[]
                 {
                     (@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules", false),
                     (@"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules", true),
                 })
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(path);
                if (key is null)
                {
                    continue;
                }

                foreach (var name in key.GetValueNames())
                {
                    if (key.GetValue(name) is string raw)
                    {
                        var rule = FirewallRuleParser.Parse(name, raw);
                        rules.Add(rule);
                        if (isPolicy && FirewallRuleParser.AppliesToTcpPort(rule, 3389))
                        {
                            policyRulesPresent = true;
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException)
            {
                // bỏ qua
            }
        }

        return rules;
    }

    // ───────────────────────── BitLocker ─────────────────────────
    private static HardeningCheckResult CheckBitLocker()
    {
        var drive = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))?.TrimEnd('\\') ?? "C:";
        int? protection = null;
        string source;
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\CIMV2\Security\MicrosoftVolumeEncryption",
                $"SELECT ProtectionStatus FROM Win32_EncryptableVolume WHERE DriveLetter='{drive}'");
            foreach (ManagementObject mo in searcher.Get())
            {
                using (mo)
                {
                    // 0 = tắt, 1 = bật, 2 = không xác định
                    protection = Convert.ToInt32(mo["ProtectionStatus"], CultureInfo.InvariantCulture) switch { 1 => 1, 0 => 2, _ => null };
                }
            }

            source = "WMI Win32_EncryptableVolume";
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            protection = ReadBitLockerShellProperty(drive);
            source = "thuộc tính Shell System.Volume.BitLockerProtection";
        }

        var (status, text) = protection switch
        {
            1 or 6 => (HardeningStatus.Pass, "đang BẬT"),
            2 => (HardeningStatus.Fail, "TẮT"),
            3 => (HardeningStatus.Fail, "đang mã hóa"),
            4 => (HardeningStatus.Fail, "đang giải mã"),
            5 => (HardeningStatus.Fail, "bật nhưng TẠM DỪNG bảo vệ"),
            _ => (HardeningStatus.Undetermined, "không xác định / edition Windows hoặc ổ đĩa không hỗ trợ BitLocker"),
        };
        return new HardeningCheckResult("BitLocker", $"Mã hóa ổ hệ thống {drive} (BitLocker)", status,
            $"BitLocker trên {drive}: {text} (nguồn: {source}).",
            "Bật BitLocker/Device Encryption cho ổ hệ thống (chỉ báo cáo – SentinelLite không tự bật). Lưu khóa khôi phục an toàn trước khi bật.",
            false, null);
    }

    private static int? ReadBitLockerShellProperty(string drive)
    {
        int? value = null;
        var t = new Thread(() =>
        {
            try
            {
                dynamic shell = ComDispatch.Create("Shell.Application");
                try
                {
                    object? v = shell.NameSpace(drive + "\\").Self.ExtendedProperty("System.Volume.BitLockerProtection");
                    value = v is null ? null : Convert.ToInt32(v, CultureInfo.InvariantCulture);
                }
                finally
                {
                    ComDispatch.Release(shell);
                }
            }
            catch (Exception ex) when (ex is COMException or InvalidOperationException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException or InvalidCastException)
            {
                value = null;
            }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        return t.Join(TimeSpan.FromSeconds(5)) ? value : null;
    }

    // ───────────────────────── Secure Boot ─────────────────────────
    private static HardeningCheckResult CheckSecureBoot()
    {
        var uefi = Native.Kernel32.GetFirmwareType(out var fw) ? fw : 0u; // 1 = BIOS, 2 = UEFI
        if (uefi == 1)
        {
            return new HardeningCheckResult("SecureBoot", "Secure Boot", HardeningStatus.Fail,
                "Máy khởi động bằng BIOS legacy – không hỗ trợ Secure Boot.",
                "Chuyển firmware sang UEFI và bật Secure Boot (chỉ báo cáo – SentinelLite không tự sửa).", false, null);
        }

        var enabled = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled");
        var (status, text) = enabled switch
        {
            1 => (HardeningStatus.Pass, "đang BẬT"),
            0 => (HardeningStatus.Fail, "TẮT"),
            _ => (HardeningStatus.Undetermined, "không đọc được"),
        };
        return new HardeningCheckResult("SecureBoot", "Secure Boot", status,
            $"Firmware: {(uefi == 2 ? "UEFI" : "không xác định")}; Secure Boot {text}.",
            "Bật Secure Boot trong cài đặt UEFI/BIOS (chỉ báo cáo – SentinelLite không tự sửa).", false, null);
    }

    // ───────────────────────── helpers ─────────────────────────
    private static int? ReadDword(RegistryKey root, string path, string name)
    {
        try
        {
            using var k = root.OpenSubKey(path);
            return k?.GetValue(name) is int v ? v : null;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static bool SubKeyExists(string path)
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(path);
            return k is not null;
        }
        catch (System.Security.SecurityException)
        {
            return true; // tồn tại nhưng không đọc được
        }
    }

    private static bool PolicyValueExists(string path, string name)
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(path);
            return k?.GetValue(name) is not null;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static DateTimeOffset? ToDate(object? v) => v is DateTime d && d.Year > 1601 ? new DateTimeOffset(DateTime.SpecifyKind(d, DateTimeKind.Utc)) : null;

    private static string Fmt(DateTimeOffset? d) => d is null ? "không rõ" : d.Value.ToLocalTime().ToString("HH:mm dd/MM/yyyy", CultureInfo.InvariantCulture);
}
