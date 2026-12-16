using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;

namespace SentinelLite.Core.Risk;

/// <summary>
/// Chấm điểm rủi ro cộng dồn, trả từng lý do để hiển thị cho người dùng.
/// Trọng số nằm ở đây (trung lập); tri thức riêng OS lấy từ <see cref="IPlatformSecurityProfile"/>.
/// </summary>
/// <remarks>
/// Trần "chữ ký hợp lệ của nhà phát hành OS + đường dẫn hệ thống chuẩn ⇒ tối đa 10" chỉ áp cho các lý do VỀ FILE.
/// Điểm hành vi command-line (+30) cộng SAU trần: mọi mẫu đáng ngờ trong đặc tả (powershell -enc, mshta, rundll32,
/// certutil) đều là binary hợp lệ của Microsoft trong System32 – nếu trần áp lên cả hành vi, luật đó không bao giờ có tác dụng.
/// </remarks>
public sealed class RiskEngine
{
    public const int InvalidSignaturePoints = 60;
    public const int UnsignedPoints = 30;
    public const int UnknownSignaturePoints = 10;
    public const int UserWritablePathPoints = 25;
    public const int MasqueradePoints = 50;
    public const int PrivilegedUserPathPoints = 40;
    public const int SuspiciousCommandLinePoints = 30;
    public const int TrustedSystemCap = 10;

    private readonly IPlatformSecurityProfile _profile;

    public RiskEngine(IPlatformSecurityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        _profile = profile;
    }

    public IPlatformSecurityProfile Profile => _profile;

    public RiskAssessment Assess(AutorunItem item, SignatureInfo signature)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(signature);

        var fileReasons = new List<RiskReason>();
        var path = item.EffectiveBinaryPath;

        switch (signature.Status)
        {
            case SignatureStatus.Invalid:
                fileReasons.Add(new("SIG_INVALID", InvalidSignaturePoints,
                    $"Chữ ký số KHÔNG hợp lệ (file có thể đã bị sửa){Suffix(signature.Detail)}."));
                break;
            case SignatureStatus.Unsigned:
                fileReasons.Add(new("SIG_UNSIGNED", UnsignedPoints, "File không có chữ ký số."));
                break;
            case SignatureStatus.Unknown when !signature.NotAccessible && path is not null:
                fileReasons.Add(new("SIG_UNKNOWN", UnknownSignaturePoints,
                    $"Không kiểm tra được chữ ký số{Suffix(signature.Detail)}."));
                break;
        }

        if (path is not null)
        {
            if (_profile.IsUserWritableLocation(path))
            {
                fileReasons.Add(new("PATH_USER_WRITABLE", UserWritablePathPoints,
                    "Chạy từ thư mục người dùng ghi được (Temp/AppData/Public/Downloads)."));
            }

            var name = FileNameWithoutExtension(item.ExecutablePath ?? path);
            if (name is not null && _profile.SystemProcessNames.Contains(name) &&
                !_profile.IsLegitimateSystemProcessLocation(name, item.ExecutablePath ?? path))
            {
                fileReasons.Add(new("NAME_MASQUERADE", MasqueradePoints,
                    $"Mang tên tiến trình hệ thống '{name}' nhưng nằm ngoài thư mục hệ thống hợp lệ."));
            }

            if (item.Kind is AutorunKind.Service or AutorunKind.ScheduledTask &&
                _profile.IsPrivilegedAccount(item.RunAs) && _profile.IsUserControlledLocation(path))
            {
                fileReasons.Add(new("SYSTEM_USER_PATH", PrivilegedUserPathPoints,
                    "Chạy bằng tài khoản đặc quyền cao nhất nhưng file nằm ở thư mục người dùng ghi được."));
            }
        }

        var fileScore = fileReasons.Sum(r => r.Points);
        var capped = false;
        if (signature.IsValid && signature.IsOsVendorSigner && path is not null && _profile.IsStandardSystemLocation(path) &&
            fileScore > TrustedSystemCap)
        {
            fileScore = TrustedSystemCap;
            capped = true;
        }

        var reasons = new List<RiskReason>(fileReasons);
        var score = fileScore;
        if (item.CommandLineMasked is { Length: > 0 } cmd && item.CommandLineUnavailableReason is null)
        {
            var matches = _profile.MatchSuspiciousCommandLine(cmd);
            if (matches.Count > 0)
            {
                reasons.Add(new("CMD_SUSPICIOUS", SuspiciousCommandLinePoints,
                    "Command-line chứa mẫu đáng ngờ: " + string.Join("; ", matches) + "."));
                score += SuspiciousCommandLinePoints;
            }
        }

        if (capped)
        {
            reasons.Add(new("TRUSTED_SYSTEM_CAP", 0,
                $"Chữ ký hợp lệ của nhà phát hành hệ điều hành tại thư mục hệ thống: điểm về file giới hạn tối đa {TrustedSystemCap}."));
        }

        return new RiskAssessment(score, RiskAssessment.LevelFromScore(score), reasons, capped);
    }

    private static string Suffix(string? detail) => string.IsNullOrWhiteSpace(detail) ? string.Empty : $" – {detail}";

    private static string? FileNameWithoutExtension(string path)
    {
        var file = Path.GetFileNameWithoutExtension(path);
        return string.IsNullOrEmpty(file) ? null : file.ToLowerInvariant();
    }
}
