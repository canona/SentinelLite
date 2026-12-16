namespace SentinelLite.Core.Model;

/// <summary>Một lý do cộng điểm rủi ro, hiển thị nguyên văn cho người dùng.</summary>
public sealed record RiskReason(string Code, int Points, string Description);

public sealed record RiskAssessment(int Score, RiskLevel Level, IReadOnlyList<RiskReason> Reasons, bool CappedAsTrustedSystem)
{
    public static RiskLevel LevelFromScore(int score) => score switch
    {
        < 10 => RiskLevel.Safe,
        < 30 => RiskLevel.Low,
        < 60 => RiskLevel.Medium,
        < 90 => RiskLevel.High,
        _ => RiskLevel.Critical,
    };
}

/// <summary>Kết quả cuối cho một đối tượng sau khi chấm điểm và đối chiếu whitelist.</summary>
public sealed record Finding(
    AutorunItem Item,
    FileIdentity? File,
    SignatureInfo Signature,
    RiskAssessment Risk,
    bool IsWhitelisted,
    string? WhitelistNote);
