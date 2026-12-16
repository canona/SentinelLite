using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SentinelLite.Infrastructure.Windows.Elevation;

/// <summary>Tùy chọn JSON CHẶT dùng chung cho file lệnh và file kết quả.</summary>
public static class ElevationJson
{
    public const int MaxFileBytes = 64 * 1024;

    public static readonly JsonSerializerOptions Options = Create();

    private static JsonSerializerOptions Create()
    {
        var o = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            AllowDuplicateProperties = false,
            AllowTrailingCommas = false,
            ReadCommentHandling = JsonCommentHandling.Disallow,
            NumberHandling = JsonNumberHandling.Strict,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            MaxDepth = 8,
        };
        // Enum chỉ nhận đúng TÊN (phân biệt hoa thường); số, chuỗi số và tổ hợp "A, B" đều bị từ chối.
        o.Converters.Add(new StrictEnumConverterFactory());
        o.MakeReadOnly(populateMissingResolver: true);
        return o;
    }
}

/// <summary>Enum ↔ đúng tên thành viên đã định nghĩa. Không nhận số, không phân biệt sai hoa thường, không nhận tổ hợp cờ.</summary>
internal sealed class StrictEnumConverterFactory : JsonConverterFactory
{
    public override bool CanConvert(Type typeToConvert) => typeToConvert.IsEnum;

    public override JsonConverter CreateConverter(Type typeToConvert, JsonSerializerOptions options) =>
        (JsonConverter)Activator.CreateInstance(typeof(StrictEnumConverter<>).MakeGenericType(typeToConvert))!;

    private sealed class StrictEnumConverter<T> : JsonConverter<T>
        where T : struct, Enum
    {
        private static readonly Dictionary<string, T> ByName = Enum.GetValues<T>().ToDictionary(v => v.ToString(), StringComparer.Ordinal);

        public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType != JsonTokenType.String || reader.GetString() is not { } name || !ByName.TryGetValue(name, out var value))
            {
                throw new JsonException($"Giá trị không hợp lệ cho {typeof(T).Name}.");
            }

            return value;
        }

        public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
        {
            ArgumentNullException.ThrowIfNull(writer);
            if (!Enum.IsDefined(value))
            {
                throw new JsonException($"Giá trị không hợp lệ cho {typeof(T).Name}.");
            }

            writer.WriteStringValue(value.ToString());
        }
    }
}

public sealed record ParsedRequest(ElevatedActionRequest? Request, int ExitCode, string? Error)
{
    public bool IsValid => ExitCode == ElevatedExitCodes.Success;
}

/// <summary>
/// Kiểm tra file lệnh KHÔNG tin cậy: JSON chặt (trường lạ/trùng/enum số → từ chối), schema version,
/// nonce, allowlist hành động, đúng bộ tham số cho từng hành động, giá trị hợp lệ, hạn 2 phút.
/// </summary>
public static partial class ElevatedRequestParser
{
    public static readonly TimeSpan AllowedClockSkew = TimeSpan.FromSeconds(30);
    public const int MaxUpdateIds = 100;

    private static readonly Dictionary<ElevatedActionKind, string[]> RequiredFields = new()
    {
        [ElevatedActionKind.KillProcess] = [nameof(ElevatedActionRequest.ProcessId), nameof(ElevatedActionRequest.ProcessStartTimeFileTimeUtc), nameof(ElevatedActionRequest.ProcessImagePath)],
        [ElevatedActionKind.StopService] = [nameof(ElevatedActionRequest.ServiceName)],
        [ElevatedActionKind.DisableService] = [nameof(ElevatedActionRequest.ServiceName)],
        [ElevatedActionKind.RestoreService] = [nameof(ElevatedActionRequest.ServiceName), nameof(ElevatedActionRequest.ServiceStartType)],
        [ElevatedActionKind.ApplyHardening] = [nameof(ElevatedActionRequest.Hardening)],
        [ElevatedActionKind.RollbackHardening] = [nameof(ElevatedActionRequest.Hardening), nameof(ElevatedActionRequest.BackupFile)],
        [ElevatedActionKind.CloseTcpConnection] =
        [
            nameof(ElevatedActionRequest.ProcessId), nameof(ElevatedActionRequest.LocalAddress), nameof(ElevatedActionRequest.LocalPort),
            nameof(ElevatedActionRequest.RemoteAddress), nameof(ElevatedActionRequest.RemotePort),
        ],
        [ElevatedActionKind.InstallWindowsUpdates] = [nameof(ElevatedActionRequest.UpdateIds)],
    };

    [GeneratedRegex(@"^[A-Za-z0-9_-]{43}$", RegexOptions.CultureInvariant)]
    public static partial Regex NonceRegex();

    [GeneratedRegex(@"^[^\\/\x00-\x1F]{1,256}$", RegexOptions.CultureInvariant)]
    private static partial Regex ServiceNameRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}\.json$", RegexOptions.CultureInvariant)]
    private static partial Regex BackupFileNameRegex();

    public static ParsedRequest Parse(ReadOnlySpan<byte> json, DateTimeOffset utcNow)
    {
        if (json.Length == 0 || json.Length > ElevationJson.MaxFileBytes)
        {
            return Invalid("Kích thước file lệnh không hợp lệ.");
        }

        ElevatedActionRequest? r;
        try
        {
            r = JsonSerializer.Deserialize<ElevatedActionRequest>(json, ElevationJson.Options);
        }
        catch (JsonException ex)
        {
            return Invalid("JSON không đúng schema: " + ex.Message);
        }
        catch (NotSupportedException ex)
        {
            return Invalid("JSON không đúng schema: " + ex.Message);
        }

        if (r is null)
        {
            return Invalid("File lệnh rỗng.");
        }

        if (r.SchemaVersion != ElevatedActionRequest.CurrentSchemaVersion)
        {
            return Invalid($"Schema version {r.SchemaVersion} không được hỗ trợ.");
        }

        if (r.Nonce is null || !NonceRegex().IsMatch(r.Nonce))
        {
            return Invalid("Nonce không hợp lệ.");
        }

        // Từ đây đã có nonce hợp lệ: trả kèm request để tiến trình elevated ghi được file kết quả.
        if (!Enum.IsDefined(r.Action) || !RequiredFields.TryGetValue(r.Action, out var required))
        {
            return new(r, ElevatedExitCodes.InvalidRequest, "Hành động không nằm trong allowlist.");
        }

        var present = PresentFields(r).ToHashSet(StringComparer.Ordinal);
        if (!present.SetEquals(required))
        {
            var extra = present.Except(required, StringComparer.Ordinal).ToList();
            var missing = required.Except(present, StringComparer.Ordinal).ToList();
            return new(r, ElevatedExitCodes.InvalidRequest,
                $"Tham số không khớp hành động {r.Action}" +
                (missing.Count > 0 ? $"; thiếu: {string.Join(", ", missing)}" : string.Empty) +
                (extra.Count > 0 ? $"; thừa: {string.Join(", ", extra)}" : string.Empty) + ".");
        }

        if (ValidateValues(r) is { } valueError)
        {
            return new(r, ElevatedExitCodes.InvalidRequest, valueError);
        }

        if (r.CreatedUtc > utcNow + AllowedClockSkew)
        {
            return new(r, ElevatedExitCodes.InvalidRequest, "Thời điểm tạo lệnh ở tương lai.");
        }

        if (utcNow - r.CreatedUtc > ElevatedActionRequest.MaxAge)
        {
            return new(r, ElevatedExitCodes.Expired, "Lệnh đã hết hạn (quá 2 phút).");
        }

        return new(r, ElevatedExitCodes.Success, null);
    }

    private static ParsedRequest Invalid(string error) => new(null, ElevatedExitCodes.InvalidRequest, error);

    private static IEnumerable<string> PresentFields(ElevatedActionRequest r)
    {
        if (r.ProcessId is not null) yield return nameof(r.ProcessId);
        if (r.ProcessStartTimeFileTimeUtc is not null) yield return nameof(r.ProcessStartTimeFileTimeUtc);
        if (r.ProcessImagePath is not null) yield return nameof(r.ProcessImagePath);
        if (r.ServiceName is not null) yield return nameof(r.ServiceName);
        if (r.ServiceStartType is not null) yield return nameof(r.ServiceStartType);
        if (r.Hardening is not null) yield return nameof(r.Hardening);
        if (r.BackupFile is not null) yield return nameof(r.BackupFile);
        if (r.LocalAddress is not null) yield return nameof(r.LocalAddress);
        if (r.LocalPort is not null) yield return nameof(r.LocalPort);
        if (r.RemoteAddress is not null) yield return nameof(r.RemoteAddress);
        if (r.RemotePort is not null) yield return nameof(r.RemotePort);
        if (r.UpdateIds is not null) yield return nameof(r.UpdateIds);
    }

    private static string? ValidateValues(ElevatedActionRequest r)
    {
        if (r.ProcessId is { } pid && pid <= 0)
        {
            return "PID không hợp lệ.";
        }

        if (r.ProcessStartTimeFileTimeUtc is { } st && st <= 0)
        {
            return "Thời điểm khởi động tiến trình không hợp lệ.";
        }

        if (r.ProcessImagePath is { } img && (img.Length > 32767 || img.Any(char.IsControl) || !IsLocalFullPath(img)))
        {
            return "Đường dẫn tiến trình không hợp lệ.";
        }

        if (r.ServiceName is { } svc && !ServiceNameRegex().IsMatch(svc))
        {
            return "Tên dịch vụ không hợp lệ.";
        }

        if (r.ServiceStartType is { } stt && !ServiceStartTypes.All.Contains(stt))
        {
            return "Start type không hợp lệ.";
        }

        if (r.Hardening is { } h && !Enum.IsDefined(h))
        {
            return "Mã hardening không nằm trong allowlist.";
        }

        if (r.BackupFile is { } bf &&
            (bf.Length > 1024 || bf.Any(char.IsControl) || !IsLocalFullPath(bf) || !BackupFileNameRegex().IsMatch(Path.GetFileName(bf)) ||
             !string.Equals(Path.GetFileName(Path.GetDirectoryName(bf)), "Backups", StringComparison.OrdinalIgnoreCase)))
        {
            return "File backup không hợp lệ (phải là file .json trong thư mục Backups của SentinelLite).";
        }

        if (r.LocalAddress is { } la && !IsIPv4(la))
        {
            return "Địa chỉ cục bộ không hợp lệ (chỉ hỗ trợ IPv4).";
        }

        if (r.RemoteAddress is { } ra && !IsIPv4(ra))
        {
            return "Địa chỉ từ xa không hợp lệ (chỉ hỗ trợ IPv4).";
        }

        if (r.LocalPort is { } lp && lp is < 1 or > 65535)
        {
            return "Cổng cục bộ không hợp lệ.";
        }

        if (r.RemotePort is { } rp && rp is < 1 or > 65535)
        {
            return "Cổng từ xa không hợp lệ.";
        }

        if (r.UpdateIds is { } ids &&
            (ids.Count is 0 or > MaxUpdateIds || ids.Any(i => i is null || !Guid.TryParseExact(i, "D", out _)) || ids.Distinct(StringComparer.OrdinalIgnoreCase).Count() != ids.Count))
        {
            return "Danh sách bản cập nhật không hợp lệ.";
        }

        return null;
    }

    /// <summary>Đường dẫn tuyệt đối trên ổ đĩa cục bộ (C:\...), không UNC, không \\?\ hay \\.\.</summary>
    internal static bool IsLocalFullPath(string path) =>
        path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\' && Path.IsPathFullyQualified(path) &&
        !path.Contains("\\..\\", StringComparison.Ordinal) && !path.EndsWith("\\..", StringComparison.Ordinal);

    private static bool IsIPv4(string s) =>
        IPAddress.TryParse(s, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork &&
        string.Equals(ip.ToString(), s, StringComparison.Ordinal);
}
