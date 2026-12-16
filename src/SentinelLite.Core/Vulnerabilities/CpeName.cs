namespace SentinelLite.Core.Vulnerabilities;

/// <summary>CPE 2.3 dạng formatted string (<c>cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other</c>).</summary>
public sealed record CpeName(
    string Part,
    string Vendor,
    string Product,
    string Version,
    string Update,
    string Edition,
    string Language,
    string SwEdition,
    string TargetSw,
    string TargetHw,
    string Other)
{
    public const string Any = "*";
    public const string NotApplicable = "-";

    /// <summary>Tách theo dấu ':' không bị escape (<c>\:</c>). Giữ nguyên dạng escape của từng trường.</summary>
    public static bool TryParse(string? value, out CpeName? cpe)
    {
        cpe = null;
        if (value is null || !value.StartsWith("cpe:2.3:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var fields = new List<string>(13);
        var start = 0;
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '\\')
            {
                i++; // bỏ qua ký tự được escape
                continue;
            }

            if (value[i] == ':')
            {
                fields.Add(value[start..i]);
                start = i + 1;
            }
        }

        fields.Add(value[start..]);
        if (fields.Count != 13 || fields.Skip(2).Any(f => f.Length == 0))
        {
            return false;
        }

        cpe = new CpeName(fields[2], fields[3], fields[4], fields[5], fields[6], fields[7], fields[8], fields[9], fields[10], fields[11], fields[12]);
        return true;
    }

    public static bool IsWildcard(string field) => field is Any;

    public static bool IsSpecific(string field) => field is not Any and not NotApplicable;

    /// <summary>Cùng part + vendor + product (không phân biệt hoa thường, so dạng escape).</summary>
    public bool SameProduct(CpeName other) =>
        other is not null &&
        string.Equals(Part, other.Part, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(Vendor, other.Vendor, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(Product, other.Product, StringComparison.OrdinalIgnoreCase);

    /// <summary>Bỏ escape để hiển thị (<c>notepad\+\+</c> → <c>notepad++</c>).</summary>
    public static string Unescape(string field) => field.Replace("\\", string.Empty, StringComparison.Ordinal);
}
