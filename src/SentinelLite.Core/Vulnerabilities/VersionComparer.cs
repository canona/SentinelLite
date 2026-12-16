using System.Globalization;
using System.Numerics;

namespace SentinelLite.Core.Vulnerabilities;

/// <summary>
/// So sánh phiên bản theo đoạn: tách thành chuỗi số/chữ liên tiếp (<c>8u421</c> → [8, "u", 421]), bỏ dấu phân cách
/// (<c>. - _ + space</c>). Số so theo giá trị, chữ so ordinal không phân biệt hoa thường; đoạn thiếu = 0.
/// Chữ đứng ở vị trí đối phương là số được coi là NHỎ hơn (bản thử nghiệm: <c>1.0beta</c> &lt; <c>1.0</c> &lt; <c>1.0.1</c>).
/// </summary>
public sealed class VersionComparer : IComparer<string>
{
    public static readonly VersionComparer Instance = new();

    public static bool TryParse(string? version, out IReadOnlyList<object> segments)
    {
        var list = new List<object>();
        segments = list;
        if (string.IsNullOrWhiteSpace(version))
        {
            return false;
        }

        var s = version.Trim();
        if (s.Length > 1 && (s[0] is 'v' or 'V') && char.IsAsciiDigit(s[1]))
        {
            s = s[1..];
        }

        var i = 0;
        while (i < s.Length)
        {
            var c = s[i];
            if (char.IsAsciiDigit(c))
            {
                var start = i;
                while (i < s.Length && char.IsAsciiDigit(s[i]))
                {
                    i++;
                }

                list.Add(BigInteger.Parse(s.AsSpan(start, i - start), NumberStyles.None, CultureInfo.InvariantCulture));
            }
            else if (char.IsAsciiLetter(c))
            {
                var start = i;
                while (i < s.Length && char.IsAsciiLetter(s[i]))
                {
                    i++;
                }

                list.Add(s[start..i].ToLowerInvariant());
            }
            else if (c is '.' or '-' or '_' or '+' or ' ' or ',')
            {
                i++;
            }
            else
            {
                return false; // ký tự lạ → không so được, không đoán
            }
        }

        return list.Count > 0 && list[0] is BigInteger;
    }

    public int Compare(string? x, string? y)
    {
        var okX = TryParse(x, out var a);
        var okY = TryParse(y, out var b);
        if (!okX || !okY)
        {
            throw new FormatException($"Không so sánh được phiên bản '{x}' với '{y}'.");
        }

        return CompareSegments(a, b);
    }

    /// <summary>So sánh an toàn: null nếu một bên không phân tích được.</summary>
    public static int? TryCompare(string? x, string? y) =>
        TryParse(x, out var a) && TryParse(y, out var b) ? CompareSegments(a, b) : null;

    private static int CompareSegments(IReadOnlyList<object> a, IReadOnlyList<object> b)
    {
        var n = Math.Max(a.Count, b.Count);
        for (var i = 0; i < n; i++)
        {
            var sa = i < a.Count ? a[i] : BigInteger.Zero;
            var sb = i < b.Count ? b[i] : BigInteger.Zero;
            var c = (sa, sb) switch
            {
                (BigInteger na, BigInteger nb) => na.CompareTo(nb),
                (string ta, string tb) => string.CompareOrdinal(ta, tb),
                (string, BigInteger) => -1,
                _ => 1,
            };
            if (c != 0)
            {
                return Math.Sign(c);
            }
        }

        return 0;
    }
}
