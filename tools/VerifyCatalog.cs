#:project ../src/SentinelLite.Core/SentinelLite.Core.csproj
#:property TargetFramework=net10.0-windows
#:property PublishAot=false

// Công cụ kiểm chứng product-catalog.json (chạy trên máy build, KHÔNG đóng gói vào app).
//   dotnet run tools/VerifyCatalog.cs -- [--catalog catalog/product-catalog.json] [--report docs/catalog-verification-report.md] [--skip-cpe] [--skip-winget] [--skip-url]
// - Winget ID: `winget show --id <id> --exact` (ArgumentList, không nối chuỗi shell) → exit 0 mới coi là kiểm chứng.
// - CPE: NVD CPE API 2.0 (cpeMatchString) phải tồn tại, và (còn mục không deprecated hoặc CVE API virtualMatchString > 0).
// - URL: HTTPS GET, theo redirect, mã < 400 và đích cuối vẫn HTTPS.
// Ghi verification (verified/source/verifiedDate/status) vào catalog và xuất báo cáo Markdown làm bằng chứng.

using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using SentinelLite.Core.Catalog;

var catalogPath = "catalog/product-catalog.json";
var reportPath = "docs/catalog-verification-report.md";
bool skipCpe = false, skipWinget = false, skipUrl = false;
for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--catalog": catalogPath = args[++i]; break;
        case "--report": reportPath = args[++i]; break;
        case "--skip-cpe": skipCpe = true; break;
        case "--skip-winget": skipWinget = true; break;
        case "--skip-url": skipUrl = true; break;
        default: Console.Error.WriteLine($"Tham số lạ: {args[i]}"); return 2;
    }
}

var catalog = ProductCatalogLoader.Parse(await File.ReadAllTextAsync(catalogPath));
var today = DateOnly.FromDateTime(DateTime.Now);
var nowText = DateTime.Now.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

using var http = new HttpClient(new SocketsHttpHandler
{
    AllowAutoRedirect = true,
    MaxAutomaticRedirections = 10,
    AutomaticDecompression = DecompressionMethods.All,
})
{ Timeout = TimeSpan.FromSeconds(30) };
http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) SentinelLite-CatalogVerifier/1.0");

var nvdGate = new NvdGate(TimeSpan.FromSeconds(6.5)); // không key: 5 request / 30 giây
var rows = new List<string>();
var updated = new List<CatalogProduct>();

foreach (var p in catalog.Products)
{
    Console.WriteLine($"== {p.Id}");
    var v = p.Verification;
    FieldVerification? cpeV = v.Cpe, urlV = v.Url;
    FieldVerification? wingetV = v.Packages is { } pk0 && pk0.TryGetValue("winget", out var w0) ? w0 : null;

    if (!skipCpe && p.Cpe is not null)
    {
        cpeV = await VerifyCpeAsync(http, nvdGate, p.Cpe);
        Console.WriteLine($"   CPE    {(cpeV.Verified ? "OK " : "NO ")} {cpeV.Source}");
    }

    if (!skipWinget)
    {
        var ids = ProductCatalogLoader.EnumeratePackageIds(p).Where(x => x.Manager == "winget").Select(x => x.Id).ToList();
        if (ids.Count > 0)
        {
            var results = new List<(string Id, bool Ok, string Detail)>();
            foreach (var id in ids)
            {
                var (ok, detail) = await VerifyWingetAsync(id);
                results.Add((id, ok, detail));
                Console.WriteLine($"   WINGET {(ok ? "OK " : "NO ")} {id}: {detail}");
            }

            var allOk = results.All(r => r.Ok);
            wingetV = new FieldVerification
            {
                Verified = allOk,
                Source = string.Join("; ", results.Select(r => $"winget show --id {r.Id} --exact → {r.Detail}")),
            };
        }
    }

    if (!skipUrl && p.OfficialUrl is not null)
    {
        urlV = await VerifyUrlAsync(http, p.OfficialUrl);
        Console.WriteLine($"   URL    {(urlV.Verified ? "OK " : "NO ")} {urlV.Source}");
    }

    var draft = p with
    {
        Verification = new CatalogVerification
        {
            Status = "unverified",
            VerifiedDate = today,
            Cpe = cpeV,
            // Máy build Windows chỉ kiểm chứng được winget; trình quản lý gói khác giữ nguyên kết quả cũ.
            Packages = MergePackages(v.Packages, wingetV),
            Url = urlV,
        },
    };
    var status = ProductCatalogLoader.ComputeStatus(draft);
    draft = draft with { Verification = draft.Verification with { Status = status } };
    updated.Add(draft);

    rows.Add($"| {p.Id} | {Cell(p.Cpe, cpeV)} | {CellIds(p, wingetV)} | {Cell(p.OfficialUrl, urlV)} | **{status}** |");
}

var newCatalog = catalog with { Products = updated };
var issues = ProductCatalogLoader.Validate(newCatalog);
foreach (var issue in issues)
{
    Console.Error.WriteLine($"[{(issue.IsError ? "LỖI" : "CẢNH BÁO")}] {issue.ProductId}: {issue.Message}");
}

if (issues.Any(i => i.IsError))
{
    Console.Error.WriteLine("Catalog sau kiểm chứng không hợp lệ – không ghi đè.");
    return 1;
}

await File.WriteAllTextAsync(catalogPath, ProductCatalogLoader.Serialize(newCatalog).ReplaceLineEndings("\n") + "\n", new UTF8Encoding(false));

var sb = new StringBuilder();
sb.AppendLine("# Báo cáo kiểm chứng product-catalog.json");
sb.AppendLine();
sb.AppendLine(CultureInfo.InvariantCulture, $"- Thời điểm chạy: {nowText} (giờ máy build)");
sb.AppendLine(CultureInfo.InvariantCulture, $"- Lệnh: `dotnet run tools/VerifyCatalog.cs` (catalog {catalog.CatalogVersion})");
sb.AppendLine("- CPE: NVD CPE API 2.0 `cpes/2.0?cpeMatchString=<cpe>` phải có kết quả, và (còn mục không deprecated hoặc NVD CVE API `cves/2.0?virtualMatchString=<cpe>` có CVE tham chiếu).");
sb.AppendLine("- Winget: `winget show --id <id> --exact --accept-source-agreements --disable-interactivity` – đạt khi mã thoát 0.");
sb.AppendLine("- URL: HTTPS GET theo redirect – đạt khi mã HTTP < 400 và đích cuối vẫn HTTPS.");
sb.AppendLine("- Trường không đạt bị giữ `verified: false`: CPE chưa kiểm chứng → tối đa Probable; Winget chưa kiểm chứng → không có nút Vá ngay; URL chưa kiểm chứng → không có nút mở trang tải.");
sb.AppendLine();
sb.AppendLine("| Sản phẩm | CPE | Winget | URL | Trạng thái |");
sb.AppendLine("|---|---|---|---|---|");
foreach (var r in rows) sb.AppendLine(r);
sb.AppendLine();
sb.AppendLine("This product uses the NVD API but is not endorsed or certified by the NVD.");
Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(reportPath))!);
await File.WriteAllTextAsync(reportPath, sb.ToString().ReplaceLineEndings("\n"), new UTF8Encoding(false));

Console.WriteLine($"Đã cập nhật {catalogPath} và {reportPath}.");
Console.WriteLine($"verified={updated.Count(x => x.Verification.Status == "verified")} partial={updated.Count(x => x.Verification.Status == "partial")} unverified={updated.Count(x => x.Verification.Status == "unverified")}");
return 0;

static string Cell(string? value, FieldVerification? v) =>
    value is null ? "—" : $"{(v?.Verified == true ? "✅" : "❌")} `{value}`";

static IReadOnlyDictionary<string, FieldVerification>? MergePackages(IReadOnlyDictionary<string, FieldVerification>? old, FieldVerification? winget)
{
    var d = old is null ? new Dictionary<string, FieldVerification>(StringComparer.Ordinal) : new Dictionary<string, FieldVerification>(old, StringComparer.Ordinal);
    if (winget is not null)
    {
        d["winget"] = winget;
    }

    return d.Count == 0 ? null : d;
}

static string CellIds(CatalogProduct p, FieldVerification? v)
{
    var ids = ProductCatalogLoader.EnumeratePackageIds(p).Where(x => x.Manager == "winget").Select(x => x.Id).ToList();
    return ids.Count == 0 ? "—" : $"{(v?.Verified == true ? "✅" : "❌")} `{string.Join("`, `", ids)}`";
}

static async Task<FieldVerification> VerifyCpeAsync(HttpClient http, NvdGate gate, string cpe)
{
    // (1) CPE dictionary: phải tồn tại. (2) CVE API virtualMatchString: số CVE đang tham chiếu CPE.
    // Đạt khi tồn tại trong dictionary VÀ (còn mục không deprecated HOẶC đang được CVE tham chiếu).
    var dict = await NvdGetAsync(http, gate,
        "https://services.nvd.nist.gov/rest/json/cpes/2.0?resultsPerPage=50&cpeMatchString=" + Uri.EscapeDataString(cpe));
    if (dict.Error is not null)
    {
        return new FieldVerification { Verified = false, Source = dict.Error };
    }

    int total, active;
    using (var doc = JsonDocument.Parse(dict.Body!))
    {
        total = doc.RootElement.GetProperty("totalResults").GetInt32();
        active = doc.RootElement.GetProperty("products").EnumerateArray()
            .Count(x => !x.GetProperty("cpe").GetProperty("deprecated").GetBoolean());
    }

    var cves = await NvdGetAsync(http, gate,
        "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1&virtualMatchString=" + Uri.EscapeDataString(cpe));
    if (cves.Error is not null)
    {
        return new FieldVerification { Verified = false, Source = $"CPE dictionary totalResults={total}; " + cves.Error };
    }

    int cveTotal;
    using (var doc = JsonDocument.Parse(cves.Body!))
    {
        cveTotal = doc.RootElement.GetProperty("totalResults").GetInt32();
    }

    return new FieldVerification
    {
        Verified = total > 0 && (active > 0 || cveTotal > 0),
        Source = $"NVD CPE dictionary cpeMatchString → totalResults={total} (không-deprecated trong trang đầu={active}); NVD CVE API virtualMatchString → totalResults={cveTotal}",
    };
}

static async Task<(string? Body, string? Error)> NvdGetAsync(HttpClient http, NvdGate gate, string url)
{
    for (var attempt = 1; attempt <= 4; attempt++)
    {
        await gate.WaitAsync();
        try
        {
            using var resp = await http.GetAsync(url);
            if (resp.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable)
            {
                await Task.Delay(TimeSpan.FromSeconds(10 * attempt));
                continue;
            }

            return resp.IsSuccessStatusCode
                ? (await resp.Content.ReadAsStringAsync(), null)
                : (null, $"NVD API HTTP {(int)resp.StatusCode}");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            if (attempt == 4)
            {
                return (null, $"NVD API lỗi: {ex.GetType().Name}");
            }

            await Task.Delay(TimeSpan.FromSeconds(5 * attempt));
        }
    }

    return (null, "NVD API: bị giới hạn tần suất sau 4 lần thử");
}

static async Task<(bool Ok, string Detail)> VerifyWingetAsync(string id)
{
    var psi = new ProcessStartInfo("winget")
    {
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false,
        CreateNoWindow = true,
        StandardOutputEncoding = Encoding.UTF8,
    };
    foreach (var a in new[] { "show", "--id", id, "--exact", "--accept-source-agreements", "--disable-interactivity" })
    {
        psi.ArgumentList.Add(a);
    }

    using var proc = Process.Start(psi)!;
    var stdoutTask = proc.StandardOutput.ReadToEndAsync();
    var stderrTask = proc.StandardError.ReadToEndAsync();
    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
    try
    {
        await proc.WaitForExitAsync(cts.Token);
    }
    catch (OperationCanceledException)
    {
        proc.Kill(entireProcessTree: true);
        return (false, "timeout 90s");
    }

    var stdout = await stdoutTask;
    _ = await stderrTask;
    var found = stdout.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("Found ", StringComparison.Ordinal));
    return proc.ExitCode == 0
        ? (true, $"exit 0 ({found ?? "Found"})")
        : (false, $"exit {proc.ExitCode.ToString(CultureInfo.InvariantCulture)}");
}

static async Task<FieldVerification> VerifyUrlAsync(HttpClient http, string url)
{
    try
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Accept.ParseAdd("text/html,application/xhtml+xml");
        using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
        var final = resp.RequestMessage?.RequestUri;
        var https = final?.Scheme == Uri.UriSchemeHttps;
        var ok = (int)resp.StatusCode < 400 && https;
        return new FieldVerification
        {
            Verified = ok,
            Source = $"HTTPS GET → HTTP {(int)resp.StatusCode}{(final is not null && final.ToString() != url ? $" (đích {final.Host})" : "")}",
        };
    }
    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
    {
        return new FieldVerification { Verified = false, Source = $"HTTPS GET lỗi: {ex.GetType().Name}" };
    }
}

sealed class NvdGate(TimeSpan spacing)
{
    private DateTime _next = DateTime.MinValue;

    public async Task WaitAsync()
    {
        var wait = _next - DateTime.UtcNow;
        if (wait > TimeSpan.Zero)
        {
            await Task.Delay(wait);
        }

        _next = DateTime.UtcNow + spacing;
    }
}
