using System.Net;

namespace SentinelLite.Core.ThreatIntel;

/// <summary>Phản hồi bị từ chối vì vi phạm chính sách an toàn (không HTTPS, quá cỡ, sai Content-Type...).</summary>
public sealed class FeedPolicyException : Exception
{
    public FeedPolicyException()
    {
    }

    public FeedPolicyException(string message)
        : base(message)
    {
    }

    public FeedPolicyException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Lỗi HTTP có mã trạng thái (để quyết định thử lại).</summary>
public sealed class FeedHttpException : Exception
{
    public FeedHttpException()
    {
    }

    public FeedHttpException(string message)
        : base(message)
    {
    }

    public FeedHttpException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    public FeedHttpException(HttpStatusCode status, string message)
        : base(message) => Status = status;

    public HttpStatusCode? Status { get; }
}

public sealed record HttpFetchPolicy(long MaxBytes, IReadOnlyCollection<string> AllowedMediaTypes, TimeSpan Timeout);

/// <summary>
/// GET an toàn cho mọi nguồn dữ liệu ngoài: chỉ HTTPS (kể cả sau chuyển hướng), giới hạn dung lượng
/// (tính trên dữ liệu đã giải nén), timeout, kiểm tra Content-Type. Không gửi dữ liệu của máy, không cookie.
/// </summary>
public sealed class SafeHttpClient(HttpClient http)
{
    public const string UserAgent = "SentinelLite/1.0";

    public static HttpClient CreateDefaultHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 3,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
        var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
        return client;
    }

    public async Task<byte[]> GetBytesAsync(Uri uri, HttpFetchPolicy policy, IReadOnlyDictionary<string, string>? headers, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(uri);
        ArgumentNullException.ThrowIfNull(policy);
        if (!uri.IsAbsoluteUri || uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new FeedPolicyException("Chỉ cho phép kết nối HTTPS.");
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(policy.Timeout);
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        if (headers is not null)
        {
            foreach (var (k, v) in headers)
            {
                request.Headers.TryAddWithoutValidation(k, v);
            }
        }

        try
        {
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            if (response.RequestMessage?.RequestUri is { } final && final.Scheme != Uri.UriSchemeHttps)
            {
                throw new FeedPolicyException("Máy chủ chuyển hướng sang kết nối không mã hóa.");
            }

            if (!response.IsSuccessStatusCode)
            {
                throw new FeedHttpException(response.StatusCode, $"Máy chủ trả HTTP {(int)response.StatusCode}.");
            }

            var media = response.Content.Headers.ContentType?.MediaType;
            if (media is null || !policy.AllowedMediaTypes.Contains(media, StringComparer.OrdinalIgnoreCase))
            {
                throw new FeedPolicyException($"Content-Type không được chấp nhận: {media ?? "(không có)"}.");
            }

            if (response.Content.Headers.ContentLength is { } len && len > policy.MaxBytes)
            {
                throw new FeedPolicyException($"Dữ liệu quá lớn ({len:N0} byte, giới hạn {policy.MaxBytes:N0}).");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
            return await ReadLimitedAsync(stream, policy.MaxBytes, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new FeedHttpException($"Quá thời gian chờ ({policy.Timeout.TotalSeconds:0} giây).");
        }
    }

    internal static async Task<byte[]> ReadLimitedAsync(Stream stream, long maxBytes, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[81920];
        int n;
        while ((n = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            if (ms.Length + n > maxBytes)
            {
                throw new FeedPolicyException($"Dữ liệu vượt giới hạn {maxBytes:N0} byte.");
            }

            ms.Write(buffer, 0, n);
        }

        return ms.ToArray();
    }

}

/// <summary>Giới hạn tần suất theo cửa sổ trượt (NVD: 5 yêu cầu/30 giây không key, 50 có key).</summary>
public sealed class SlidingWindowRateLimiter(int maxRequests, TimeSpan window, Func<DateTimeOffset> now, Func<TimeSpan, CancellationToken, Task> delay) : IDisposable
{
    private readonly Queue<DateTimeOffset> _stamps = new();
    private readonly SemaphoreSlim _gate = new(1, 1);

    public SlidingWindowRateLimiter(int maxRequests, TimeSpan window)
        : this(maxRequests, window, () => DateTimeOffset.UtcNow, Task.Delay)
    {
    }

    public int MaxRequests { get; } = maxRequests;

    public void Dispose() => _gate.Dispose();

    public async Task WaitAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (true)
            {
                var t = now();
                while (_stamps.Count > 0 && t - _stamps.Peek() >= window)
                {
                    _stamps.Dequeue();
                }

                if (_stamps.Count < MaxRequests)
                {
                    _stamps.Enqueue(t);
                    return;
                }

                await delay(window - (t - _stamps.Peek()), cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _gate.Release();
        }
    }
}
