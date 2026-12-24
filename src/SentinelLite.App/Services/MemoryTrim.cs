using System.Runtime;

namespace SentinelLite.App.Services;

/// <summary>
/// Sau việc nặng (quét, đối chiếu CVE, đồng bộ), GC giữ lại phần heap đã cấp phát cho đỉnh tải nên Private Working Set
/// lúc rảnh ở mức cao dù dữ liệu tạm đã hết dùng. Chạy một lần GC nén (kể cả LOH, chế độ Aggressive trả bộ nhớ về hệ điều hành)
/// sau một khoảng trễ ngắn để giao diện dựng xong. Chỉ ảnh hưởng bộ nhớ, không ảnh hưởng dữ liệu.
/// </summary>
public static class MemoryTrim
{
    private static int _pending;

    public static readonly TimeSpan Delay = TimeSpan.FromSeconds(3);

    /// <summary>Lên lịch thu gom; gọi nhiều lần liên tiếp chỉ chạy một lần.</summary>
    public static void Schedule()
    {
        if (Interlocked.Exchange(ref _pending, 1) == 1)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(Delay).ConfigureAwait(false);
                Collect();
            }
            finally
            {
                Volatile.Write(ref _pending, 0);
            }
        });
    }

    public static void Collect()
    {
        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
    }
}
