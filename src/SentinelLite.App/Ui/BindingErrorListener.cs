using System.Diagnostics;
using Microsoft.Extensions.Logging;

namespace SentinelLite.App.Ui;

/// <summary>Bản Debug: ghi lỗi binding WPF vào log để phát hiện binding hỏng (giới hạn số dòng).</summary>
internal sealed class BindingErrorListener(ILogger logger) : TraceListener
{
    private int _count;

    public static void Attach(ILogger logger)
    {
        PresentationTraceSources.Refresh();
        PresentationTraceSources.DataBindingSource.Listeners.Add(new BindingErrorListener(logger));
        PresentationTraceSources.DataBindingSource.Switch.Level = SourceLevels.Error;
    }

    public override void Write(string? message)
    {
    }

    public override void WriteLine(string? message)
    {
        if (message is not null && Interlocked.Increment(ref _count) <= 200)
        {
            logger.LogWarning("WPF binding: {Message}", message);
        }
    }
}
