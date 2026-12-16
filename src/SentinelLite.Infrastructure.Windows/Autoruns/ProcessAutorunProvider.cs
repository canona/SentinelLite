using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Model;
using SentinelLite.Core.Text;

namespace SentinelLite.Infrastructure.Windows.Autoruns;

/// <summary>Tiến trình đang chạy: PID, PPID, đường dẫn, command-line (đã mask), thời điểm khởi động, chủ sở hữu.</summary>
public sealed class ProcessAutorunProvider : IAutorunProvider
{
    public string Name => "Tiến trình";

    public Task<IReadOnlyList<AutorunItem>> EnumerateAsync(CancellationToken cancellationToken) => Task.Run(() =>
    {
        var visible = ProcessReader.PidsWithVisibleWindows();
        var items = new List<AutorunItem>();
        foreach (var (pid, ppid, name) in ProcessReader.EnumerateIds())
        {
            cancellationToken.ThrowIfCancellationRequested();
            var p = ProcessReader.Read(pid, ppid, name);
            var background = p.SessionId == 0 || !visible.Contains(pid);
            items.Add(new AutorunItem
            {
                Kind = AutorunKind.Process,
                Name = name,
                Mechanism = background ? "Tiến trình chạy ngầm" : "Tiến trình có cửa sổ",
                ExecutablePath = p.ImagePath,
                CommandLineMasked = SecretMasker.MaskCommandLine(p.CommandLine),
                CommandLineUnavailableReason = p.CommandLine is null ? p.CommandLineUnavailableReason : null,
                RunAs = p.Owner,
                ProcessId = pid,
                ParentProcessId = ppid,
                StartTime = p.StartTime,
                State = "Running",
                IsBackground = background,
                AccessNote = p.AccessNote,
            });
        }

        return (IReadOnlyList<AutorunItem>)items;
    }, cancellationToken);
}
