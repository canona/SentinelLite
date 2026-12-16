using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.CSharp.RuntimeBinder;
using SentinelLite.Core.Abstractions;
using SentinelLite.Core.Patching;
using SentinelLite.Infrastructure.Windows.Autoruns;
using SentinelLite.Infrastructure.Windows.Elevation;
using SentinelLite.Infrastructure.Windows.Hardening;

namespace SentinelLite.Infrastructure.Windows.Patching;

/// <summary>
/// Windows Update Agent (COM late-bound <c>Microsoft.Update.Session</c>).
/// Tìm kiếm chạy quyền người dùng trong app; cài đặt CHỈ chạy trong tiến trình elevated qua <see cref="InstallElevated"/>,
/// với danh sách UpdateID người dùng đã chọn – tiến trình elevated tự tìm lại và chỉ cài những ID còn thiếu khớp danh sách.
/// </summary>
public sealed class WindowsUpdateClient : IOsUpdateClient, IWindowsUpdateSnapshotSource
{
    public const string SearchCriteria = "IsInstalled=0 and IsHidden=0 and Type='Software'";
    private const string ClientId = "SentinelLite";
    private WindowsUpdateSnapshot? _latest;

    public WindowsUpdateSnapshot? GetLatest() => Volatile.Read(ref _latest);

    public async Task<IReadOnlyList<OsUpdate>> SearchAsync(IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        progress?.Report(new ScanProgress("Đang tìm bản cập nhật Windows (có thể mất vài phút)…", null, null));
        var tcs = new TaskCompletionSource<IReadOnlyList<OsUpdate>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                dynamic session = ComDispatch.Create("Microsoft.Update.Session");
                session.ClientApplicationID = ClientId;
                List<(OsUpdate Info, object Com)> found = Search(session);
                tcs.TrySetResult(found.Select(u => u.Info).ToList());
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        })
        { IsBackground = true, Name = "WUA search" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        using (cancellationToken.Register(() => tcs.TrySetCanceled(cancellationToken)))
        {
            var list = await tcs.Task.ConfigureAwait(false);
            var security = list.Where(u => u.IsSecurity).ToList();
            Volatile.Write(ref _latest, new WindowsUpdateSnapshot(DateTimeOffset.UtcNow, security.Count, security.Select(u => u.Title).ToList()));
            return list;
        }
    }

    private static List<(OsUpdate Info, object Com)> Search(dynamic session)
    {
        dynamic searcher = session.CreateUpdateSearcher();
        dynamic result;
        try
        {
            result = searcher.Search(SearchCriteria);
        }
        catch (COMException ex)
        {
            throw new InvalidOperationException($"Windows Update không tìm được bản cập nhật (0x{ex.HResult:X8}).", ex);
        }

        var list = new List<(OsUpdate, object)>();
        int count = result.Updates.Count;
        for (var i = 0; i < count; i++)
        {
            dynamic u = result.Updates.Item(i);
            list.Add((Describe(u), (object)u));
        }

        return list;
    }

    private static OsUpdate Describe(dynamic u)
    {
        var kbs = new List<string>();
        int kbCount = u.KBArticleIDs.Count;
        for (var k = 0; k < kbCount; k++)
        {
            kbs.Add("KB" + (string)u.KBArticleIDs.Item(k));
        }

        var security = false;
        int catCount = u.Categories.Count;
        for (var c = 0; c < catCount; c++)
        {
            string name = u.Categories.Item(c).Name;
            security |= name.Contains("Security", StringComparison.OrdinalIgnoreCase);
        }

        string? severity = u.MsrcSeverity as string;
        security |= !string.IsNullOrEmpty(severity);
        long? size = null;
        try
        {
            size = Convert.ToInt64(u.MaxDownloadSize, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is RuntimeBinderException or InvalidCastException or OverflowException or FormatException)
        {
            // không bắt buộc
        }

        int reboot = 0;
        try
        {
            reboot = u.InstallationBehavior.RebootBehavior;
        }
        catch (RuntimeBinderException)
        {
            // không bắt buộc
        }

        return new OsUpdate((string)u.Identity.UpdateID, (string)u.Title, kbs, security, severity, size, reboot != 0);
    }

    /// <summary>
    /// Chạy trong tiến trình elevated: tìm lại, lọc đúng các UpdateID đã xác nhận, chấp nhận EULA, tải và cài.
    /// Không cài bản nào ngoài danh sách; ID không còn thiếu thì bỏ qua.
    /// </summary>
    public static OperationOutcome InstallElevated(IReadOnlyList<string> updateIds)
    {
        ArgumentNullException.ThrowIfNull(updateIds);
        var wanted = new HashSet<string>(updateIds, StringComparer.OrdinalIgnoreCase);
        try
        {
            dynamic session = ComDispatch.Create("Microsoft.Update.Session");
            session.ClientApplicationID = ClientId;
            var found = ((List<(OsUpdate Info, object Com)>)Search(session)).Where(x => wanted.Contains(x.Info.UpdateId)).ToList();
            if (found.Count == 0)
            {
                return new OperationOutcome(true, "Các bản cập nhật đã chọn không còn thiếu (có thể đã được cài).");
            }

            dynamic coll = ComDispatch.Create("Microsoft.Update.UpdateColl");
            foreach (var (_, com) in found)
            {
                dynamic u = com;
                if (!(bool)u.EulaAccepted)
                {
                    u.AcceptEula();
                }

                coll.Add(u);
            }

            dynamic downloader = session.CreateUpdateDownloader();
            downloader.Updates = coll;
            downloader.Download();

            dynamic installer = session.CreateUpdateInstaller();
            installer.Updates = coll;
            dynamic r = installer.Install();
            int code = r.ResultCode; // 2 = Succeeded, 3 = SucceededWithErrors, 4 = Failed, 5 = Aborted
            bool reboot = r.RebootRequired;
            var failed = new List<string>();
            for (var i = 0; i < found.Count; i++)
            {
                int c = r.GetUpdateResult(i).ResultCode;
                if (c is not (2 or 3))
                {
                    failed.Add(found[i].Info.Title);
                }
            }

            var ok = code is 2 or 3 && failed.Count == 0;
            var msg = ok
                ? $"Đã cài {found.Count} bản cập nhật Windows."
                : $"Cài {found.Count - failed.Count}/{found.Count} bản; lỗi: {string.Join("; ", failed.Take(5))}.";
            return new OperationOutcome(ok, msg + (reboot ? " Cần khởi động lại máy." : string.Empty), RestartRequired: reboot);
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException or RuntimeBinderException)
        {
            return OperationOutcome.Fail($"Windows Update lỗi: {ex.Message}");
        }
    }
}
