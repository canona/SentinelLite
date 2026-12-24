using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SentinelLite.App.Services;
using SentinelLite.App.Ui;
using SentinelLite.Core.Model;

namespace SentinelLite.App.ViewModels;

public sealed record DetailLine(string Label, string Value);

public sealed partial class ProcessesViewModel : ObservableObject
{
    private readonly ActionService _actions;
    private IReadOnlyList<ProcessRow> _all = [];

    public ProcessesViewModel(AppState state, ActionService actions)
    {
        ArgumentNullException.ThrowIfNull(state);
        State = state;
        _actions = actions;
        State.ResultsChanged += (_, _) => Reload();
    }

    public AppState State { get; }

    [ObservableProperty]
    public partial string? Search { get; set; }

    [ObservableProperty]
    public partial ProcessFilter Filter { get; set; }

    [ObservableProperty]
    public partial IReadOnlyList<ProcessRow> Rows { get; set; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection))]
    public partial ProcessRow? Selected { get; set; }

    [ObservableProperty]
    public partial Finding? SelectedInstance { get; set; }

    [ObservableProperty]
    public partial IReadOnlyList<DetailLine> Details { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyDictionary<ProcessFilter, int> Counts { get; set; } = new Dictionary<ProcessFilter, int>();

    public bool HasSelection => Selected is not null;
    public bool IsMultiInstance => Selected?.Instances.Count > 1;
    public bool CanKill => SelectedInstance is { Item: { Kind: AutorunKind.Process, ProcessId: not null } };
    public bool IsService => SelectedInstance?.Item.Kind == AutorunKind.Service;
    public bool CanWhitelist => SelectedInstance is { File: not null, IsWhitelisted: false };

    public string AllLabel => Label("Tất cả", ProcessFilter.All);
    public string BackgroundLabel => Label("Chạy ngầm", ProcessFilter.Background);
    public string UnverifiedLabel => Label("Chưa xác minh", ProcessFilter.Unverified);
    public string HighRiskLabel => Label("Rủi ro cao", ProcessFilter.HighRisk);
    public string WhitelistLabel => Label("Whitelist", ProcessFilter.Whitelisted);

    private string Label(string text, ProcessFilter f) =>
        $"{text} ({(Counts.TryGetValue(f, out var n) ? n : 0).ToString(CultureInfo.InvariantCulture)})";

    partial void OnCountsChanged(IReadOnlyDictionary<ProcessFilter, int> value)
    {
        foreach (var p in new[] { nameof(AllLabel), nameof(BackgroundLabel), nameof(UnverifiedLabel), nameof(HighRiskLabel), nameof(WhitelistLabel) })
        {
            OnPropertyChanged(p);
        }
    }

    partial void OnSearchChanged(string? value) => Apply();

    partial void OnFilterChanged(ProcessFilter value) => Apply();

    partial void OnSelectedChanged(ProcessRow? value)
    {
        SelectedInstance = value?.Primary;
        OnPropertyChanged(nameof(IsMultiInstance));
    }

    partial void OnSelectedInstanceChanged(Finding? value)
    {
        Details = value is null ? [] : BuildDetails(value);
        OnPropertyChanged(nameof(CanKill));
        OnPropertyChanged(nameof(IsService));
        OnPropertyChanged(nameof(CanWhitelist));
    }

    [RelayCommand]
    private void SetFilter(ProcessFilter filter) => Filter = filter;

    /// <summary>Từ màn hình Cổng mạng: "Chi tiết tiến trình".</summary>
    public void ShowProcess(int pid)
    {
        Filter = ProcessFilter.All;
        Search = pid.ToString(CultureInfo.InvariantCulture);
        Selected = Rows.FirstOrDefault(r => r.ProcessIds.Contains(pid));
        if (Selected is not null)
        {
            SelectedInstance = Selected.Instances.FirstOrDefault(f => f.Item.ProcessId == pid) ?? Selected.Primary;
        }
    }

    /// <summary>Mở thư mục chứa file (Explorer, ArgumentList) – không thay đổi hệ thống.</summary>
    [RelayCommand]
    private void OpenFolder()
    {
        if (SelectedInstance?.Item.EffectiveBinaryPath is { } path && System.IO.Path.GetDirectoryName(path) is { } dir && System.IO.Directory.Exists(dir))
        {
            var psi = new System.Diagnostics.ProcessStartInfo("explorer.exe") { UseShellExecute = false };
            psi.ArgumentList.Add(dir);
            using var p = System.Diagnostics.Process.Start(psi);
        }
    }

    [RelayCommand]
    private async Task Kill()
    {
        if (SelectedInstance is { } f)
        {
            await _actions.KillProcessAsync(f.Item);
        }
    }

    [RelayCommand]
    private async Task StopService()
    {
        if (SelectedInstance is { } f)
        {
            await _actions.StopServiceAsync(f.Item);
        }
    }

    [RelayCommand]
    private async Task DisableService()
    {
        if (SelectedInstance is { } f)
        {
            await _actions.DisableServiceAsync(f.Item);
        }
    }

    [RelayCommand]
    private async Task Whitelist()
    {
        if (SelectedInstance is { } f)
        {
            await _actions.AddWhitelistAsync(f);
        }
    }

    private void Reload()
    {
        _all = State.LastScan is { } scan ? ProcessRow.Build(scan.Findings) : [];
        Counts = Enum.GetValues<ProcessFilter>().ToDictionary(f => f, f => _all.Count(r => r.Matches(f)));
        Apply();
    }

    private void Apply()
    {
        var key = Selected?.Key;
        Rows = _all.Where(r => r.Matches(Filter) && r.MatchesSearch(Search)).ToList();
        Selected = key is null ? null : Rows.FirstOrDefault(r => r.Key == key);
    }

    internal static IReadOnlyList<DetailLine> BuildDetails(Finding f)
    {
        var i = f.Item;
        var list = new List<DetailLine>
        {
            new("Loại", Display.Kind(i.Kind) + (i.IsBackground ? " · chạy ngầm" : string.Empty)),
            new("Tên", i.DisplayName is null || i.DisplayName == i.Name ? i.Name : $"{i.DisplayName} ({i.Name})"),
        };
        Add(list, "Cơ chế", i.Mechanism);
        Add(list, "Vị trí", i.Location);
        Add(list, "File thực thi", i.ExecutablePath);
        Add(list, "Module nạp", i.HostedModulePath);
        Add(list, "Command-line", i.CommandLineMasked ?? (i.CommandLineUnavailableReason is { } why ? $"(không đọc được: {why})" : null));
        Add(list, "PID", i.ProcessId?.ToString(CultureInfo.InvariantCulture));
        Add(list, "PID cha", i.ParentProcessId?.ToString(CultureInfo.InvariantCulture));
        Add(list, "Khởi động lúc", i.StartTime is { } st ? AppState.FormatLocal(st) : null);
        Add(list, "Chạy với tài khoản", i.RunAs);
        Add(list, "Trạng thái", i.State);
        Add(list, "Kiểu khởi động", i.StartMode);
        list.Add(new("Chữ ký", Display.Signature(f.Signature)));
        Add(list, "Người ký", f.Signature.SignerSubject);
        Add(list, "Chi tiết chữ ký", f.Signature.NotAccessible ? null : f.Signature.Detail);
        Add(list, "SHA-256", f.File?.Sha256);
        Add(list, "Ghi chú quyền", i.AccessNote);
        if (f.IsWhitelisted)
        {
            list.Add(new("Whitelist", f.WhitelistNote ?? "Đã tin cậy"));
        }
        else if (f.WhitelistNote is { } note)
        {
            list.Add(new("Whitelist", note));
        }

        return list;
    }

    private static void Add(List<DetailLine> list, string label, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            list.Add(new(label, value));
        }
    }
}
