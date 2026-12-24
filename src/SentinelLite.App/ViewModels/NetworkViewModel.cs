using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SentinelLite.App.Reporting;
using SentinelLite.App.Services;

namespace SentinelLite.App.ViewModels;

public sealed partial class NetworkViewModel : ObservableObject
{
    private readonly ActionService _actions;
    private readonly ProcessesViewModel _processes;
    private readonly Navigator _navigator;
    private readonly ReportExporter _exporter;
    private List<NetworkRow> _all = [];

    public NetworkViewModel(AppState state, ActionService actions, ProcessesViewModel processes, Navigator navigator, ReportExporter exporter)
    {
        ArgumentNullException.ThrowIfNull(state);
        State = state;
        _actions = actions;
        _processes = processes;
        _navigator = navigator;
        _exporter = exporter;
        State.ResultsChanged += (_, _) => Reload();
    }

    public AppState State { get; }

    [ObservableProperty]
    public partial NetworkProtocolFilter Protocol { get; set; }

    [ObservableProperty]
    public partial NetworkStateFilter StateFilter { get; set; }

    [ObservableProperty]
    public partial bool OutboundOnly { get; set; }

    [ObservableProperty]
    public partial string? Search { get; set; }

    [ObservableProperty]
    public partial IReadOnlyList<NetworkRow> Rows { get; set; } = [];

    [ObservableProperty]
    public partial NetworkRow? Selected { get; set; }

    [ObservableProperty]
    public partial string Summary { get; set; } = "Chưa có dữ liệu – hãy quét.";

    partial void OnProtocolChanged(NetworkProtocolFilter value) => Apply();

    partial void OnStateFilterChanged(NetworkStateFilter value) => Apply();

    partial void OnOutboundOnlyChanged(bool value) => Apply();

    partial void OnSearchChanged(string? value) => Apply();

    [RelayCommand]
    private void SetProtocol(NetworkProtocolFilter p) => Protocol = p;

    [RelayCommand]
    private void SetState(NetworkStateFilter s) => StateFilter = s;

    [RelayCommand]
    private async Task CloseConnection(NetworkRow? row)
    {
        row ??= Selected;
        if (row is { CanClose: true } && State.IsIdle)
        {
            await _actions.CloseConnectionAsync(row.Endpoint);
        }
    }

    [RelayCommand]
    private void ShowProcess(NetworkRow? row)
    {
        row ??= Selected;
        if (row is null)
        {
            return;
        }

        _processes.ShowProcess(row.Endpoint.ProcessId);
        _navigator.Go(AppPage.Processes);
    }

    [RelayCommand]
    private Task Export() => _exporter.ExportAsync();

    private void Reload()
    {
        _all = State.LastScan is { } scan
            ? scan.Network.Select(n => new NetworkRow(n))
                .OrderByDescending(r => r.Level)
                .ThenBy(r => r.Endpoint.Protocol)
                .ThenBy(r => r.Endpoint.LocalPort)
                .ToList()
            : [];
        var listening = _all.Count(r => r.IsListening);
        var established = _all.Count(r => r.IsEstablished);
        var flagged = _all.Count(r => r.Assessment.Flags.Count > 0);
        Summary = string.Create(CultureInfo.InvariantCulture,
            $"{_all.Count} mục · {listening} đang lắng nghe · {established} kết nối đang mở · {flagged} có cảnh báo. SentinelLite không chặn IP; chỉ đóng kết nối khi bạn bấm.");
        Apply();
    }

    private void Apply()
    {
        Rows = _all.Where(r => r.Matches(Protocol, StateFilter, OutboundOnly, Search)).ToList();
    }
}
