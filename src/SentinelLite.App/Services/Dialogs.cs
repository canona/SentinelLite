using System.Windows;

namespace SentinelLite.App.Services;

/// <summary>Hộp thoại xác nhận/thông báo. Tách interface để logic không phụ thuộc trực tiếp MessageBox.</summary>
public interface IDialogService
{
    /// <summary>Hỏi xác nhận; mặc định chọn "Không" để tránh bấm nhầm.</summary>
    bool Confirm(string title, string message);

    void Info(string title, string message);

    void ShowError(string title, string message);

    /// <summary>Chọn nơi lưu file; trả null nếu hủy.</summary>
    string? SaveFile(string title, string filter, string defaultFileName, string initialDirectory);
}

public sealed class WpfDialogService : IDialogService
{
    private static Window? Owner => Application.Current?.MainWindow is { IsLoaded: true } w ? w : null;

    public bool Confirm(string title, string message) =>
        Show(message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;

    public void Info(string title, string message) => Show(message, title, MessageBoxButton.OK, MessageBoxImage.Information, MessageBoxResult.OK);

    public void ShowError(string title, string message) => Show(message, title, MessageBoxButton.OK, MessageBoxImage.Error, MessageBoxResult.OK);

    public string? SaveFile(string title, string filter, string defaultFileName, string initialDirectory)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = title,
            Filter = filter,
            FileName = defaultFileName,
            InitialDirectory = initialDirectory,
            AddExtension = true,
            OverwritePrompt = true,
        };
        return dlg.ShowDialog(Owner) == true ? dlg.FileName : null;
    }

    private static MessageBoxResult Show(string message, string title, MessageBoxButton buttons, MessageBoxImage image, MessageBoxResult defaultResult) =>
        Owner is { } owner
            ? MessageBox.Show(owner, message, title, buttons, image, defaultResult)
            : MessageBox.Show(message, title, buttons, image, defaultResult);
}
