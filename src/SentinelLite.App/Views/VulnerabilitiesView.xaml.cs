using System.Windows.Controls;

namespace SentinelLite.App.Views;

public partial class VulnerabilitiesView : UserControl
{
    public VulnerabilitiesView()
    {
        InitializeComponent();
    }

    /// <summary>Nhật ký winget tự cuộn xuống dòng mới nhất.</summary>
    private void OnLogChanged(object sender, TextChangedEventArgs e) => (sender as TextBox)?.ScrollToEnd();
}