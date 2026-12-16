using System.Windows;

namespace SentinelLite.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Giai đoạn 4: Serilog, DI container, khởi tạo DB, bắt ngoại lệ toàn cục.
        var window = new MainWindow();
        MainWindow = window;
        window.Show();
    }
}
