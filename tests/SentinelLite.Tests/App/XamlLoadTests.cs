using System.Runtime.ExceptionServices;
using System.Windows;
using SentinelLite.App.Views;
using SlApp = SentinelLite.App.App;
using SlMainWindow = SentinelLite.App.MainWindow;

namespace SentinelLite.Tests.AppLayer;

/// <summary>
/// Nạp XAML của mọi màn hình với tài nguyên thật của App (StaticResource thiếu → lỗi ngay khi nạp)
/// và dàn trang ở cỡ 1366×768 (vùng nội dung ≈ 1146×700 sau thanh bên 220px).
/// </summary>
public sealed class XamlLoadTests
{
    private static void RunSta(Action action)
    {
        ExceptionDispatchInfo? error = null;
        var t = new Thread(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                error = ExceptionDispatchInfo.Capture(ex);
            }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join();
        error?.Throw();
    }

    [Fact]
    public void All_views_and_main_window_load_and_lay_out_at_1366x768()
    {
        RunSta(() =>
        {
            var app = new SlApp();
            app.InitializeComponent();
            var content = new Size(1366 - 220, 768 - 70);
            FrameworkElement[] views = [new DashboardView(), new ProcessesView(), new VulnerabilitiesView(), new NetworkView(), new SettingsView(), new AboutView()];
            foreach (var v in views)
            {
                v.Measure(content);
                v.Arrange(new Rect(content));
                v.UpdateLayout();
                Assert.True(v.ActualWidth <= content.Width + 0.5, $"{v.GetType().Name} rộng {v.ActualWidth} > {content.Width}");
            }

            var window = new SlMainWindow { Width = 1366, Height = 768 };
            window.Measure(new Size(1366, 768));
            window.Arrange(new Rect(0, 0, 1366, 768));
            Assert.True(window.MinWidth <= 1366 && window.MinHeight <= 768);
            app.Shutdown();
        });
    }
}
