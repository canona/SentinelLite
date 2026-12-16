using SentinelLite.Infrastructure.Windows.Elevation;

namespace SentinelLite.App;

/// <summary>
/// Điểm vào duy nhất. Nhánh <c>--elevated-action</c> rẽ NGAY tại đây, trước khi khởi tạo WPF Application,
/// DI container hay single-instance mutex, để tiến trình nâng quyền tối giản và không bị mutex chặn.
/// </summary>
public static class Program
{
    public const string ElevatedActionSwitch = "--elevated-action";
    private const string SingleInstanceMutexName = @"Local\SentinelLite.App.SingleInstance";

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length > 0 && string.Equals(args[0], ElevatedActionSwitch, StringComparison.Ordinal))
        {
            // Đúng 2 tham số: switch + đường dẫn file lệnh. Mọi dạng khác bị từ chối.
            if (args.Length != 2)
            {
                return ElevatedExitCodes.InvalidRequest;
            }

            return Elevation.ElevatedActionHost.Run(args[1]);
        }

        using var mutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out var createdNew);
        if (!createdNew)
        {
            SingleInstance.ActivateExistingWindow();
            return 0;
        }

        var app = new App();
        app.InitializeComponent();
        return app.Run();
    }
}
