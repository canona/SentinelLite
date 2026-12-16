using SentinelLite.Core.Abstractions;
using SentinelLite.Infrastructure.Windows.Elevation;
using SentinelLite.Infrastructure.Windows.Hardening;
using SentinelLite.Infrastructure.Windows.Patching;
using SentinelLite.Infrastructure.Windows.Platform;

namespace SentinelLite.App.Elevation;

/// <summary>
/// Nhánh chạy trong tiến trình đã nâng quyền (UAC). Không khởi tạo WPF, DI, Serilog hay SQLite:
/// chỉ dựng <see cref="ElevatedActionExecutor"/> với các thành phần thật và chạy đúng một file lệnh.
/// </summary>
internal static class ElevatedActionHost
{
    public static int Run(string requestFilePath)
    {
        try
        {
            var profile = WindowsSecurityProfile.ForCurrentMachine();
            using var files = new SecureElevationFileSystem();
            var executor = new ElevatedActionExecutor(
                files,
                new RegistryNonceLedger(),
                new MessageBoxPrompt(),
                new WindowsElevatedOperations(profile,
                    applyHardening: code => WindowsHardeningEnvironment.CreateFixer().Apply(code),
                    rollbackHardening: (code, backupFile) => WindowsHardeningEnvironment.CreateFixer().Rollback(code, backupFile),
                    installUpdates: WindowsUpdateClient.InstallElevated),
                profile,
                new SystemClock());
            return executor.Run(requestFilePath);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return ElevatedExitCodes.Failed;
        }
    }
}
