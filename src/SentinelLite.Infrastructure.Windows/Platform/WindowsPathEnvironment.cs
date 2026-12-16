namespace SentinelLite.Infrastructure.Windows.Platform;

/// <summary>Các thư mục hệ thống của máy, tách riêng để test bằng giá trị cố định.</summary>
public sealed record WindowsPathEnvironment(
    string WindowsDirectory,
    string ProgramFiles,
    string? ProgramFilesX86,
    string UsersRoot,
    string? PublicDirectory,
    IReadOnlyList<string> ExtraTempDirectories)
{
    public static WindowsPathEnvironment FromCurrentMachine()
    {
        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var usersRoot = Path.GetDirectoryName(profile.TrimEnd('\\')) ?? Path.Combine(Path.GetPathRoot(windir) ?? @"C:\", "Users");
        var temps = new List<string> { Path.GetTempPath() };
        var envTemp = Environment.GetEnvironmentVariable("TEMP");
        if (!string.IsNullOrWhiteSpace(envTemp))
        {
            temps.Add(envTemp);
        }

        return new WindowsPathEnvironment(
            windir,
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) is { Length: > 0 } x86 ? x86 : null,
            usersRoot,
            Environment.GetEnvironmentVariable("PUBLIC"),
            temps);
    }
}
