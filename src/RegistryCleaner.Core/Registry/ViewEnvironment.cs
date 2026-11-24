namespace RegistryCleaner.Core.Registry;

/// <summary>
/// Expands environment variables the way the registry view they came from expects.
/// </summary>
/// <remarks>
/// <para>
/// A registry value stores its paths unexpanded: <c>%CommonProgramFiles%\Microsoft
/// Shared\DAO\dao360.dll</c>. What that means depends on the view it was read from.
/// In the 64-bit view it is <c>C:\Program Files\Common Files\…</c>; in the 32-bit view
/// it is <c>C:\Program Files (x86)\Common Files\…</c>, because that is what a 32-bit
/// application sees.
/// </para>
/// <para>
/// Expanding both views with the 64-bit environment is a false-positive machine: the
/// 32-bit path resolves to a directory that does not exist, and every registration
/// that uses it is reported as broken.
/// </para>
/// </remarks>
public static class ViewEnvironment
{
    /// <summary>
    /// Expands the environment variables in a path for the given view.
    /// </summary>
    /// <param name="path">The raw path.</param>
    /// <param name="view">The registry view the path came from.</param>
    public static string Expand(string? path, RegistryViewScope view)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        var result = path;

        if (view == RegistryViewScope.Registry32)
        {
            result = ExpandFor32Bit(result);
        }

        return Environment.ExpandEnvironmentVariables(result);
    }

    /// <summary>
    /// Rewrites the variables that mean something different in the 32-bit view.
    /// </summary>
    private static string ExpandFor32Bit(string path)
    {
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        if (programFilesX86.Length == 0)
        {
            programFilesX86 = Environment.GetEnvironmentVariable("ProgramFiles(x86)") ?? string.Empty;
        }

        var commonFilesX86 = programFilesX86.Length == 0
            ? string.Empty
            : Path.Combine(programFilesX86, "Common Files");

        // The order matters: %CommonProgramFiles% contains "ProgramFiles", so it has
        // to be replaced first.
        if (commonFilesX86.Length > 0)
        {
            path = path.Replace("%CommonProgramFiles%", commonFilesX86, StringComparison.OrdinalIgnoreCase);
            path = path.Replace("%CommonFiles%", commonFilesX86, StringComparison.OrdinalIgnoreCase);
        }

        if (programFilesX86.Length > 0)
        {
            path = path.Replace("%ProgramFiles%", programFilesX86, StringComparison.OrdinalIgnoreCase);
        }

        // A 32-bit process resolving %SystemRoot%\System32 lands in SysWOW64.
        path = path.Replace("%SystemRoot%\\System32", "%SystemRoot%\\SysWOW64", StringComparison.OrdinalIgnoreCase);
        path = path.Replace("%windir%\\System32", "%windir%\\SysWOW64", StringComparison.OrdinalIgnoreCase);

        return path;
    }

    /// <summary>
    /// Rewrites a fully expanded <c>…\System32\…</c> path to the 32-bit location.
    /// </summary>
    /// <remarks>
    /// A registration that spells the Windows directory out rather than using
    /// <c>%SystemRoot%</c> still resolves against <c>SysWOW64</c> when a 32-bit
    /// application opens it.
    /// </remarks>
    public static string RewriteSystem32For32Bit(string path, RegistryViewScope view)
    {
        if (view != RegistryViewScope.Registry32)
        {
            return path;
        }

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (windows.Length == 0)
        {
            return path;
        }

        var system32 = Path.Combine(windows, "System32");
        var sysWow64 = Path.Combine(windows, "SysWOW64");

        if (path.StartsWith(system32, StringComparison.OrdinalIgnoreCase))
        {
            return sysWow64 + path[system32.Length..];
        }

        return path;
    }
}
