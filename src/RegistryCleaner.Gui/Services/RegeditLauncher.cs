using System.IO;
using System.Diagnostics;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// Opens a registry location in the Registry Editor.
/// </summary>
/// <remarks>
/// <para>
/// The Registry Editor is the only way to show a person the exact key a finding
/// refers to, with everything around it — the permissions, the last write time, the
/// neighbouring values. So the tool opens it rather than trying to re-create that
/// view of the registry itself.
/// </para>
/// <para>
/// The Editor is only ever asked to <em>look</em>. It is started with a file that
/// names the key and holds no values, so importing it selects the key and changes
/// nothing. The tool never asks the Editor to write anything.
/// </para>
/// </remarks>
internal static class RegeditLauncher
{
    /// <summary>
    /// Opens the key a location refers to.
    /// </summary>
    /// <param name="location">The location to show.</param>
    /// <returns>The failure, or null when the Editor was started.</returns>
    public static string? Open(RegistryLocation location)
    {
        var keyPath = FullPath(location);

        if (keyPath is null)
        {
            return "The Registry Editor cannot show that location.";
        }

        var file = Path.Combine(Path.GetTempPath(), $"RegistryCleaner-{Guid.NewGuid():N}.reg");

        try
        {
            // A .reg file with a key header and no values selects the key and writes
            // nothing: importing it is a way of asking the Editor to open there.
            var content =
                "Windows Registry Editor Version 5.00" + Environment.NewLine +
                Environment.NewLine +
                $"[{keyPath}]" + Environment.NewLine;

            File.WriteAllText(file, content, System.Text.Encoding.Unicode);

            var startInfo = new ProcessStartInfo
            {
                FileName = "regedit.exe",
                Arguments = Quote(file),
                UseShellExecute = true,
            };

            var process = Process.Start(startInfo);

            if (process is null)
            {
                return "The Registry Editor could not be started.";
            }

            // The Editor reads the file as it starts, so the file is left behind for
            // a moment and then cleaned up. A file that cannot be removed is the
            // operating system's business, not a reason to fail the action.
            _ = CleanupAsync(file);

            return null;
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception)
        {
            return ex.Message;
        }
    }

    /// <summary>
    /// Builds the full registry path, the way the Registry Editor spells it.
    /// </summary>
    private static string? FullPath(RegistryLocation location)
    {
        var hive = location.Hive switch
        {
            RegistryHive.HKEY_LOCAL_MACHINE => "HKEY_LOCAL_MACHINE",
            RegistryHive.HKEY_CURRENT_USER => "HKEY_CURRENT_USER",
            RegistryHive.HKEY_CLASSES_ROOT => "HKEY_CLASSES_ROOT",
            RegistryHive.HKEY_USERS => "HKEY_USERS",
            RegistryHive.HKEY_CURRENT_CONFIG => "HKEY_CURRENT_CONFIG",
            _ => null,
        };

        if (hive is null)
        {
            return null;
        }

        var path = string.IsNullOrEmpty(location.KeyPath) ? hive : $"{hive}\\{location.KeyPath}";

        // A value is shown by opening the key that holds it.
        return path;
    }

    /// <summary>
    /// Removes the temporary file after the Editor has had time to read it.
    /// </summary>
    private static async Task CleanupAsync(string path)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(10));

            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The file stays in the temporary directory, where the system will
            // eventually clean it up on its own.
        }
    }

    /// <summary>
    /// Quotes one command-line argument.
    /// </summary>
    private static string Quote(string argument) =>
        argument.Contains(' ', StringComparison.Ordinal)
            ? $"\"{argument.Replace("\"", "\\\"", StringComparison.Ordinal)}\""
            : argument;
}
