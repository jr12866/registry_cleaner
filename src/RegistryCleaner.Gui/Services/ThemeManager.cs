using System.IO;
using System.Windows;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// Chooses the palette that matches the system light/dark setting.
/// </summary>
/// <remarks>
/// <para>
/// The application follows the system setting, rather than offering a switch of its
/// own: a tool that looks out of place next to the rest of the machine is a tool
/// people use less, and a switch in the corner of a window that cleans the registry
/// is not where anyone looks for a preference (docs/UI.md section 2.8).
/// </para>
/// <para>
/// Windows records the setting under
/// <c>HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize</c> in the
/// value <c>AppsUseLightTheme</c>. That is the same reader the rest of the tool uses,
/// so nothing new is introduced to read it.
/// </para>
/// </remarks>
internal static class ThemeManager
{
    private const string PersonalizePath = @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
    private const string LightThemeValue = "AppsUseLightTheme";

    /// <summary>
    /// Merges the palette the system is using into the application's resources.
    /// </summary>
    public static void Apply()
    {
        var application = Application.Current;

        if (application is null)
        {
            return;
        }

        var isLight = IsLightTheme();
        var source = new Uri(
            $"pack://application:,,,/Resources/Themes/{(isLight ? "Light" : "Dark")}.xaml",
            UriKind.Absolute);

        application.Resources.MergedDictionaries.Insert(0, new ResourceDictionary { Source = source });
    }

    /// <summary>
    /// Returns whether the system is in light mode.
    /// </summary>
    /// <remarks>
    /// A registry that cannot be read — because it is not there, or because the
    /// process cannot see it — leaves the application in light mode, which is the
    /// setting Windows itself starts in.
    /// </remarks>
    private static bool IsLightTheme()
    {
        try
        {
            var reader = new WindowsRegistryReader();

            var location = new RegistryLocation(
                RegistryHive.HKEY_CURRENT_USER,
                PersonalizePath,
                RegistryViewScope.Default);

            var value = reader.GetValue(location.WithValue(LightThemeValue));

            if (value is not null && value.Value.Data is int light)
            {
                return light != 0;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The setting is not readable. Light mode is the safe default.
        }

        return true;
    }
}
