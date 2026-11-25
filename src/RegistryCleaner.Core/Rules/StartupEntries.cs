using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules;

/// <summary>
/// Where the startup entries live, and how to ask whether one is still there.
/// </summary>
/// <remarks>
/// <para>
/// Two rules need the same answer to the same question. R-012 reports a startup entry
/// whose program is gone; R-013 reports the approval record that is left behind when
/// such an entry is deleted. They have to agree on where the entries are, so the
/// answer lives here rather than in either of them.
/// </para>
/// <para>
/// The Run key is not redirected for the per-user hive, so the 32-bit view of the
/// per-user Run key is the same key. The machine-wide Run key is redirected, and the
/// 32-bit view of it is the <c>Wow6432Node</c> copy — which is a different set of
/// entries, and is what <c>StartupApproved\Run32</c> approves.
/// </para>
/// </remarks>
public static class StartupEntries
{
    /// <summary>
    /// The path of the <c>CurrentVersion</c> key, relative to the hive.
    /// </summary>
    public const string CurrentVersionPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion";

    /// <summary>
    /// The path of the Run key, relative to the hive.
    /// </summary>
    public const string RunPath = CurrentVersionPath + @"\Run";

    /// <summary>
    /// Returns whether the Run key holds a startup entry with this name.
    /// </summary>
    /// <param name="context">The scan context.</param>
    /// <param name="hive">The hive the Run key lives in.</param>
    /// <param name="view">The registry view to read.</param>
    /// <param name="name">The name of the entry.</param>
    /// <remarks>
    /// The comparison is case-insensitive, because the registry is.
    /// </remarks>
    public static bool HasEntry(ScanContext context, RegistryHive hive, RegistryViewScope view, string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        var key = new RegistryLocation(hive, RunPath, null, view);

        return context.Reader.GetValueNames(key)
            .Any(existing => string.Equals(existing, name, StringComparison.OrdinalIgnoreCase));
    }
}
