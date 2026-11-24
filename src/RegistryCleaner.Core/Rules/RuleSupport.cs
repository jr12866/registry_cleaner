using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules;

/// <summary>
/// The result of probing one path a registry value points at.
/// </summary>
/// <param name="Result">What the probe found.</param>
/// <param name="Path">The path that was probed, after environment expansion.</param>
/// <param name="CouldNotExpand">
/// True when the path contained an environment variable that does not resolve, which
/// means the path itself is not knowable.
/// </param>
public readonly record struct ProbeOutcome(FileProbeResult Result, string? Path, bool CouldNotExpand)
{
    /// <summary>True when the probe proved the file is not there.</summary>
    public bool IsMissing => Result == FileProbeResult.Missing;

    /// <summary>True when the probe could not reach a verdict.</summary>
    public bool IsUnverifiable => Result == FileProbeResult.Unverifiable;
}

/// <summary>
/// Helpers shared by the rules.
/// </summary>
public static class RuleSupport
{
    /// <summary>
    /// Probes a path that a registry value points at.
    /// </summary>
    /// <remarks>
    /// The path is environment-expanded first, and expanded for the view it was read
    /// from: a 32-bit registration that says <c>%CommonProgramFiles%</c> means the
    /// 32-bit Common Files directory. When expansion fails the outcome is unverifiable
    /// rather than missing.
    /// </remarks>
    /// <param name="context">The scan context.</param>
    /// <param name="rawPath">The path as the registry holds it.</param>
    /// <param name="view">The registry view the value was read from.</param>
    public static ProbeOutcome Probe(ScanContext context, string? rawPath, RegistryViewScope view = RegistryViewScope.Default)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return new ProbeOutcome(FileProbeResult.Unverifiable, null, false);
        }

        var viewExpanded = ViewEnvironment.Expand(rawPath, view);

        var resolved = context.FileSystem.ResolveEnvironment(viewExpanded);
        if (resolved is null)
        {
            // A variable that does not resolve means the path is not knowable.
            return new ProbeOutcome(FileProbeResult.Unverifiable, rawPath.Trim(), true);
        }

        resolved = ViewEnvironment.RewriteSystem32For32Bit(resolved, view);

        return new ProbeOutcome(context.FileSystem.Probe(resolved), resolved, false);
    }

    /// <summary>
    /// Reads a value as text, returning null when it is absent or is not text.
    /// </summary>
    public static string? GetText(ScanContext context, RegistryLocation key, string valueName)
    {
        var value = context.Reader.GetValue(key.WithValue(valueName));
        if (value is null)
        {
            return null;
        }

        var text = value.Value.AsString();
        return text.Length == 0 ? null : text;
    }

    /// <summary>
    /// Reads a value as a 32-bit integer.
    /// </summary>
    public static int? GetInt(ScanContext context, RegistryLocation key, string valueName)
    {
        var value = context.Reader.GetValue(key.WithValue(valueName));
        if (value is null)
        {
            return null;
        }

        return value.Value.Data switch
        {
            int i => i,
            uint u => unchecked((int)u),
            _ => null,
        };
    }

    /// <summary>
    /// Returns whether a path lies inside a directory that belongs to Windows itself.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The COM rules must never report an in-box component
    /// (<c>docs/SAFETY.md</c> §4.3). That covers the Windows directory and the
    /// system's Common Files directory, which is where the shared MDAC and ADO
    /// libraries live.
    /// </para>
    /// </remarks>
    public static bool IsInBoxComponent(
        ScanContext context,
        string path,
        RegistryViewScope view = RegistryViewScope.Default)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var expanded = ViewEnvironment.Expand(path, view);
        if (expanded.Length == 0)
        {
            return false;
        }

        foreach (var root in InBoxRoots())
        {
            if (expanded.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// The directories that hold components shipped with Windows.
    /// </summary>
    /// <remarks>
    /// The Windows directory and the system's shared Common Files directory. The
    /// latter holds the in-box MDAC, ADO and ink libraries — components that belong
    /// to Windows and that a cleaner must not offer to remove. A program installed
    /// under <c>Program Files</c> proper is not in this list: those are ordinary
    /// third-party applications, and their registrations may well be genuine
    /// residue.
    /// </remarks>
    private static IEnumerable<string> InBoxRoots()
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (windows.Length > 0)
        {
            yield return windows;
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (programFiles.Length > 0)
        {
            yield return Path.Combine(programFiles, "Common Files");
        }

        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (programFilesX86.Length > 0)
        {
            yield return Path.Combine(programFilesX86, "Common Files");
        }
    }
}
