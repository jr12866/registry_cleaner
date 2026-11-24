using System.Collections.Concurrent;

namespace RegistryCleaner.Core.Registry;

/// <summary>
/// Probes the real filesystem for the paths that registry values point at.
/// </summary>
/// <remarks>
/// <para>
/// This is the production counterpart to the test harness's fake probe, and it exists
/// to get one distinction right: <see cref="FileProbeResult.Unverifiable"/> is not
/// <see cref="FileProbeResult.Missing"/>. A disconnected network share, an absent
/// removable drive, and a path whose environment variables cannot be expanded are all
/// unverifiable. Reporting them as missing is the classic registry-cleaner false
/// positive (see <c>docs/HOW-IT-WORKS.md</c> §3).
/// </para>
/// <para>
/// Results are cached by path, because rules probe the same paths repeatedly.
/// </para>
/// </remarks>
public sealed class PhysicalFileSystemProbe : IFileSystemProbe
{
    private readonly ConcurrentDictionary<string, FileProbeResult> _cache = new(StringComparer.OrdinalIgnoreCase);

    /// <inheritdoc />
    public FileProbeResult Probe(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return FileProbeResult.Unverifiable;
        }

        var candidate = path.Trim().Trim('"');
        return _cache.GetOrAdd(candidate, ProbeCore);
    }

    /// <inheritdoc />
    public string? ResolveEnvironment(string rawPath) => Expand(rawPath);

    /// <summary>
    /// Probes one path.
    /// </summary>
    private static FileProbeResult ProbeCore(string rawPath)
    {
        var expanded = Expand(rawPath);
        if (expanded is null)
        {
            // An environment variable that cannot be expanded means the path is not
            // knowable. See docs/SAFETY.md §3: cap the confidence, never assert absence.
            return FileProbeResult.Unverifiable;
        }

        var kind = Classify(expanded);

        try
        {
            _ = File.GetAttributes(expanded);
            return FileProbeResult.Exists;
        }
        catch (FileNotFoundException)
        {
            return kind == PathKind.Local ? FileProbeResult.Missing : FileProbeResult.Unverifiable;
        }
        catch (DirectoryNotFoundException)
        {
            return kind == PathKind.Local ? FileProbeResult.Missing : FileProbeResult.Unverifiable;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return FileProbeResult.Unverifiable;
        }
    }

    /// <summary>
    /// Expands environment variables, returning null when the path cannot be expanded.
    /// </summary>
    private static string? Expand(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return null;
        }

        var trimmed = rawPath.Trim().Trim('"');
        if (trimmed.Length == 0)
        {
            return null;
        }

        var expanded = Environment.ExpandEnvironmentVariables(trimmed);

        // ExpandEnvironmentVariables leaves an unknown variable untouched, so a
        // surviving '%' means the path could not be expanded.
        return expanded.Contains('%') ? null : expanded;
    }

    /// <summary>
    /// Works out what kind of location a path is, because the answer decides whether an
    /// absent file is really absent.
    /// </summary>
    private static PathKind Classify(string path)
    {
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            // A UNC path: the share may simply not be mounted.
            return PathKind.Network;
        }

        string root;
        try
        {
            root = Path.GetPathRoot(path) ?? string.Empty;
        }
        catch (ArgumentException)
        {
            return PathKind.Malformed;
        }

        if (root.Length == 0 || !root.EndsWith('\\', StringComparison.Ordinal))
        {
            // A relative path resolves against the current directory: treat it as local.
            return PathKind.Local;
        }

        DriveInfo drive;
        try
        {
            drive = new DriveInfo(root);
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException)
        {
            // The drive letter is not present at all — removable media that is not
            // inserted, most likely.
            return PathKind.Absent;
        }

        try
        {
            return drive.DriveType switch
            {
                DriveType.Network => PathKind.Network,
                DriveType.Removable => PathKind.Removable,
                DriveType.CDRom => PathKind.Removable,
                _ => PathKind.Local,
            };
        }
        catch (IOException)
        {
            // The drive exists but is not ready.
            return PathKind.Absent;
        }
    }

    /// <summary>
    /// The kinds of location a registry value can point at.
    /// </summary>
    private enum PathKind
    {
        /// <summary>A path on the local disk.</summary>
        Local,

        /// <summary>A UNC path or a mapped network drive.</summary>
        Network,

        /// <summary>Removable media or an optical drive.</summary>
        Removable,

        /// <summary>A drive letter that is not currently present.</summary>
        Absent,

        /// <summary>A path that cannot be parsed.</summary>
        Malformed,
    }
}
