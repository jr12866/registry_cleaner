using System.Security.Cryptography;

namespace RegistryCleaner.Core.Configuration;

/// <summary>
/// Where the tool keeps its files on disk.
/// </summary>
/// <remarks>
/// <para>
/// Everything lives under <c>%ProgramData%\RegistryCleaner</c>. That directory is
/// readable and writable by an administrator, it survives a per-user profile change,
/// and it is not a temporary directory — a backup that lives in <c>%TEMP%</c> is a
/// backup that gets cleaned up by somebody else's housekeeping.
/// </para>
/// <para>
/// The paths are overridable so that tests never write to the machine's real
/// program-data directory.
/// </para>
/// </remarks>
public static class RegistryCleanerPaths
{
    /// <summary>
    /// The tool's root directory.
    /// </summary>
    /// <param name="rootDirectory">An explicit root, or null for the default.</param>
    public static string Root(string? rootDirectory = null) =>
        rootDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "RegistryCleaner");

    /// <summary>
    /// The directory the backups live in.
    /// </summary>
    public static string Backups(string? rootDirectory = null) =>
        Path.Combine(Root(rootDirectory), "Backups");

    /// <summary>
    /// The directory the journals live in.
    /// </summary>
    public static string Journals(string? rootDirectory = null) =>
        Path.Combine(Root(rootDirectory), "Journals");

    /// <summary>
    /// The full path of a backup directory.
    /// </summary>
    public static string Backup(string backupId, string? rootDirectory = null) =>
        Path.Combine(Backups(rootDirectory), backupId);

    /// <summary>
    /// Resolves a backup id to the directory it names.
    /// </summary>
    /// <param name="backupId">The id, as the user typed it.</param>
    /// <param name="rootDirectory">An explicit root, or null for the default.</param>
    /// <returns>The directory, or null when the id does not name one.</returns>
    /// <remarks>
    /// <para>
    /// An id is a folder name, not a path. An id of <c>..\..\Windows</c> would
    /// otherwise send the command off to restore from somewhere it has no business
    /// being, so the resolved directory has to be a direct child of the backups
    /// directory and nothing else.
    /// </para>
    /// </remarks>
    public static string? ResolveBackup(string? backupId, string? rootDirectory = null)
    {
        var root = Path.GetFullPath(Backups(rootDirectory));
        var id = backupId?.Trim() ?? string.Empty;

        if (id.Length == 0)
        {
            return null;
        }

        string candidate;

        try
        {
            candidate = Path.GetFullPath(Path.Combine(root, id));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        var parent = Path.GetDirectoryName(candidate.TrimEnd(Path.DirectorySeparatorChar));

        return string.Equals(
            parent?.TrimEnd(Path.DirectorySeparatorChar),
            root.TrimEnd(Path.DirectorySeparatorChar),
            StringComparison.OrdinalIgnoreCase)
            ? candidate
            : null;
    }

    /// <summary>
    /// The full path of a journal file.
    /// </summary>
    public static string Journal(string journalId, string? rootDirectory = null) =>
        Path.Combine(Journals(rootDirectory), $"{journalId}.jsonl");

    /// <summary>
    /// Generates an identifier for a backup or a journal.
    /// </summary>
    /// <remarks>
    /// The format is a timestamp followed by four hex characters:
    /// <c>20261126-200200-a41f</c>. The timestamp sorts the directories in the order
    /// they were created, and the random suffix keeps two backups started in the same
    /// second from colliding.
    /// </remarks>
    public static string NewId(DateTimeOffset? now = null)
    {
        var stamp = (now ?? DateTimeOffset.Now).ToString("yyyyMMdd-HHmmss");
        var suffix = RandomNumberGenerator.GetBytes(2);
        return $"{stamp}-{Convert.ToHexString(suffix).ToLowerInvariant()}";
    }
}
