using System.IO;
using RegistryCleaner.Core.Configuration;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// One backup on disk.
/// </summary>
/// <param name="Id">The backup's identifier — the name of its directory.</param>
/// <param name="Directory">Where it lives.</param>
/// <param name="Created">When it was written.</param>
/// <param name="EntryCount">How many targets it holds.</param>
/// <param name="Verifies">Whether it still passes the checks in <c>SAFETY.md</c> §6.2.</param>
/// <param name="Problem">Why it does not verify, when it does not.</param>
internal sealed record BackupInfo(
    string Id,
    string Directory,
    DateTimeOffset Created,
    int EntryCount,
    bool Verifies,
    string? Problem);

/// <summary>
/// Finds the backups the tool has written.
/// </summary>
/// <remarks>
/// Every removal writes a backup first, so the backup directory is the undo history
/// of the tool. A backup that does not verify is still listed — it is listed
/// <em>because</em> it does not verify, and it cannot be restored from, because
/// restoring from a backup that has been damaged would put back bytes that were
/// never there.
/// </remarks>
internal sealed class BackupHistoryService
{
    /// <summary>
    /// Lists the backups on this machine, newest first.
    /// </summary>
    public IReadOnlyList<BackupInfo> List()
    {
        var root = RegistryCleanerPaths.Backups();

        if (!Directory.Exists(root))
        {
            return [];
        }

        var backups = new List<BackupInfo>();

        foreach (var directory in Directory.EnumerateDirectories(root))
        {
            var id = Path.GetFileName(directory);

            if (string.IsNullOrEmpty(id))
            {
                continue;
            }

            backups.Add(Describe(id, directory));
        }

        return [.. backups.OrderByDescending(backup => backup.Created)];
    }

    /// <summary>
    /// Finds the backup that holds a target, if one does.
    /// </summary>
    /// <param name="location">The target to look for.</param>
    /// <returns>
    /// The identifier of the newest backup that captured the target, or null when no
    /// backup holds it.
    /// </returns>
    /// <remarks>
    /// The detail pane says which backup a finding came from, so that a person can
    /// put it back without hunting through the backup directory. The match is on the
    /// exact location — hive, key path, value name and view — because the same key
    /// path exists in both registry views and they are two different keys.
    /// </remarks>
    public string? FindBackupFor(RegistryLocation location)
    {
        foreach (var backup in List())
        {
            var manifestPath = Path.Combine(backup.Directory, BackupWriter.ManifestFileName);

            try
            {
                var manifest = BackupManifestSerializer.Read(manifestPath);

                var holds = manifest.Entries.Any(entry =>
                    entry.Hive == location.Hive &&
                    string.Equals(entry.KeyPath, location.KeyPath, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(entry.ValueName, location.ValueName, StringComparison.OrdinalIgnoreCase) &&
                    entry.View == location.View);

                if (holds)
                {
                    return backup.Id;
                }
            }
            catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException or IOException)
            {
                // A backup that cannot be read holds nothing we can point at.
            }
        }

        return null;
    }

    /// <summary>
    /// Describes one backup.
    /// </summary>
    private static BackupInfo Describe(string id, string directory)
    {
        var manifestPath = Path.Combine(directory, BackupWriter.ManifestFileName);

        DateTimeOffset created;
        int entryCount;

        try
        {
            var manifest = BackupManifestSerializer.Read(manifestPath);

            created = manifest.CreatedUtc;
            entryCount = manifest.Entries.Count;
        }
        catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException or IOException)
        {
            // The manifest cannot be read. The backup is still listed — a backup that
            // cannot be read is exactly the one a person needs to know about — but
            // nothing can be restored from it.
            return new BackupInfo(id, directory, DateTimeOffset.MinValue, 0, false, ex.Message);
        }

        var verification = BackupVerifier.Verify(directory);

        return new BackupInfo(
            id,
            directory,
            created,
            entryCount,
            verification.IsValid,
            verification.IsValid ? null : string.Join(" ", verification.Problems));
    }
}
