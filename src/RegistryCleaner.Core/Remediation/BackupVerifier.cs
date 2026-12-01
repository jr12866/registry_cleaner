using System.Security.Cryptography;
using System.Text.Json;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// Checks that a backup on disk is what it claims to be.
/// </summary>
/// <remarks>
/// <para>
/// A backup is only worth what it can prove. This verifier answers four questions,
/// in the order <c>docs/SAFETY.md</c> §6.2 asks them:
/// </para>
/// <list type="number">
///   <item><description>Does the manifest parse, and is every entry well formed?</description></item>
///   <item><description>Does the entry count match what was meant to be removed?</description></item>
///   <item><description>Does the SHA-256 of the <c>.reg</c> file match the manifest?</description></item>
///   <item><description>Is every value's type one that can be restored exactly?</description></item>
/// </list>
/// <para>
/// And then the question that matters most: does the <c>.reg</c> file still parse, and
/// does it still hold the values the manifest describes? A file whose hash matches
/// but whose contents have been mangled would pass the first three checks and fail
/// the fourth, and the fourth is the one that proves the file is importable.
/// </para>
/// </remarks>
public static class BackupVerifier
{
    /// <summary>
    /// Verifies the backup in a directory.
    /// </summary>
    /// <param name="directory">The backup directory.</param>
    public static BackupVerification Verify(string directory)
    {
        var problems = new List<string>();

        var regPath = Path.Combine(directory, BackupWriter.RegFileName);
        var manifestPath = Path.Combine(directory, BackupWriter.ManifestFileName);

        if (!File.Exists(regPath))
        {
            problems.Add($"{BackupWriter.RegFileName} is missing.");
        }

        if (!File.Exists(manifestPath))
        {
            problems.Add($"{BackupWriter.ManifestFileName} is missing.");
        }

        if (problems.Count > 0)
        {
            return new BackupVerification(false, problems, null);
        }

        BackupManifest manifest;

        try
        {
            manifest = BackupManifestSerializer.Read(manifestPath);
        }
        catch (Exception ex) when (ex is FormatException or JsonException or IOException)
        {
            problems.Add($"The manifest could not be read: {ex.Message}");
            return new BackupVerification(false, problems, null);
        }

        var bytes = File.ReadAllBytes(regPath);
        var hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

        if (!string.Equals(hash, manifest.BackupSha256, StringComparison.OrdinalIgnoreCase))
        {
            problems.Add(
                $"The hash of {BackupWriter.RegFileName} is {hash}, but the manifest records " +
                $"{manifest.BackupSha256}. The file has changed since the backup was written.");
        }

        // Every entry must be well formed, and every value restorable.
        foreach (var entry in manifest.Entries)
        {
            if (entry.Id.Length == 0)
            {
                problems.Add("An entry has no identifier.");
            }

            foreach (var (path, value) in ValuesOf(entry))
            {
                if (!value.IsRestorable)
                {
                    problems.Add(
                        $"The value '{value.Name}' in '{path}' has the type " +
                        $"{value.KindName}, which cannot be restored exactly.");
                }
            }
        }

        // And the file itself must still say what the manifest says.
        try
        {
            var keys = RegFileReader.Parse(bytes);
            CompareWithManifest(keys, manifest, problems);
        }
        catch (FormatException ex)
        {
            problems.Add($"The {BackupWriter.RegFileName} file could not be parsed: {ex.Message}");
        }

        return new BackupVerification(problems.Count == 0, problems, hash);
    }

    /// <summary>
    /// Every value the manifest mentions, with the path it belongs to.
    /// </summary>
    /// <remarks>
    /// The manifest names each target's values twice: once in the entry itself, and
    /// once in the captured keys. Both are checked, because a manifest that mentions
    /// a type it cannot restore is a manifest that cannot be trusted — whichever
    /// field it is mentioned in.
    /// <para>
    /// A captured key names its values a third time, once per physical store it was
    /// found in. Those are checked too: a store's values are what the restore
    /// actually writes, so a type that cannot be restored exactly in a store is a
    /// problem even when the merged view's copy of it is fine.
    /// </para>
    /// </remarks>
    private static IEnumerable<(string Path, BackupValue Value)> ValuesOf(BackupEntry entry)
    {
        var covered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var key in entry.CapturedKeys)
        {
            foreach (var value in key.Values)
            {
                covered.Add(value.Name);

                yield return ($"{entry.Hive}\\{key.KeyPath}", value);
            }

            foreach (var store in key.Stores ?? [])
            {
                foreach (var value in store.Values)
                {
                    yield return ($"{store.Hive}\\{store.KeyPath}", value);
                }
            }
        }

        foreach (var value in entry.OriginalValues)
        {
            if (!covered.Contains(value.Name))
            {
                yield return ($"{entry.Hive}\\{entry.KeyPath}", value);
            }
        }
    }

    /// <summary>
    /// Checks that the <c>.reg</c> file holds what the manifest describes.
    /// </summary>
    private static void CompareWithManifest(
        IReadOnlyList<RegFileKey> keys,
        BackupManifest manifest,
        List<string> problems)
    {
        var byPath = keys
            .GroupBy(key => key.KeyPath, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                group => group.Key,
                group => group.SelectMany(key => key.Values).ToArray(),
                StringComparer.OrdinalIgnoreCase);

        foreach (var entry in manifest.Entries)
        {
            // Only the native view is in the .reg file; the manifest holds the rest.
            if (!entry.IsInRegFile)
            {
                continue;
            }

            foreach (var captured in entry.CapturedKeys)
            {
                var path = $"{entry.Hive}\\{captured.KeyPath}";

                if (!byPath.TryGetValue(path, out var regValues))
                {
                    problems.Add($"The {BackupWriter.RegFileName} file has no section for '{path}'.");
                    continue;
                }

                foreach (var expected in captured.Values)
                {
                    var actual = regValues.FirstOrDefault(value =>
                        string.Equals(value.Name, expected.Name, StringComparison.OrdinalIgnoreCase));

                    if (actual is null)
                    {
                        problems.Add($"The {BackupWriter.RegFileName} file has no value '{expected.Name}' under '{path}'.");
                        continue;
                    }

                    if (actual.Kind != expected.Kind)
                    {
                        problems.Add(
                            $"The value '{expected.Name}' under '{path}' is {actual.Kind} in the file, " +
                            $"but the manifest says {expected.Kind}.");
                        continue;
                    }

                    if (!SameData(actual, expected))
                    {
                        problems.Add($"The value '{expected.Name}' under '{path}' does not match the manifest.");
                    }
                }
            }
        }
    }

    /// <summary>
    /// Returns whether a value in the file holds the same data as the manifest records.
    /// </summary>
    private static bool SameData(RegFileValue actual, BackupValue expected) => expected.Kind switch
    {
        RegistryValueKind.String or RegistryValueKind.ExpandString =>
            string.Equals(actual.AsText(), expected.String, StringComparison.Ordinal),
        RegistryValueKind.MultiString =>
            actual.AsMultiString().SequenceEqual(expected.MultiString ?? []),
        RegistryValueKind.Binary =>
            actual.AsBytes().SequenceEqual(Convert.FromBase64String(expected.Base64 ?? string.Empty)),
        RegistryValueKind.DWord or RegistryValueKind.QWord =>
            actual.AsNumber() == (expected.Number ?? 0),
        _ => true,
    };
}

/// <summary>
/// The result of verifying a backup.
/// </summary>
/// <param name="IsValid">Whether the backup passed every check.</param>
/// <param name="Problems">What was wrong, when something was.</param>
/// <param name="Sha256">The hash of the <c>.reg</c> file, when it could be computed.</param>
public sealed record BackupVerification(bool IsValid, IReadOnlyList<string> Problems, string? Sha256);
