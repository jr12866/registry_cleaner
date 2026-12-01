using System.Security.Cryptography;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Configuration;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// Writes a backup: the <c>.reg</c> file a person can import, and the manifest the tool
/// restores from.
/// </summary>
/// <remarks>
/// <para>
/// The writer captures the state of every target <em>as it is at the moment of the
/// backup</em>, not as it was described in the plan. The plan says what the user
/// reviewed; the backup holds what is actually there. When the two disagree, the
/// entry is marked <see cref="BackupEntryState.Changed"/> and the apply step skips it
/// rather than removing something the user never saw (ADR-014).
/// </para>
/// <para>
/// A key target is captured whole, with every key beneath it, because restoring a
/// deleted key means restoring its subtree. A value target is captured as that one
/// value.
/// </para>
/// </remarks>
public sealed class BackupWriter : IBackupWriter
{
    /// <summary>The name of the <c>.reg</c> file inside a backup directory.</summary>
    public const string RegFileName = "backup.reg";

    /// <summary>The name of the manifest inside a backup directory.</summary>
    public const string ManifestFileName = "manifest.json";

    private readonly IRegistryReader _reader;
    private readonly string? _rootDirectory;

    /// <summary>
    /// Creates a writer over a reader.
    /// </summary>
    /// <param name="reader">The read-only registry access.</param>
    /// <param name="rootDirectory">
    /// Where the tool keeps its files. Defaults to <c>%ProgramData%\RegistryCleaner</c>.
    /// </param>
    public BackupWriter(IRegistryReader reader, string? rootDirectory = null)
    {
        _reader = reader;
        _rootDirectory = rootDirectory;
    }

    /// <summary>
    /// Writes a backup of the plan's targets.
    /// </summary>
    /// <param name="plan">The plan whose targets are captured.</param>
    /// <param name="directory">
    /// Where to write the backup. Defaults to a new directory under the backups root.
    /// </param>
    /// <param name="cancellation">Stops the capture when signalled.</param>
    /// <exception cref="IOException">The backup could not be written or verified.</exception>
    public BackupResult Write(
        PlanDocument plan,
        string? directory = null,
        CancellationToken cancellation = default)
    {
        var backupId = RegistryCleanerPaths.NewId();
        var targetDirectory = directory ?? RegistryCleanerPaths.Backup(backupId, _rootDirectory);

        Directory.CreateDirectory(targetDirectory);

        var entries = new List<BackupEntry>();
        var regKeys = new List<RegFileKey>();

        foreach (var planEntry in plan.Entries)
        {
            cancellation.ThrowIfCancellationRequested();

            var (entry, keys) = Capture(planEntry);
            entries.Add(entry);

            // Only the native view goes into the .reg file. The format cannot say
            // which view a key belongs to, and importing a 32-bit key into the
            // native view would put it back in the wrong place — worse than leaving
            // it out. The manifest still holds it, and the manifest is what the
            // restore reads.
            if (entry.IsInRegFile)
            {
                regKeys.AddRange(keys);
            }
        }

        var regPath = Path.Combine(targetDirectory, RegFileName);
        var bytes = RegFileExporter.ToRegFileBytes(regKeys);

        File.WriteAllBytes(regPath, bytes);

        var manifest = new BackupManifest(
            BackupManifest.CurrentSchemaVersion,
            backupId,
            DateTimeOffset.UtcNow,
            Environment.MachineName,
            Environment.UserName,
            plan.ScanStartedAt.ToString("yyyyMMdd-HHmmss"),
            ComputeHash(bytes),
            entries);

        var manifestPath = Path.Combine(targetDirectory, ManifestFileName);
        BackupManifestSerializer.Write(manifest, manifestPath);

        // The backup is not a backup until it has been read back and proved. If the
        // verification fails, the incomplete directory is removed and the caller is
        // told — a half-written backup is worse than no backup, because it looks like
        // a safety net that is not there.
        var verification = BackupVerifier.Verify(targetDirectory);

        if (!verification.IsValid)
        {
            TryDelete(targetDirectory);

            throw new IOException(
                "The backup was written but did not verify, and has been removed: " +
                string.Join(" ", verification.Problems));
        }

        return new BackupResult(
            backupId,
            targetDirectory,
            regPath,
            manifestPath,
            manifest,
            verification);
    }

    /// <summary>
    /// Captures one target.
    /// </summary>
    /// <returns>The entry, and the keys the <c>.reg</c> file holds for it.</returns>
    private (BackupEntry Entry, IReadOnlyList<RegFileKey> Keys) Capture(PlanEntry planEntry)
    {
        var key = new RegistryLocation(planEntry.Hive, planEntry.KeyPath, null, planEntry.View);

        if (planEntry.Kind == FindingKind.Value)
        {
            return CaptureValue(planEntry, key);
        }

        return CaptureKey(planEntry, key);
    }

    /// <summary>
    /// Captures a single value.
    /// </summary>
    private (BackupEntry Entry, IReadOnlyList<RegFileKey> Keys) CaptureValue(
        PlanEntry planEntry,
        RegistryLocation key)
    {
        var value = _reader.GetValue(key.WithValue(planEntry.ValueName ?? string.Empty));

        if (value is null)
        {
            // The value is gone. There is nothing to capture, and nothing to restore.
            return (
                new BackupEntry(
                    planEntry.Id,
                    planEntry.RuleId,
                    planEntry.Hive,
                    planEntry.KeyPath,
                    planEntry.ValueName,
                    planEntry.View,
                    planEntry.Kind,
                    planEntry.Risk,
                    planEntry.Confidence,
                    planEntry.Evidence,
                    [],
                    [],
                    [],
                    BackupEntryState.Missing),
                []);
        }

        var backupValue = ToBackupValue(value.Value);
        var state = MatchesPlan(planEntry, [backupValue]) ? BackupEntryState.Captured : BackupEntryState.Changed;

        var entry = new BackupEntry(
            planEntry.Id,
            planEntry.RuleId,
            planEntry.Hive,
            planEntry.KeyPath,
            planEntry.ValueName,
            planEntry.View,
            planEntry.Kind,
            planEntry.Risk,
            planEntry.Confidence,
            planEntry.Evidence,
            [backupValue],
            [],
            [new CapturedKey(
                planEntry.KeyPath,
                [backupValue],
                CaptureStores(planEntry.Hive, planEntry.View, planEntry.KeyPath, [backupValue], theKeyItself: false))],
            state);

        var regKey = new RegFileKey(FullPath(planEntry.Hive, planEntry.KeyPath), [ToRegFileValue(backupValue)]);

        return (entry, [regKey]);
    }

    /// <summary>
    /// Captures a key and everything beneath it.
    /// </summary>
    private (BackupEntry Entry, IReadOnlyList<RegFileKey> Keys) CaptureKey(
        PlanEntry planEntry,
        RegistryLocation key)
    {
        if (!_reader.KeyExists(key))
        {
            return (
                new BackupEntry(
                    planEntry.Id,
                    planEntry.RuleId,
                    planEntry.Hive,
                    planEntry.KeyPath,
                    planEntry.ValueName,
                    planEntry.View,
                    planEntry.Kind,
                    planEntry.Risk,
                    planEntry.Confidence,
                    planEntry.Evidence,
                    [],
                    [],
                    [],
                    BackupEntryState.Missing),
                []);
        }

        var captured = new List<CapturedKey>();
        var regKeys = new List<RegFileKey>();
        var ownValues = new List<BackupValue>();

        foreach (var (path, values) in EnumerateSubtree(key))
        {
            var backupValues = values.Select(ToBackupValue).ToArray();

            // Where the key physically lives, and what each store held on its own.
            // Without this a restore cannot tell the machine's class store from the
            // user's, and puts the key back in the wrong one.
            var stores = CaptureStores(planEntry.Hive, planEntry.View, path, backupValues, theKeyItself: true);

            captured.Add(new CapturedKey(path, backupValues, stores));
            regKeys.Add(new RegFileKey(FullPath(planEntry.Hive, path), backupValues.Select(ToRegFileValue).ToArray()));

            if (path.Equals(planEntry.KeyPath, StringComparison.OrdinalIgnoreCase))
            {
                ownValues.AddRange(backupValues);
            }
        }

        var subKeyNames = _reader.GetSubKeyNames(key);

        var state = MatchesPlan(planEntry, ownValues)
            ? BackupEntryState.Captured
            : BackupEntryState.Changed;

        var entry = new BackupEntry(
            planEntry.Id,
            planEntry.RuleId,
            planEntry.Hive,
            planEntry.KeyPath,
            planEntry.ValueName,
            planEntry.View,
            planEntry.Kind,
            planEntry.Risk,
            planEntry.Confidence,
            planEntry.Evidence,
            ownValues,
            subKeyNames,
            captured,
            state);

        return (entry, regKeys);
    }

    /// <summary>
    /// Captures where a key physically lives, and what each store held.
    /// </summary>
    /// <param name="hive">The hive the key was read from.</param>
    /// <param name="view">The registry view it was read in.</param>
    /// <param name="keyPath">The key's path, relative to the hive.</param>
    /// <param name="captured">The values the backup captured for this target.</param>
    /// <param name="theKeyItself">
    /// Whether the key itself is part of what was removed. It is for a key target,
    /// and not for a value target: a value target removes one value out of a key, and
    /// the rest of that key's values are none of the backup's business.
    /// </param>
    /// <remarks>
    /// <para>
    /// For most keys this is one store: the key itself. For a key under
    /// <c>HKEY_CLASSES_ROOT</c> it is whichever of the two class stores holds the
    /// key — or both, if the key is in both.
    /// </para>
    /// <para>
    /// A store records <b>the captured values it holds, with its own data</b>. The
    /// captured values are what the machine shows, which for a merged hive is the
    /// union of the stores' values; what each store held on its own is the truth the
    /// restore needs. A store that holds none of them is left out, unless the key
    /// itself is what was removed.
    /// </para>
    /// </remarks>
    private IReadOnlyList<BackupStore> CaptureStores(
        RegistryHive hive,
        RegistryViewScope view,
        string keyPath,
        IReadOnlyList<BackupValue> captured,
        bool theKeyItself)
    {
        var location = new RegistryLocation(hive, keyPath, null, view);
        var names = captured.Select(value => value.Name).ToArray();

        var stores = new List<BackupStore>();

        foreach (var store in RegistryStores.For(location, _reader))
        {
            var held = store.Values
                .Where(value => names.Contains(value.Name, StringComparer.OrdinalIgnoreCase))
                .Select(ToBackupValue)
                .ToArray();

            if (held.Length == 0 && !theKeyItself)
            {
                // The store does not hold what was removed. Recreating the key there
                // would create something that was never there.
                continue;
            }

            stores.Add(new BackupStore(store.Hive, store.KeyPath, store.View, held));
        }

        return stores;
    }

    /// <summary>
    /// Walks a key and its descendants.
    /// </summary>
    /// <remarks>
    /// <see cref="IRegistryReader.EnumerateSubKeys"/> is already recursive — it
    /// returns every descendant, not just the immediate children — so the walk is one
    /// call, not a descent.
    /// </remarks>
    private IEnumerable<(string Path, IReadOnlyList<RegistryValue> Values)> EnumerateSubtree(RegistryLocation root)
    {
        yield return (root.KeyPath, ReadValues(root));

        foreach (var child in _reader.EnumerateSubKeys(root))
        {
            yield return (child.KeyPath, ReadValues(child));
        }
    }

    /// <summary>
    /// Reads a key's values.
    /// </summary>
    private IReadOnlyList<RegistryValue> ReadValues(RegistryLocation key)
    {
        var values = new List<RegistryValue>();

        foreach (var name in _reader.GetValueNames(key))
        {
            var value = _reader.GetValue(key.WithValue(name));

            if (value is not null)
            {
                values.Add(value.Value);
            }
        }

        return values;
    }

    /// <summary>
    /// Returns whether the target still matches what the plan recorded.
    /// </summary>
    /// <remarks>
    /// The plan holds a hash of each value, not the values themselves (ADR-023), so
    /// this compares hashes. A plan that recorded no hash — one written by an older
    /// tool, or by hand — is not compared, because there is nothing to compare against.
    /// </remarks>
    private bool MatchesPlan(PlanEntry planEntry, IReadOnlyList<BackupValue> captured)
    {
        if (planEntry.CurrentValues.Count == 0)
        {
            return true;
        }

        foreach (var expected in planEntry.CurrentValues)
        {
            if (expected.Sha256 is null)
            {
                // The plan did not record a hash for this value — most likely because
                // its name is on the sensitive list. Nothing to compare.
                continue;
            }

            var match = captured.FirstOrDefault(value =>
                string.Equals(value.Name, expected.Name, StringComparison.OrdinalIgnoreCase));

            if (match is null)
            {
                return false;
            }

            if (!string.Equals(HashOf(match), expected.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Hashes a captured value.
    /// </summary>
    /// <remarks>
    /// The same hash the plan records, computed the same way — see
    /// <see cref="RegistryValueHash"/>. If the two disagreed, every target would
    /// look as though it had changed since the plan was written.
    /// </remarks>
    private static string? HashOf(BackupValue value) => RegistryValueHash.Compute(
        value.Kind,
        value.String,
        value.MultiString,
        value.Base64 is null ? null : Convert.FromBase64String(value.Base64),
        value.Number);

    /// <summary>
    /// Converts a registry value into the form the manifest holds.
    /// </summary>
    private static BackupValue ToBackupValue(RegistryValue value) => value.Kind switch
    {
        RegistryValueKind.String => new BackupValue(value.Name, value.Kind, String: value.AsString()),
        RegistryValueKind.ExpandString => new BackupValue(value.Name, value.Kind, String: value.AsString()),
        RegistryValueKind.MultiString => new BackupValue(value.Name, value.Kind, MultiString: value.AsMultiString()),
        RegistryValueKind.Binary => new BackupValue(
            value.Name,
            value.Kind,
            Base64: Convert.ToBase64String(value.Data as byte[] ?? [])),
        RegistryValueKind.DWord => new BackupValue(
            value.Name,
            value.Kind,
            Number: value.Data is uint unsigned ? unsigned : value.Data is int signed ? signed : 0),
        RegistryValueKind.QWord => new BackupValue(
            value.Name,
            value.Kind,
            Number: value.Data is ulong wide ? unchecked((long)wide) : value.Data is long number ? number : 0),
        _ => new BackupValue(value.Name, value.Kind, String: value.AsString()),
    };

    /// <summary>
    /// Converts a captured value into the form the <c>.reg</c> file holds.
    /// </summary>
    private static RegFileValue ToRegFileValue(BackupValue value) => value.Kind switch
    {
        RegistryValueKind.String => new RegFileValue(value.Name, value.Kind, value.String),
        RegistryValueKind.ExpandString => new RegFileValue(value.Name, value.Kind, value.String),
        RegistryValueKind.MultiString => new RegFileValue(value.Name, value.Kind, value.MultiString?.ToArray()),
        RegistryValueKind.Binary => new RegFileValue(
            value.Name,
            value.Kind,
            Convert.FromBase64String(value.Base64 ?? string.Empty)),
        RegistryValueKind.DWord => new RegFileValue(value.Name, value.Kind, (int)(value.Number ?? 0)),
        RegistryValueKind.QWord => new RegFileValue(value.Name, value.Kind, value.Number ?? 0),
        _ => new RegFileValue(value.Name, value.Kind, value.String),
    };

    /// <summary>
    /// Builds the full registry path of a key, as the Registry Editor writes it.
    /// </summary>
    private static string FullPath(RegistryHive hive, string keyPath) => $"{hive}\\{keyPath}";

    /// <summary>
    /// Hashes a file's bytes.
    /// </summary>
    private static string ComputeHash(byte[] bytes) =>
        Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    /// <summary>
    /// Removes a directory that failed verification.
    /// </summary>
    private static void TryDelete(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The backup is unusable either way. A directory that cannot be removed is
            // reported by the caller through the verification failure.
        }
    }
}

/// <summary>
/// What a backup run produced.
/// </summary>
/// <param name="BackupId">The backup's identifier.</param>
/// <param name="Directory">Where the backup was written.</param>
/// <param name="RegFilePath">The <c>.reg</c> file.</param>
/// <param name="ManifestPath">The manifest.</param>
/// <param name="Manifest">The manifest that was written.</param>
/// <param name="Verification">The result of reading the backup back.</param>
public sealed record BackupResult(
    string BackupId,
    string Directory,
    string RegFilePath,
    string ManifestPath,
    BackupManifest Manifest,
    BackupVerification Verification);
