using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// What happened to one restored target.
/// </summary>
public enum RestoreOutcome
{
    /// <summary>The target was restored.</summary>
    Restored,

    /// <summary>The target would have been restored, in a dry run.</summary>
    WouldRestore,

    /// <summary>The target was deliberately not restored, and the reason is known.</summary>
    Skipped,

    /// <summary>
    /// The target was put back as far as it could be, and something was left out.
    /// </summary>
    Partial,

    /// <summary>The restoration did not happen.</summary>
    Failed,
}

/// <summary>
/// What happened to one restored target, and why.
/// </summary>
/// <param name="Id">The finding's identifier the backup was taken for.</param>
/// <param name="RuleId">The rule that found it.</param>
/// <param name="Target">The registry location.</param>
/// <param name="Outcome">What happened.</param>
/// <param name="Reason">Why it happened, in plain words.</param>
public sealed record RestoreItemResult(
    string Id,
    string RuleId,
    string Target,
    RestoreOutcome Outcome,
    string Reason);

/// <summary>
/// The result of a restore.
/// </summary>
/// <param name="BackupId">The backup that was restored from.</param>
/// <param name="Items">What happened to each target.</param>
/// <param name="IsDryRun">Whether the restoration was withheld.</param>
public sealed record RestoreResult(
    string BackupId,
    IReadOnlyList<RestoreItemResult> Items,
    bool IsDryRun)
{
    /// <summary>How many targets were restored.</summary>
    public int RestoredCount => Items.Count(item => item.Outcome == RestoreOutcome.Restored);

    /// <summary>How many targets would have been restored, in a dry run.</summary>
    public int WouldRestoreCount => Items.Count(item => item.Outcome == RestoreOutcome.WouldRestore);

    /// <summary>How many targets were deliberately not restored.</summary>
    public int SkippedCount => Items.Count(item => item.Outcome == RestoreOutcome.Skipped);

    /// <summary>How many targets were put back in part.</summary>
    public int PartialCount => Items.Count(item => item.Outcome == RestoreOutcome.Partial);

    /// <summary>How many restorations did not happen.</summary>
    public int FailedCount => Items.Count(item => item.Outcome == RestoreOutcome.Failed);

    /// <summary>
    /// Whether the restore finished with something left undone.
    /// </summary>
    /// <remarks>
    /// A partial restore is still a restore: what was put back is what was put back,
    /// and the journal says which items did not go. What it is not is a complete one,
    /// and a caller that only checks the exit code needs to be able to tell.
    /// </remarks>
    public bool IsPartial => PartialCount > 0 || FailedCount > 0;
}

/// <summary>
/// Why a backup could not be restored from.
/// </summary>
public enum RestoreBackupFailure
{
    /// <summary>There is no backup there.</summary>
    NotFound = 0,

    /// <summary>The manifest could not be read.</summary>
    Unreadable = 1,

    /// <summary>The manifest is a format this tool does not read.</summary>
    WrongSchema = 2,

    /// <summary>The backup does not verify.</summary>
    DoesNotVerify = 3,
}

/// <summary>
/// Thrown when a backup cannot be restored from.
/// </summary>
/// <remarks>
/// A restore reads a backup that was written at some other time, possibly by another
/// version of the tool. Everything that can go wrong with that is a reason to stop
/// before a single value is written, and each of them says which reason it was, so
/// that the command line can report it and the tests can prove it.
/// </remarks>
public sealed class RestoreBackupException : Exception
{
    /// <summary>
    /// Creates the exception.
    /// </summary>
    /// <param name="failure">Why the backup could not be restored from.</param>
    /// <param name="message">What went wrong, in plain words.</param>
    /// <param name="problems">The detail, when there is any.</param>
    public RestoreBackupException(
        RestoreBackupFailure failure,
        string message,
        IReadOnlyList<string>? problems = null)
        : base(message)
    {
        Failure = failure;
        Problems = problems ?? [];
    }

    /// <summary>Why the backup could not be restored from.</summary>
    public RestoreBackupFailure Failure { get; }

    /// <summary>The detail of what went wrong, when there was any.</summary>
    public IReadOnlyList<string> Problems { get; }
}

/// <summary>
/// Puts back what a backup holds.
/// </summary>
/// <remarks>
/// <para>
/// A restore is the other half of the backup, and it has one rule: put back exactly
/// what was taken, with exactly the type it had. A value that was a
/// <c>REG_MULTI_SZ</c> goes back as a <c>REG_MULTI_SZ</c>, in the same order; a value
/// that was a <c>REG_EXPAND_SZ</c> goes back unexpanded, because that is how it was
/// read and expanding it now would write a different value.
/// </para>
/// <para>
/// <b>It is idempotent.</b> Running it twice produces the same registry as running it
/// once: a key that is already there is left alone, and a value that is already there
/// is written again with the same bytes. A restore that could be run twice by accident
/// would be a restore that could not be trusted.
/// </para>
/// <para>
/// <b>It restores nothing it did not capture.</b> An entry the backup found missing is
/// skipped: there was nothing there, and putting something back would invent it. An
/// entry the backup found <em>changed</em> is skipped too, and for the same reason the
/// apply step skipped it: the apply never removed it, because the user never saw the
/// state it was in. Restoring it would overwrite whatever the user has done since
/// with a copy of something they never looked at.
/// </para>
/// <para>
/// <b>It puts each key back where it came from.</b> A key under
/// <c>HKEY_CLASSES_ROOT</c> can live in the machine's class store or in the user's,
/// and the merged view the machine shows cannot say which. The backup records the
/// physical store of every key it captured, and the restore puts it back in that
/// store — not in the first one the hive plan names. A key that was registered for
/// one user does not come back registered for everybody.
/// </para>
/// <para>
/// <b>It does not delete the backup.</b> The backup is the archive; the user is told it
/// can be removed by hand.
/// </para>
/// </remarks>
public sealed class RestoreService
{
    private readonly IRegistryWriter _writer;
    private readonly IAuditJournal _journal;

    /// <summary>
    /// Creates a restore service.
    /// </summary>
    /// <param name="writer">The only thing that writes to the registry.</param>
    /// <param name="journal">Records every restored item.</param>
    public RestoreService(IRegistryWriter writer, IAuditJournal journal)
    {
        _writer = writer;
        _journal = journal;
    }

    /// <summary>
    /// Restores the backup in a directory.
    /// </summary>
    /// <param name="directory">The backup directory.</param>
    /// <param name="dryRun">Report what would be restored, and restore nothing.</param>
    /// <param name="cancellation">Stops the restore when signalled.</param>
    /// <exception cref="RestoreBackupException">
    /// The backup is missing, unreadable, in a format this tool does not read, or does
    /// not verify. Nothing was written to the registry.
    /// </exception>
    /// <remarks>
    /// The checks happen before anything is written, and they are the same ones the
    /// apply step made when it wrote the backup: the manifest has to parse, it has to
    /// be a format this tool reads, and the backup has to verify. A backup that does
    /// not verify is not a restore point — it is a file that happens to be in the
    /// right folder, and restoring from it could put back bytes that were never there.
    /// </remarks>
    public RestoreResult RestoreFrom(
        string directory,
        bool dryRun = false,
        CancellationToken cancellation = default)
    {
        var manifestPath = Path.Combine(directory, BackupWriter.ManifestFileName);

        if (!File.Exists(manifestPath))
        {
            throw new RestoreBackupException(
                RestoreBackupFailure.NotFound,
                $"There is no manifest in '{directory}'.");
        }

        BackupManifest manifest;

        try
        {
            manifest = BackupManifestSerializer.Read(manifestPath);
        }
        catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException or IOException)
        {
            throw new RestoreBackupException(
                RestoreBackupFailure.Unreadable,
                $"The manifest could not be read: {ex.Message}");
        }

        if (!BackupManifest.IsSupportedSchemaVersion(manifest.SchemaVersion))
        {
            throw new RestoreBackupException(
                RestoreBackupFailure.WrongSchema,
                $"The manifest is format version {manifest.SchemaVersion}, and this tool reads " +
                $"version 1 or {BackupManifest.CurrentSchemaVersion}.");
        }

        var verification = BackupVerifier.Verify(directory);

        if (!verification.IsValid)
        {
            throw new RestoreBackupException(
                RestoreBackupFailure.DoesNotVerify,
                "The backup does not verify, so it was not restored.",
                verification.Problems);
        }

        return Restore(manifest, dryRun, cancellation);
    }

    /// <summary>
    /// Restores what the backup holds.
    /// </summary>
    /// <param name="manifest">The backup to restore from.</param>
    /// <param name="dryRun">Report what would be restored, and restore nothing.</param>
    /// <param name="cancellation">Stops the restore when signalled.</param>
    /// <remarks>
    /// This restores a manifest that has already been checked. A caller that has not
    /// read the backup from disk — or that has read it and not checked it — should use
    /// <see cref="RestoreFrom"/>, which verifies it first and refuses one that does
    /// not verify.
    /// </remarks>
    public RestoreResult Restore(
        BackupManifest manifest,
        bool dryRun = false,
        CancellationToken cancellation = default)
    {
        var items = new List<RestoreItemResult>();

        foreach (var entry in manifest.Entries)
        {
            cancellation.ThrowIfCancellationRequested();

            var result = RestoreEntry(entry, dryRun);

            items.Add(result);

            Record(result);
        }

        return new RestoreResult(manifest.BackupId, items, dryRun);
    }

    /// <summary>
    /// Restores one entry.
    /// </summary>
    private RestoreItemResult RestoreEntry(BackupEntry entry, bool dryRun)
    {
        var target = $"{entry.Hive}\\{entry.KeyPath}";

        if (entry.State == BackupEntryState.Missing)
        {
            return Skip(
                entry,
                target,
                "The target was already gone when the backup was taken; there was nothing to restore.");
        }

        if (entry.State == BackupEntryState.Changed)
        {
            return Skip(
                entry,
                target,
                "The target had already changed when the backup was taken, so the apply never removed it " +
                "and there is nothing to put back.");
        }

        if (entry.CapturedKeys.Count == 0)
        {
            return Skip(entry, target, "The backup holds nothing for this target.");
        }

        var problems = new List<string>();
        var restored = 0;
        var unrestorable = 0;

        // Where each captured key goes back to, and what goes with it. A key that
        // the backup did not place is restored through its logical location, the
        // way the tool always did.
        var targets = new List<BackupStore>();

        foreach (var captured in entry.CapturedKeys)
        {
            var stores = captured.Stores is { Count: > 0 }
                ? captured.Stores
                : [new BackupStore(entry.Hive, captured.KeyPath, entry.View, captured.Values)];

            targets.AddRange(stores);
        }

        // Shallowest first: a parent has to exist before its child can be written.
        foreach (var store in targets
                     .OrderBy(store => store.KeyPath.Count(character => character == '\\'))
                     .ThenBy(store => store.KeyPath, StringComparer.OrdinalIgnoreCase))
        {
            var key = new RegistryLocation(store.Hive, store.KeyPath, null, store.View);

            if (!dryRun)
            {
                var created = _writer.CreateKey(key);

                if (created.Outcome != RegistryWriteOutcome.Succeeded)
                {
                    // The key could not be made, so the values under it have nowhere
                    // to go. Saying so is better than writing them somewhere else.
                    problems.Add(created.Message);
                    continue;
                }
            }

            foreach (var value in store.Values)
            {
                if (!value.IsRestorable)
                {
                    // A value with no data cannot be written exactly, and a value that
                    // cannot be written exactly is better absent than wrong.
                    unrestorable++;
                    continue;
                }

                if (dryRun)
                {
                    restored++;
                    continue;
                }

                var written = _writer.SetValue(
                    key.WithValue(value.Name),
                    ToRegistryValue(value));

                if (written.Outcome == RegistryWriteOutcome.Succeeded)
                {
                    restored++;
                    continue;
                }

                problems.Add(written.Message);
            }
        }

        var reason = Summarise(restored, unrestorable, problems, dryRun);

        if (problems.Count > 0)
        {
            return new RestoreItemResult(
                entry.Id,
                entry.RuleId,
                target,
                restored > 0 ? RestoreOutcome.Partial : RestoreOutcome.Failed,
                reason);
        }

        if (unrestorable > 0)
        {
            return new RestoreItemResult(entry.Id, entry.RuleId, target, RestoreOutcome.Partial, reason);
        }

        return new RestoreItemResult(
            entry.Id,
            entry.RuleId,
            target,
            dryRun ? RestoreOutcome.WouldRestore : RestoreOutcome.Restored,
            reason);
    }

    /// <summary>
    /// Says what happened, in one sentence.
    /// </summary>
    private static string Summarise(int restored, int unrestorable, List<string> problems, bool dryRun)
    {
        var parts = new List<string>();

        if (dryRun)
        {
            parts.Add($"Would restore {restored} value(s); nothing was written.");
        }
        else
        {
            parts.Add($"Restored {restored} value(s).");
        }

        if (unrestorable > 0)
        {
            parts.Add(
                $"{unrestorable} value(s) have a type that cannot be restored exactly and were left out.");
        }

        if (problems.Count > 0)
        {
            parts.Add(string.Join(" ", problems));
        }

        return string.Join(" ", parts);
    }

    /// <summary>
    /// Records one restored item in the journal.
    /// </summary>
    private void Record(RestoreItemResult result)
    {
        var outcome = result.Outcome switch
        {
            RestoreOutcome.Restored or RestoreOutcome.WouldRestore => JournalEntry.OutcomeOk,
            RestoreOutcome.Skipped => JournalEntry.OutcomeSkipped,
            _ => JournalEntry.OutcomeFailed,
        };

        _journal.Write(new JournalEntry(
            DateTimeOffset.UtcNow,
            "restore",
            outcome,
            result.Id,
            result.RuleId,
            result.Target,
            null,
            null,
            null,
            result.Reason));
    }

    /// <summary>
    /// Builds a skipped result.
    /// </summary>
    private static RestoreItemResult Skip(BackupEntry entry, string target, string reason) =>
        new(entry.Id, entry.RuleId, target, RestoreOutcome.Skipped, reason);

    /// <summary>
    /// Converts a captured value back into the value the registry holds.
    /// </summary>
    /// <remarks>
    /// The payload is kept in the form it was read in. A multi-string keeps its order,
    /// binary data is the same bytes, an expand-string stays unexpanded, and an
    /// integer keeps its number — nothing is re-encoded into a string, because a
    /// string that is parsed back into a number is a string that can be parsed back
    /// wrong. The sizes are the ones the reader computes, so a restored value and a
    /// read one measure the same.
    /// </remarks>
    private static RegistryValue ToRegistryValue(BackupValue value)
    {
        object data;
        long size;

        switch (value.Kind)
        {
            case RegistryValueKind.String:
            case RegistryValueKind.ExpandString:
                var text = value.String ?? string.Empty;
                data = text;
                size = (text.Length + 1) * sizeof(char);
                break;

            case RegistryValueKind.MultiString:
                var entries = value.MultiString?.ToArray() ?? [];
                data = entries;
                size = (entries.Sum(entry => entry.Length + 1) + 1) * sizeof(char);
                break;

            case RegistryValueKind.Binary:
                var bytes = Convert.FromBase64String(value.Base64 ?? string.Empty);
                data = bytes;
                size = bytes.Length;
                break;

            case RegistryValueKind.DWord:
                data = unchecked((uint)(value.Number ?? 0));
                size = sizeof(uint);
                break;

            case RegistryValueKind.QWord:
                data = unchecked((ulong)(value.Number ?? 0));
                size = sizeof(ulong);
                break;

            default:
                // A type with no payload cannot be restored exactly. The caller has
                // already refused to write it; this arm exists only to satisfy the
                // compiler, and it is never reached.
                data = string.Empty;
                size = 0;
                break;
        }

        return new RegistryValue(value.Name, value.Kind, data, size);
    }
}
