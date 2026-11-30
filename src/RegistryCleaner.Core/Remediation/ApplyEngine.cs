using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Safety;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// What the user has authorized.
/// </summary>
/// <remarks>
/// <para>
/// The flags are cumulative and deliberate. <see cref="Confirmed"/> alone never
/// authorizes work in an elevated tier: a script that means to remove something that
/// may affect a running application has to say so, separately, with
/// <see cref="AcceptModerate"/> or <see cref="AcceptHigh"/>. Without that, a
/// mistaken <c>--yes</c> would quietly authorize far more than the user read
/// (<c>docs/SAFETY.md</c> §5).
/// </para>
/// </remarks>
public sealed record ApplyPolicy
{
    /// <summary>
    /// The user confirmed the removal.
    /// </summary>
    public bool Confirmed { get; init; }

    /// <summary>
    /// The user acknowledged that the selection may affect running applications.
    /// </summary>
    public bool AcceptModerate { get; init; }

    /// <summary>
    /// The user acknowledged that the selection may affect system, driver or shell
    /// behaviour.
    /// </summary>
    public bool AcceptHigh { get; init; }

    /// <summary>
    /// Do everything except the removals.
    /// </summary>
    /// <remarks>
    /// A dry run still writes and verifies the backup — that is the part worth
    /// testing — and still reports what would have been removed.
    /// </remarks>
    public bool DryRun { get; init; }

    /// <summary>
    /// The authorizations a selection at this tier is missing.
    /// </summary>
    /// <param name="highestTier">The highest tier in the selection.</param>
    /// <param name="confirmed">Whether the removal was confirmed.</param>
    /// <param name="acceptModerate">Whether the `S3` acknowledgment was given.</param>
    /// <param name="acceptHigh">Whether the `S4` acknowledgment was given.</param>
    /// <returns>
    /// The names of the authorizations that are missing. An empty list means the
    /// selection is covered.
    /// </returns>
    /// <remarks>
    /// <para>
    /// The rule that maps a tier onto an authorization lives here, and only here. The
    /// command line asks the user for exactly what this says is missing, and the
    /// engine checks exactly what this says is missing — two copies of the rule
    /// would drift, and a drift between them would either refuse an apply the user
    /// had authorized or authorize one they had not.
    /// </para>
    /// </remarks>
    public static IReadOnlyList<string> MissingAuthorizations(
        RiskTier highestTier,
        bool confirmed,
        bool acceptModerate,
        bool acceptHigh)
    {
        var missing = new List<string>();

        if (!confirmed)
        {
            missing.Add("--yes");
        }

        if (highestTier >= RiskTier.High)
        {
            if (!acceptHigh)
            {
                missing.Add("--accept-high");
            }
        }
        else if (highestTier == RiskTier.Moderate && !acceptModerate)
        {
            missing.Add("--accept-moderate");
        }

        return missing;
    }
}

/// <summary>
/// What happened to one target.
/// </summary>
public enum ApplyOutcome
{
    /// <summary>The target was removed.</summary>
    Removed,

    /// <summary>The target would have been removed, in a dry run.</summary>
    WouldRemove,

    /// <summary>The target was deliberately not removed, and the reason is known.</summary>
    Skipped,

    /// <summary>The removal did not happen.</summary>
    Failed,
}

/// <summary>
/// What happened to one target, and why.
/// </summary>
/// <param name="Id">The finding's identifier.</param>
/// <param name="RuleId">The rule that found it.</param>
/// <param name="Target">The registry location.</param>
/// <param name="Risk">The risk tier, after the guard.</param>
/// <param name="Outcome">What happened.</param>
/// <param name="Reason">Why it happened, in plain words.</param>
public sealed record ApplyItemResult(
    string Id,
    string RuleId,
    string Target,
    RiskTier Risk,
    ApplyOutcome Outcome,
    string Reason);

/// <summary>
/// The result of an apply.
/// </summary>
/// <param name="BackupId">The identifier of the backup that was taken first.</param>
/// <param name="BackupDirectory">Where the backup was written.</param>
/// <param name="RegFilePath">The backup's <c>.reg</c> file.</param>
/// <param name="Items">What happened to each target.</param>
/// <param name="IsDryRun">Whether the removals were withheld.</param>
public sealed record ApplyResult(
    string BackupId,
    string BackupDirectory,
    string RegFilePath,
    IReadOnlyList<ApplyItemResult> Items,
    bool IsDryRun)
{
    /// <summary>How many targets were removed.</summary>
    public int RemovedCount => Items.Count(item => item.Outcome == ApplyOutcome.Removed);

    /// <summary>How many targets would have been removed, in a dry run.</summary>
    public int WouldRemoveCount => Items.Count(item => item.Outcome == ApplyOutcome.WouldRemove);

    /// <summary>How many targets were deliberately not removed.</summary>
    public int SkippedCount => Items.Count(item => item.Outcome == ApplyOutcome.Skipped);

    /// <summary>How many removals did not happen.</summary>
    public int FailedCount => Items.Count(item => item.Outcome == ApplyOutcome.Failed);

    /// <summary>
    /// Whether the apply finished with something left undone.
    /// </summary>
    /// <remarks>
    /// A partial apply is still restorable — the backup holds everything that was
    /// captured — but the user has to be told, and the journal has to say which
    /// items did not go (ADR-018).
    /// </remarks>
    public bool IsPartial => FailedCount > 0;
}

/// <summary>
/// Thrown when the selection was not authorized.
/// </summary>
public sealed class ApplyNotAuthorizedException : Exception
{
    /// <summary>
    /// Creates the exception.
    /// </summary>
    public ApplyNotAuthorizedException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Removes what a plan names, safely.
/// </summary>
/// <remarks>
/// <para>
/// This is the step that changes the machine, and it is deliberately dull. The order
/// is fixed and each step can stop the one after it:
/// </para>
/// <list type="number">
///   <item><description>
///     The selection is checked against what the user authorized. An unauthorized
///     tier stops the whole apply; nothing is removed.
///   </description></item>
///   <item><description>
///     A backup is written and verified. A backup that cannot be produced stops the
///     apply with zero removals — a half-written backup is worse than no backup,
///     because it looks like a safety net that is not there.
///   </description></item>
///   <item><description>
///     Every target is checked again: the guard is consulted a second time, and the
///     target is compared with the state the plan recorded. Anything that changed
///     since the review is skipped, because the user never saw that state.
///   </description></item>
///   <item><description>
///     The target is removed, one exact location at a time, and the result of each
///     removal is journalled.
///   </description></item>
/// </list>
/// <para>
/// The guard is consulted again here, not only at scan time, because a plan is a
/// document and not a permit: the deny-list may have changed between the review and
/// the apply, and a target that is protected now must not be removed (ADR-008,
/// ADR-014).
/// </para>
/// </remarks>
public sealed class ApplyEngine
{
    private readonly IRegistryReader _reader;
    private readonly IRegistryWriter _writer;
    private readonly ProtectedPathGuard _guard;
    private readonly IBackupWriter _backupWriter;
    private readonly IAuditJournal _journal;

    /// <summary>
    /// Creates an engine.
    /// </summary>
    /// <param name="reader">The read-only registry access, used to re-check the targets.</param>
    /// <param name="writer">The only thing that writes to the registry.</param>
    /// <param name="guard">The protected-path guard, consulted again at apply time.</param>
    /// <param name="backupWriter">Writes the backup that comes before the removals.</param>
    /// <param name="journal">Records every action.</param>
    public ApplyEngine(
        IRegistryReader reader,
        IRegistryWriter writer,
        ProtectedPathGuard guard,
        IBackupWriter backupWriter,
        IAuditJournal journal)
    {
        _reader = reader;
        _writer = writer;
        _guard = guard;
        _backupWriter = backupWriter;
        _journal = journal;
    }

    /// <summary>
    /// Removes what the plan names.
    /// </summary>
    /// <param name="plan">The plan to apply.</param>
    /// <param name="policy">What the user authorized.</param>
    /// <param name="cancellation">Stops the apply when signalled.</param>
    /// <exception cref="ApplyNotAuthorizedException">
    /// The selection was not authorized. Nothing was removed.
    /// </exception>
    /// <exception cref="IOException">
    /// The backup could not be written or verified, or the journal could not be
    /// written. No further removals were made.
    /// </exception>
    public ApplyResult Apply(
        PlanDocument plan,
        ApplyPolicy policy,
        CancellationToken cancellation = default)
    {
        Authorize(plan, policy);

        // The backup comes first, always, and it is verified before anything is
        // removed. If it fails, the apply stops with zero removals.
        var backup = _backupWriter.Write(plan, cancellation: cancellation);

        var items = new List<ApplyItemResult>();

        foreach (var entry in plan.Entries)
        {
            cancellation.ThrowIfCancellationRequested();

            var backupEntry = backup.Manifest.Entries.FirstOrDefault(candidate =>
                string.Equals(candidate.Id, entry.Id, StringComparison.Ordinal));

            var result = ApplyEntry(entry, backupEntry, policy);

            items.Add(result);

            Record(result, backup.BackupId);

            if (result.Outcome == ApplyOutcome.Failed && !policy.DryRun)
            {
                // A removal that did not happen is not fatal on its own — Windows
                // offers no transaction, so a 200-item apply is 200 independent
                // mutations and one of them may fail (ADR-014). The apply continues,
                // and the summary says what did not happen.
            }
        }

        return new ApplyResult(
            backup.BackupId,
            backup.Directory,
            backup.RegFilePath,
            items,
            policy.DryRun);
    }

    /// <summary>
    /// Checks the selection against what the user authorized.
    /// </summary>
    /// <exception cref="ApplyNotAuthorizedException">The selection was not authorized.</exception>
    private void Authorize(PlanDocument plan, ApplyPolicy policy)
    {
        var highest = plan.Entries
            .Select(entry => _guard.Evaluate(Location(entry), entry.Risk).EffectiveRisk)
            .Where(risk => risk != RiskTier.Critical)
            .DefaultIfEmpty(RiskTier.Safe)
            .Max();

        var missing = ApplyPolicy.MissingAuthorizations(
            highest,
            policy.Confirmed,
            policy.AcceptModerate,
            policy.AcceptHigh);

        if (missing.Count == 0)
        {
            return;
        }

        throw new ApplyNotAuthorizedException(
            $"This selection contains {TierName(highest)} findings, which the authorization does not cover. " +
            $"Re-run with {string.Join(" ", missing)}.");
    }

    /// <summary>
    /// Removes one target, or says why it was not removed.
    /// </summary>
    private ApplyItemResult ApplyEntry(
        PlanEntry entry,
        BackupEntry? backupEntry,
        ApplyPolicy policy)
    {
        var location = Location(entry);
        var target = location.DisplayPath;

        // The guard, consulted again at apply time. A target that is protected now
        // is not removed now, whatever the plan says.
        var guardResult = _guard.Evaluate(location, entry.Risk);

        if (guardResult.IsProtected)
        {
            return Skip(entry, target, guardResult.EffectiveRisk, guardResult.Reason ?? "The target is protected.");
        }

        if (guardResult.EffectiveRisk == RiskTier.Critical)
        {
            return Skip(entry, target, guardResult.EffectiveRisk, "This tier is never selected for removal.");
        }

        if (backupEntry is null)
        {
            return Skip(entry, target, guardResult.EffectiveRisk, "The backup does not hold this target.");
        }

        if (backupEntry.State == BackupEntryState.Missing)
        {
            return Skip(entry, target, guardResult.EffectiveRisk, "The target no longer exists.");
        }

        if (backupEntry.State == BackupEntryState.Changed)
        {
            return Skip(entry, target, guardResult.EffectiveRisk, "The target changed since the plan was written.");
        }

        if (entry.Kind == FindingKind.Key && !CapturedTheKey(backupEntry, entry.KeyPath))
        {
            return Skip(
                entry,
                target,
                guardResult.EffectiveRisk,
                "The backup did not capture the key, so it cannot be removed wholesale.");
        }

        // The last check, immediately before the removal: the target still matches
        // the state the plan recorded. The backup was taken moments ago, so this
        // closes the window between the backup and this removal.
        if (!MatchesPlan(entry))
        {
            return Skip(entry, target, guardResult.EffectiveRisk, "The target changed since the plan was written.");
        }

        if (policy.DryRun)
        {
            return new ApplyItemResult(
                entry.Id,
                entry.RuleId,
                target,
                guardResult.EffectiveRisk,
                ApplyOutcome.WouldRemove,
                "Would be removed. Nothing was removed.");
        }

        var written = entry.Kind == FindingKind.Value
            ? _writer.DeleteValue(location)
            : _writer.DeleteKeyTree(location);

        return written.Outcome switch
        {
            RegistryWriteOutcome.Succeeded => new ApplyItemResult(
                entry.Id,
                entry.RuleId,
                target,
                guardResult.EffectiveRisk,
                ApplyOutcome.Removed,
                written.Message),

            RegistryWriteOutcome.NotFound => Skip(
                entry,
                target,
                guardResult.EffectiveRisk,
                "The target was already gone; nothing was removed."),

            RegistryWriteOutcome.Refused => Skip(entry, target, guardResult.EffectiveRisk, written.Message),

            _ => new ApplyItemResult(
                entry.Id,
                entry.RuleId,
                target,
                guardResult.EffectiveRisk,
                ApplyOutcome.Failed,
                written.Message),
        };
    }

    /// <summary>
    /// Records one action in the journal.
    /// </summary>
    /// <remarks>
    /// The entry is written after the action, because only then is the outcome known.
    /// If the journal cannot be written, the exception stops the apply: a machine on
    /// which the tool is about to remove registry keys should not be able to remove
    /// them unrecorded (ADR-018).
    /// </remarks>
    private void Record(ApplyItemResult result, string backupId)
    {
        var outcome = result.Outcome switch
        {
            ApplyOutcome.Removed or ApplyOutcome.WouldRemove => JournalEntry.OutcomeOk,
            ApplyOutcome.Skipped => JournalEntry.OutcomeSkipped,
            _ => JournalEntry.OutcomeFailed,
        };

        _journal.Write(new JournalEntry(
            DateTimeOffset.UtcNow,
            "apply",
            outcome,
            result.Id,
            result.RuleId,
            result.Target,
            result.Risk.ToString(),
            null,
            null,
            result.Reason));
    }

    /// <summary>
    /// Returns whether the backup captured the key itself.
    /// </summary>
    private static bool CapturedTheKey(BackupEntry backupEntry, string keyPath) =>
        backupEntry.CapturedKeys.Any(captured =>
            string.Equals(captured.KeyPath, keyPath, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Returns whether the target still matches the state the plan recorded.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The plan holds a hash of each value, not the values themselves (ADR-023), so
    /// this compares hashes — through the same hash function the plan and the backup
    /// use, so that "the same value" means the same thing in all three.
    /// </para>
    /// <para>
    /// A value whose name is on the sensitive list was recorded without a hash, so
    /// there is nothing to compare and it is passed over.
    /// </para>
    /// </remarks>
    private bool MatchesPlan(PlanEntry entry)
    {
        if (entry.CurrentValues.Count == 0)
        {
            // Nothing was recorded, so there is nothing to compare.
            return true;
        }

        var current = entry.Kind == FindingKind.Value
            ? ReadValue(entry)
            : ReadValues(entry);

        foreach (var expected in entry.CurrentValues)
        {
            if (expected.Sha256 is null)
            {
                continue;
            }

            RegistryValue? match = null;

            foreach (var value in current)
            {
                if (string.Equals(value.Name, expected.Name, StringComparison.OrdinalIgnoreCase))
                {
                    match = value;
                    break;
                }
            }

            if (match is null)
            {
                return false;
            }

            var hash = RegistryValueHash.Compute(match.Value);

            if (!string.Equals(hash, expected.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Reads the target value of a value entry.
    /// </summary>
    private IReadOnlyList<RegistryValue> ReadValue(PlanEntry entry)
    {
        var location = Location(entry);
        var value = _reader.GetValue(location.WithValue(entry.ValueName ?? string.Empty));

        if (value is null)
        {
            return [];
        }

        return [value.Value];
    }

    /// <summary>
    /// Reads the values of a key entry.
    /// </summary>
    private IReadOnlyList<RegistryValue> ReadValues(PlanEntry entry)
    {
        var key = Location(entry).AsKey();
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
    /// The location of a plan entry.
    /// </summary>
    private static RegistryLocation Location(PlanEntry entry) =>
        new(entry.Hive, entry.KeyPath, entry.ValueName, entry.View);

    /// <summary>
    /// Builds a skipped result.
    /// </summary>
    private static ApplyItemResult Skip(PlanEntry entry, string target, RiskTier risk, string reason) =>
        new(entry.Id, entry.RuleId, target, risk, ApplyOutcome.Skipped, reason);

    /// <summary>
    /// The name of a tier, for a message.
    /// </summary>
    private static string TierName(RiskTier risk) => risk switch
    {
        RiskTier.Safe => "safe",
        RiskTier.Low => "low",
        RiskTier.Moderate => "moderate",
        RiskTier.High => "high",
        _ => "critical",
    };
}
