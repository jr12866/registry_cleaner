using System.IO;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Gui.Services;

namespace RegistryCleaner.Gui.Infrastructure;

/// <summary>
/// The headless half of the tool: it carries out an operation that needs
/// administrator rights, and reports what happened.
/// </summary>
/// <remarks>
/// <para>
/// The GUI runs with the privileges the user already has, because a scan needs
/// none. The steps that write to <c>HKLM</c> do need them, and those steps are the
/// ones that are handed to this runner: the window starts the same executable again
/// with the <c>runas</c> verb, the new process runs this code, and the answer comes
/// back as a file.
/// </para>
/// <para>
/// The point of the split is that the elevation happens for exactly the step that
/// needs it, and the window that asked for the elevation is the one that shows the
/// result.
/// </para>
/// </remarks>
internal static class WorkerRunner
{
    /// <summary>
    /// Carries out a request and returns what happened.
    /// </summary>
    /// <param name="request">What to do.</param>
    /// <exception cref="IOException">
    /// The operation could not be carried out.
    /// </exception>
    public static WorkerEnvelope Execute(WorkerRequest request) =>
        request.Operation switch
        {
            WorkerOperation.Apply => Apply(request),
            WorkerOperation.Backup => Backup(request),
            WorkerOperation.Restore => Restore(request),
            _ => WorkerEnvelope.Failure(request.Operation.ToString(), "Unknown operation."),
        };

    /// <summary>
    /// Removes what the plan names.
    /// </summary>
    private static WorkerEnvelope Apply(WorkerRequest request)
    {
        var reader = new WindowsRegistryReader();

        var plan = ReadPlan(request);
        if (plan is null)
        {
            return WorkerEnvelope.Failure("apply", "The plan could not be read, so nothing was removed.");
        }

        if (plan.Entries.Count == 0)
        {
            return WorkerEnvelope.Failure("apply", "The plan is empty, so there was nothing to remove.");
        }

        // The machine's state is checked before anything is removed. A machine that
        // cannot tolerate a mistake is a reason to stop, not a warning.
        var problems = new SystemStateGuard(reader).Check();

        if (problems.Count > 0)
        {
            return WorkerEnvelope.Failure(
                "apply",
                string.Join(" ", problems.Select(problem => problem.Message)) +
                " Nothing was removed.");
        }

        var policy = new ApplyPolicy
        {
            Confirmed = true,
            AcceptModerate = request.AcceptModerate,
            AcceptHigh = request.AcceptHigh,
            DryRun = request.DryRun,
        };

        var journal = new GuiAuditJournal(required: true);

        var engine = new ApplyEngine(
            reader,
            new RegistryWriter(),
            new ProtectedPathGuard(),
            new BackupWriter(reader),
            journal);

        ApplyResult result;

        try
        {
            result = engine.Apply(plan, policy);
        }
        catch (ApplyNotAuthorizedException ex)
        {
            journal.Record("apply", JournalEntry.OutcomeFailed, message: ex.Message);

            return WorkerEnvelope.Failure("apply", ex.Message + " Nothing was removed.");
        }

        journal.Record(
            "apply",
            result.IsPartial ? JournalEntry.OutcomeFailed : JournalEntry.OutcomeOk,
            id: result.BackupId,
            message: $"Applied {result.RemovedCount} removal(s), skipped {result.SkippedCount}, " +
                     $"failed {result.FailedCount}.");

        return new WorkerEnvelope(
            true,
            "apply",
            result.BackupId,
            result.BackupDirectory,
            result.RegFilePath,
            result.IsDryRun,
            result.RemovedCount,
            result.SkippedCount,
            0,
            result.FailedCount,
            [.. result.Items.Select(item => new WorkerItem(
                item.Id,
                item.RuleId,
                item.Target,
                item.Risk.ToString(),
                item.Outcome.ToString(),
                item.Reason))],
            null);
    }

    /// <summary>
    /// Writes a verified backup of the plan's targets, and removes nothing.
    /// </summary>
    private static WorkerEnvelope Backup(WorkerRequest request)
    {
        var reader = new WindowsRegistryReader();

        var plan = ReadPlan(request);
        if (plan is null)
        {
            return WorkerEnvelope.Failure("backup", "The plan could not be read, so no backup was written.");
        }

        var journal = new GuiAuditJournal(required: true);

        BackupResult result;

        try
        {
            result = new BackupWriter(reader).Write(plan);
        }
        catch (IOException ex)
        {
            journal.Record("backup", JournalEntry.OutcomeFailed, message: ex.Message);

            return WorkerEnvelope.Failure("backup", ex.Message);
        }

        journal.Record(
            "backup",
            JournalEntry.OutcomeOk,
            id: result.BackupId,
            message: $"A backup of {result.Manifest.Entries.Count} target(s) was written to {result.Directory}.");

        return new WorkerEnvelope(
            true,
            "backup",
            result.BackupId,
            result.Directory,
            result.RegFilePath,
            true,
            0,
            0,
            0,
            0,
            [],
            null);
    }

    /// <summary>
    /// Puts back what a backup holds.
    /// </summary>
    private static WorkerEnvelope Restore(WorkerRequest request)
    {
        var directory = request.InputPath;

        if (!Directory.Exists(directory))
        {
            return WorkerEnvelope.Failure("restore", $"There is no backup at {directory}. Nothing was restored.");
        }

        var journal = new GuiAuditJournal(required: true);
        var service = new RestoreService(new RegistryWriter(), journal);

        RestoreResult result;

        try
        {
            result = service.RestoreFrom(directory, request.DryRun);
        }
        catch (RestoreBackupException ex)
        {
            journal.Record("restore", JournalEntry.OutcomeFailed, message: ex.Message);

            return WorkerEnvelope.Failure(
                "restore",
                ex.Message + " " + string.Join(" ", ex.Problems) + " Nothing was restored.");
        }

        journal.Record(
            "restore",
            result.IsPartial ? JournalEntry.OutcomeFailed : JournalEntry.OutcomeOk,
            id: result.BackupId,
            message: $"Restored {result.RestoredCount} item(s), skipped {result.SkippedCount}, " +
                     $"partial {result.PartialCount}, failed {result.FailedCount}.");

        return new WorkerEnvelope(
            true,
            "restore",
            result.BackupId,
            directory,
            null,
            result.IsDryRun,
            result.RestoredCount,
            result.SkippedCount,
            result.PartialCount,
            result.FailedCount,
            [.. result.Items.Select(item => new WorkerItem(
                item.Id,
                item.RuleId,
                item.Target,
                string.Empty,
                item.Outcome.ToString(),
                item.Reason))],
            null);
    }

    /// <summary>
    /// Reads the plan the request names.
    /// </summary>
    private static PlanDocument? ReadPlan(WorkerRequest request)
    {
        try
        {
            return PlanReader.Read(request.InputPath);
        }
        catch (Exception ex) when (ex is FormatException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
