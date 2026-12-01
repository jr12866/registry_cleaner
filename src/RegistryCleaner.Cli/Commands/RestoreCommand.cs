using System.CommandLine;
using RegistryCleaner.Core.Configuration;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Safety;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// The <c>rc restore</c> command: puts back what a backup holds.
/// </summary>
/// <remarks>
/// <para>
/// This is the other half of the apply, and it is the half that makes the apply
/// reversible. It reads the manifest of a backup, recreates the keys the backup
/// captured, and writes each value back with the exact type it had
/// (<c>docs/SAFETY.md</c> §6.3).
/// </para>
/// <para>
/// It refuses to work from a backup that does not verify, that has a manifest this
/// tool cannot read, or that has no manifest at all — and it checks all of that
/// before it writes anything, so a bad backup costs nothing but a refusal.
/// </para>
/// <para>
/// The backup is archived, never deleted. The user is told where it is and that it
/// can be removed by hand once they are sure they do not need it.
/// </para>
/// </remarks>
internal static class RestoreCommand
{
    /// <summary>The exit code for a restore that finished with something left undone.</summary>
    private const int ExitPartial = 6;

    /// <summary>The exit code for a restore that needs administrator rights.</summary>
    private const int ExitElevation = 3;

    /// <summary>The exit code for a backup that is not there.</summary>
    private const int ExitNotFound = 4;

    /// <summary>The exit code for a failure.</summary>
    private const int ExitError = 2;

    /// <summary>
    /// Creates the command.
    /// </summary>
    public static Command Create()
    {
        var command = new Command(
            "restore",
            "Put back what a backup holds. The backup is archived, not deleted.");

        var backupId = new Argument<string>("backupId")
        {
            Description = "The backup to restore. The id is the folder name under the backups directory.",
        };

        var yes = new Option<bool>("--yes")
        {
            Description = "Restore without a prompt, and without printing what is about to be restored.",
        };

        var dryRun = new Option<bool>("--dry-run")
        {
            Description = "Report what would be restored, and restore nothing.",
        };

        command.Arguments.Add(backupId);
        command.Add(yes);
        command.Add(dryRun);

        command.SetAction(parseResult =>
        {
            try
            {
                return Run(
                    parseResult.GetValue(backupId),
                    parseResult.GetValue(yes),
                    parseResult.GetValue(dryRun));
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Restore failed: {ex.Message}");
                return ExitError;
            }
        });

        return command;
    }

    private static int Run(string? backupId, bool yes, bool dryRun)
    {
        var id = backupId?.Trim() ?? string.Empty;
        var directory = RegistryCleanerPaths.ResolveBackup(id);

        if (directory is null || !Directory.Exists(directory))
        {
            Console.Error.WriteLine($"No backup with the id '{id}' was found in {RegistryCleanerPaths.Backups()}");
            return ExitNotFound;
        }

        // A restore writes to the registry, so it needs administrator rights. The
        // check comes before the journal is opened, so that a machine which is not
        // elevated is told that, rather than being told the journal could not be
        // written.
        if (!dryRun && !ElevationGuard.IsElevated())
        {
            Console.Error.WriteLine("Administrator privileges are required to restore changes.");
            return ExitElevation;
        }

        var journal = new ActionJournal(required: true);
        var service = new RestoreService(new RegistryWriter(), journal);

        if (dryRun)
        {
            var preview = Preview(service, directory);

            if (preview is null)
            {
                return ExitError;
            }

            Report(preview, directory);

            return 0;
        }

        if (!yes)
        {
            // The preview is the service's own dry run, so that what is printed here
            // and what the restore would do cannot drift apart.
            var preview = Preview(service, directory);

            if (preview is null)
            {
                return ExitError;
            }

            Console.WriteLine(
                $"Restore {preview.WouldRestoreCount} item(s) from backup {preview.BackupId}");

            foreach (var item in preview.Items.Where(item => item.Outcome == RestoreOutcome.WouldRestore))
            {
                Console.WriteLine($"    {item.Id}  {item.RuleId}  {item.Target}");
            }

            Console.Write("Restore these items? [y/N]: ");

            if (!Console.ReadLine()?.Trim().ToLowerInvariant().StartsWith('y') ?? true)
            {
                Console.Error.WriteLine("The restore was not confirmed. Nothing was restored.");
                return ExitError;
            }

            Console.WriteLine();
        }

        RestoreResult result;

        try
        {
            result = service.RestoreFrom(directory);
        }
        catch (RestoreBackupException ex)
        {
            Report(ex);
            return ExitError;
        }

        journal.Record(
            "restore",
            result.IsPartial ? JournalEntry.OutcomeFailed : JournalEntry.OutcomeOk,
            id: result.BackupId,
            message: $"Restored {result.RestoredCount} item(s), skipped {result.SkippedCount}, " +
                     $"partial {result.PartialCount}, failed {result.FailedCount}.");

        Report(result, directory);

        return result.IsPartial ? ExitPartial : 0;
    }

    /// <summary>
    /// Asks the service what it would do, without doing it.
    /// </summary>
    /// <returns>The preview, or null when the backup cannot be restored from.</returns>
    private static RestoreResult? Preview(RestoreService service, string directory)
    {
        try
        {
            return service.RestoreFrom(directory, dryRun: true);
        }
        catch (RestoreBackupException ex)
        {
            Report(ex);
            return null;
        }
    }

    /// <summary>
    /// Says why a backup could not be restored from.
    /// </summary>
    private static void Report(RestoreBackupException failure)
    {
        Console.Error.WriteLine(failure.Message);

        foreach (var problem in failure.Problems)
        {
            Console.Error.WriteLine($"  {problem}");
        }

        Console.Error.WriteLine("Nothing was restored.");
    }

    /// <summary>
    /// Prints what happened.
    /// </summary>
    private static void Report(RestoreResult result, string directory)
    {
        var restored = result.IsDryRun ? result.WouldRestoreCount : result.RestoredCount;
        var verb = result.IsDryRun ? "Would restore" : "Restored";

        Console.WriteLine($"{verb} {restored} item(s) from backup {result.BackupId}");
        Console.WriteLine($"  Skipped  {result.SkippedCount}");
        Console.WriteLine($"  Partial  {result.PartialCount}");
        Console.WriteLine($"  Failed   {result.FailedCount}");

        var others = result.Items
            .Where(item => item.Outcome is RestoreOutcome.Skipped or RestoreOutcome.Partial or RestoreOutcome.Failed)
            .ToArray();

        if (others.Length > 0)
        {
            Console.WriteLine();

            foreach (var item in others)
            {
                Console.WriteLine($"    {item.Id}  {item.RuleId}  {item.Target}  ({item.Reason})");
            }
        }

        Console.WriteLine();

        if (result.IsDryRun)
        {
            Console.WriteLine("Nothing was written.");
        }

        Console.WriteLine($"Backup:  {directory}");
        Console.WriteLine("The backup was archived, not deleted. Remove it by hand when you no longer need it.");

        if (result.IsPartial)
        {
            Console.WriteLine();
            Console.WriteLine("The restore was partial. The journal says which items did not go back.");
        }
    }
}
