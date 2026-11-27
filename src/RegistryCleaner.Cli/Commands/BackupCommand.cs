using System.CommandLine;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Configuration;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// The <c>rc backup</c> command: writes a backup of the targets in a plan.
/// </summary>
/// <remarks>
/// <para>
/// The command captures the current state of every target in the plan and writes it
/// out as a <c>.reg</c> file and a manifest, then reads the whole thing back and
/// verifies it. Nothing in the registry is changed: this is the "back up only"
/// action from <c>docs/UI.md</c> §2.5, and it is what the apply step will do again
/// — but on its own, before anything is removed.
/// </para>
/// <para>
/// A target that has changed since the plan was written is captured as it is now and
/// marked as changed, and a target that has gone is recorded as missing. Both are
/// reported, because the apply step will skip them, and a user who expected a
/// removal should know before it happens that there will not be one.
/// </para>
/// </remarks>
internal static class BackupCommand
{
    /// <summary>
    /// Creates the command.
    /// </summary>
    public static Command Create()
    {
        var command = new Command(
            "backup",
            "Write a verified backup of the targets in a plan file. Reads the registry; writes no registry changes.");

        var planFile = new Option<string>("--plan")
        {
            Description = "The plan file whose targets should be captured.",
            Required = true,
        };

        var outDirectory = new Option<string>("--out")
        {
            Description = "Where to write the backup. Defaults to %ProgramData%\\RegistryCleaner\\Backups\\<id>.",
        };

        command.Add(planFile);
        command.Add(outDirectory);

        command.SetAction(parseResult =>
        {
            var planPath = parseResult.GetValue(planFile);

            if (string.IsNullOrWhiteSpace(planPath))
            {
                Console.Error.WriteLine("A plan file is required: rc backup --plan <file>.");
                return 2;
            }

            try
            {
                return Run(planPath, parseResult.GetValue(outDirectory));
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Backup failed: {ex.Message}");
                return 2;
            }
        });

        return command;
    }

    private static int Run(string planPath, string? outDirectory)
    {
        if (!File.Exists(planPath))
        {
            Console.Error.WriteLine($"The plan file '{planPath}' does not exist.");
            return 4;
        }

        var plan = PlanReader.Read(planPath);

        var reader = new WindowsRegistryReader();
        var writer = new BackupWriter(reader);

        var result = writer.Write(plan, outDirectory);

        var journal = new ActionJournal(result.BackupId, required: true);

        journal.Record(
            "backup",
            JournalEntry.OutcomeOk,
            id: result.BackupId,
            message: $"Captured {result.Manifest.Entries.Count} target(s) into {result.Directory}.");

        foreach (var entry in result.Manifest.Entries.Where(entry => entry.State != BackupEntryState.Captured))
        {
            journal.Record(
                "backup",
                JournalEntry.OutcomeSkipped,
                id: result.BackupId,
                ruleId: entry.RuleId,
                target: $"{entry.Hive}\\{entry.KeyPath}",
                risk: entry.Risk.ToString(),
                confidence: entry.Confidence,
                evidence: entry.Evidence,
                message: entry.State == BackupEntryState.Missing
                    ? "The target no longer exists; nothing was captured."
                    : "The target changed since the plan was written; the apply step will skip it.");
        }

        Console.WriteLine($"Backup {result.BackupId} written and verified.");
        Console.WriteLine($"  Directory:  {result.Directory}");
        Console.WriteLine($"  Registry:   {result.RegFilePath}");
        Console.WriteLine($"  Manifest:   {result.ManifestPath}");
        Console.WriteLine($"  SHA-256:    {result.Verification.Sha256}");
        Console.WriteLine($"  Targets:    {result.Manifest.Entries.Count} captured");

        var skipped = result.Manifest.Entries.Where(entry => entry.State != BackupEntryState.Captured).ToArray();

        if (skipped.Length > 0)
        {
            Console.WriteLine();
            Console.WriteLine($"  {skipped.Length} target(s) will be skipped by an apply:");

            foreach (var entry in skipped)
            {
                var reason = entry.State == BackupEntryState.Missing
                    ? "no longer exists"
                    : "changed since the plan was written";

                Console.WriteLine($"    {entry.Id}  {entry.RuleId}  {entry.Hive}\\{entry.KeyPath}  ({reason})");
            }
        }

        Console.WriteLine();
        Console.WriteLine("  Nothing was removed. The backup is a restore point, not an action.");

        return 0;
    }
}
