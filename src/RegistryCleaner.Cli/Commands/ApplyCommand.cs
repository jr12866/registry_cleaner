using System.CommandLine;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Configuration;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Core.Scanning;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// The <c>rc apply</c> command: removes what a plan names.
/// </summary>
/// <remarks>
/// <para>
/// This is the only command that changes the registry, and it is deliberately dull
/// about it. It refuses to run without elevation, refuses to run while the machine
/// is in a state that cannot tolerate a mistake, takes a backup and verifies it
/// before anything is removed, and then removes one exact location at a time
/// (<c>docs/SAFETY.md</c> §5, §6 and §7).
/// </para>
/// <para>
/// The flags are cumulative and deliberate: <c>--yes</c> alone never authorizes an
/// <c>S3</c> or an <c>S4</c> removal. A script that means to remove something that may
/// affect a running application says so, separately.
/// </para>
/// </remarks>
internal static class ApplyCommand
{
    /// <summary>The exit code for an apply that finished with something left undone.</summary>
    private const int ExitPartial = 6;

    /// <summary>The exit code for a machine whose state cannot tolerate an apply.</summary>
    private const int ExitSystemState = 5;

    /// <summary>The exit code for an apply that needs administrator rights.</summary>
    private const int ExitElevation = 3;

    /// <summary>The exit code for a selection with nothing in it.</summary>
    private const int ExitNothingSelected = 4;

    /// <summary>The exit code for a failure.</summary>
    private const int ExitError = 2;

    /// <summary>
    /// Creates the command.
    /// </summary>
    public static Command Create()
    {
        var command = new Command(
            "apply",
            "Remove the targets in a plan file. Writes and verifies a backup first; removes nothing without it.");

        var planFile = new Option<string>("--plan")
        {
            Description = "The plan file whose targets should be removed.",
        };

        var severity = new Option<string[]>("--severity")
        {
            Description = "Remove findings in these risk tiers: safe, low, moderate, high, critical. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var rule = new Option<string[]>("--rule")
        {
            Description = "Remove findings from this rule ID, such as R-005. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var category = new Option<string[]>("--category")
        {
            Description = "Remove findings in this category. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var confidence = new Option<int>("--confidence")
        {
            Description = "Only remove findings at or above this confidence (0-100). Default: 70.",
            DefaultValueFactory = _ => 70,
        };

        var includeSpeculative = new Option<bool>("--include-speculative")
        {
            Description = "Include findings in the speculative band (confidence 40-69).",
        };

        var search = new Option<string>("--search")
        {
            Description = "Only remove findings whose summary, explanation, evidence or path contains this text.",
        };

        var yes = new Option<bool>("--yes")
        {
            Description = "Confirm the removal without a prompt. Never authorizes S3 or S4 work on its own.",
        };

        var acceptModerate = new Option<bool>("--accept-moderate")
        {
            Description = "Authorize the removal of S3 findings, which may affect installed applications.",
        };

        var acceptHigh = new Option<bool>("--accept-high")
        {
            Description = "Authorize the removal of S4 findings, which may affect system or shell behaviour.",
        };

        var dryRun = new Option<bool>("--dry-run")
        {
            Description = "Do everything except the removals: take and verify the backup, and report what would go.",
        };

        command.Add(planFile);
        command.Add(severity);
        command.Add(rule);
        command.Add(category);
        command.Add(confidence);
        command.Add(includeSpeculative);
        command.Add(search);
        command.Add(yes);
        command.Add(acceptModerate);
        command.Add(acceptHigh);
        command.Add(dryRun);

        command.SetAction(parseResult =>
        {
            try
            {
                return Run(
                    parseResult.GetValue(planFile),
                    parseResult.GetValue(severity) ?? [],
                    parseResult.GetValue(rule) ?? [],
                    parseResult.GetValue(category) ?? [],
                    parseResult.GetValue(confidence),
                    parseResult.GetValue(includeSpeculative),
                    parseResult.GetValue(search),
                    parseResult.GetValue(yes),
                    parseResult.GetValue(acceptModerate),
                    parseResult.GetValue(acceptHigh),
                    parseResult.GetValue(dryRun));
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Apply failed: {ex.Message}");
                return ExitError;
            }
        });

        return command;
    }

    private static int Run(
        string? planPath,
        string[] severities,
        string[] ruleIds,
        string[] categories,
        int minimumConfidence,
        bool includeSpeculative,
        string? searchText,
        bool yes,
        bool acceptModerate,
        bool acceptHigh,
        bool dryRun)
    {
        var reader = new WindowsRegistryReader();

        var hasFilters = severities.Length > 0 ||
                         ruleIds.Length > 0 ||
                         categories.Length > 0 ||
                         !string.IsNullOrWhiteSpace(searchText);

        if (string.IsNullOrWhiteSpace(planPath) && !hasFilters)
        {
            // Without a plan and without a filter, this would remove everything the
            // scan finds. That is never what a bare "rc apply" means.
            Console.Error.WriteLine(
                "Nothing to apply: give a plan file (--plan) or a selection (--severity, --rule, --category, --search).");
            return ExitError;
        }

        var plan = string.IsNullOrWhiteSpace(planPath)
            ? BuildPlan(reader, severities, ruleIds, categories, minimumConfidence, includeSpeculative, searchText)
            : ReadPlan(planPath);

        if (plan is null)
        {
            return ExitError;
        }

        if (plan.Entries.Count == 0)
        {
            Console.Error.WriteLine("Nothing selected: there is nothing to remove. Nothing was written.");
            return ExitNothingSelected;
        }

        // An apply removes registry keys, so it needs administrator rights. That is
        // true of a dry run as well: it writes the backup to %ProgramData%, which
        // needs them too (docs/SAFETY.md §7).
        if (!ElevationGuard.IsElevated())
        {
            Console.Error.WriteLine("Administrator privileges are required to apply changes.");
            return ExitElevation;
        }

        var stateProblems = new SystemStateGuard(reader).Check();

        if (stateProblems.Count > 0)
        {
            foreach (var problem in stateProblems)
            {
                Console.Error.WriteLine(problem.Message);
            }

            Console.Error.WriteLine("Nothing was removed.");

            return stateProblems.Any(problem => problem.Condition == SystemStateCondition.NotElevated)
                ? ExitElevation
                : ExitSystemState;
        }

        var policy = Authorize(plan, yes, acceptModerate, acceptHigh, dryRun);

        if (policy is null)
        {
            Console.Error.WriteLine("The removal was not confirmed. Nothing was removed.");
            return ExitError;
        }

        var writer = new RegistryWriter();
        var guard = new ProtectedPathGuard();
        var journal = new ActionJournal(required: true);
        var engine = new ApplyEngine(reader, writer, guard, new BackupWriter(reader), journal);

        var result = engine.Apply(plan, policy);

        journal.Record(
            "apply",
            result.IsPartial ? JournalEntry.OutcomeFailed : JournalEntry.OutcomeOk,
            id: result.BackupId,
            message: $"Applied {result.RemovedCount} removal(s), skipped {result.SkippedCount}, failed {result.FailedCount}.");

        Report(result);

        return result.IsPartial ? ExitPartial : 0;
    }

    /// <summary>
    /// Reads a plan file.
    /// </summary>
    private static PlanDocument? ReadPlan(string path)
    {
        if (!File.Exists(path))
        {
            Console.Error.WriteLine($"The plan file '{path}' does not exist.");
            return null;
        }

        return PlanReader.Read(path);
    }

    /// <summary>
    /// Builds a plan from a scan, for the apply-without-a-plan-file form.
    /// </summary>
    private static PlanDocument? BuildPlan(
        IRegistryReader reader,
        string[] severities,
        string[] ruleIds,
        string[] categories,
        int minimumConfidence,
        bool includeSpeculative,
        string? searchText)
    {
        var rules = RuleSelection.Select(ruleIds, out var ruleError);
        if (ruleError is not null)
        {
            Console.Error.WriteLine(ruleError);
            return null;
        }

        var scanner = new RegistryScanner(reader, new PhysicalFileSystemProbe(), new ProtectedPathGuard());
        var result = scanner.Scan(rules);

        var findings = FindingFilters.Apply(
            result,
            severities,
            ruleIds,
            categories,
            minimumConfidence,
            includeSpeculative,
            searchText,
            out var filterError);

        if (filterError is not null)
        {
            Console.Error.WriteLine(filterError);
            return null;
        }

        return new PlanBuilder(reader).Build(findings, result.StartedAt);
    }

    /// <summary>
    /// Works out what the user has authorized.
    /// </summary>
    /// <returns>The policy, or null when the removal was not confirmed.</returns>
    private static ApplyPolicy? Authorize(
        PlanDocument plan,
        bool yes,
        bool acceptModerate,
        bool acceptHigh,
        bool dryRun)
    {
        var highest = plan.Entries
            .Select(entry => entry.Risk)
            .DefaultIfEmpty(RiskTier.Safe)
            .Max();

        // The rule that maps a tier onto an authorization lives in the core, so that
        // the question asked here and the check made there cannot drift apart.
        var missing = ApplyPolicy.MissingAuthorizations(highest, confirmed: false, acceptModerate: false, acceptHigh: false);

        if (yes)
        {
            return new ApplyPolicy
            {
                Confirmed = true,
                AcceptModerate = acceptModerate,
                AcceptHigh = acceptHigh,
                DryRun = dryRun,
            };
        }

        // No --yes: the user is asked, and the question escalates with the tier
        // (docs/SAFETY.md §5). The answer fills the same fields the flags fill.
        Console.WriteLine($"Remove {plan.Entries.Count} selected item(s). A verified backup is written first.");
        Console.WriteLine($"  Highest tier: {FindingLabels.Tier(highest)}");

        if (missing.Contains("--accept-high"))
        {
            Console.WriteLine("These may affect system, driver or shell behaviour.");
            Console.Write("Type REMOVE to confirm: ");

            if (!ReadAnswer()?.Equals("REMOVE", StringComparison.Ordinal) ?? true)
            {
                return null;
            }

            return new ApplyPolicy { Confirmed = true, AcceptModerate = true, AcceptHigh = true, DryRun = dryRun };
        }

        if (missing.Contains("--accept-moderate"))
        {
            Console.WriteLine("These may affect applications that are currently installed.");
            Console.Write("Type YES to confirm: ");

            if (!ReadAnswer()?.Equals("YES", StringComparison.Ordinal) ?? true)
            {
                return null;
            }

            return new ApplyPolicy { Confirmed = true, AcceptModerate = true, DryRun = dryRun };
        }

        Console.Write("Remove these items? [y/N]: ");

        if (!ReadAnswer()?.Trim().ToLowerInvariant().StartsWith('y') ?? true)
        {
            return null;
        }

        return new ApplyPolicy { Confirmed = true, DryRun = dryRun };
    }

    /// <summary>
    /// Reads one line of input.
    /// </summary>
    private static string? ReadAnswer()
    {
        var answer = Console.ReadLine();

        return answer;
    }

    /// <summary>
    /// Prints what happened.
    /// </summary>
    private static void Report(ApplyResult result)
    {
        var verb = result.IsDryRun ? "Would remove" : "Applied";

        Console.WriteLine($"{verb} {result.RemovedCount + result.WouldRemoveCount} removal(s) from backup {result.BackupId}");

        foreach (var group in result.Items
                     .Where(item => item.Outcome is ApplyOutcome.Removed or ApplyOutcome.WouldRemove)
                     .GroupBy(item => item.Risk)
                     .OrderBy(group => (int)group.Key))
        {
            Console.WriteLine($"  {FindingLabels.Tier(group.Key)}   {group.Count()}");
        }

        Console.WriteLine($"  Skipped {result.SkippedCount}");
        Console.WriteLine($"  Failed  {result.FailedCount}");

        var skipped = result.Items.Where(item => item.Outcome == ApplyOutcome.Skipped).ToArray();

        if (skipped.Length > 0)
        {
            Console.WriteLine();

            foreach (var item in skipped)
            {
                Console.WriteLine($"    {item.Id}  {item.RuleId}  {item.Target}  ({item.Reason})");
            }
        }

        var failed = result.Items.Where(item => item.Outcome == ApplyOutcome.Failed).ToArray();

        if (failed.Length > 0)
        {
            Console.WriteLine();

            foreach (var item in failed)
            {
                Console.WriteLine($"    {item.Id}  {item.RuleId}  {item.Target}  ({item.Reason})");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"Backup:  {result.RegFilePath}");
        Console.WriteLine($"Undo:    rc restore {result.BackupId}");

        if (result.IsPartial)
        {
            Console.WriteLine();
            Console.WriteLine("The apply was partial. The journal says which items did not go, and the backup");
            Console.WriteLine("holds everything that was captured.");
        }
    }
}
