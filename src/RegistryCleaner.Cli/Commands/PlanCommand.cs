using System.CommandLine;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Core.Scanning;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// The <c>rc plan</c> command: writes the list of targets a user has selected.
/// </summary>
/// <remarks>
/// <para>
/// The plan is the hand-off between reviewing and removing. It records the exact
/// targets and the state they were in when the plan was written, so that the apply
/// step can refuse to act on anything that has changed in the meantime
/// (ADR-014).
/// </para>
/// <para>
/// Writing a plan changes nothing. It does not touch the registry, and it does not
/// authorize a removal — that is what the apply step, its backup, and the user's
/// confirmation are for.
/// </para>
/// </remarks>
internal static class PlanCommand
{
    /// <summary>
    /// Creates the command.
    /// </summary>
    public static Command Create()
    {
        var command = new Command(
            "plan",
            "Scan the registry and write a plan file listing the selected targets. Read-only.");

        var outFile = new Option<string>("--out")
        {
            Description = "The plan file to write.",
            Required = true,
        };

        var severity = new Option<string[]>("--severity")
        {
            Description = "Only plan these risk tiers: safe, low, moderate, high, critical. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var rule = new Option<string[]>("--rule")
        {
            Description = "Only plan findings from this rule ID, such as R-005. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var category = new Option<string[]>("--category")
        {
            Description = "Only plan findings in this category. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var confidence = new Option<int>("--confidence")
        {
            Description = "Only plan findings at or above this confidence (0-100). Default: 70.",
            DefaultValueFactory = _ => 70,
        };

        var includeSpeculative = new Option<bool>("--include-speculative")
        {
            Description = "Include findings in the speculative band (confidence 40-69).",
        };

        var search = new Option<string>("--search")
        {
            Description = "Only plan findings whose summary, explanation, evidence or path contains this text.",
        };

        var verbose = new Option<bool>("--verbose")
        {
            Description = "Print scan diagnostics to stderr.",
        };

        command.Add(outFile);
        command.Add(severity);
        command.Add(rule);
        command.Add(category);
        command.Add(confidence);
        command.Add(includeSpeculative);
        command.Add(search);
        command.Add(verbose);

        command.SetAction(parseResult =>
        {
            var outputPath = parseResult.GetValue(outFile);

            if (string.IsNullOrWhiteSpace(outputPath))
            {
                Console.Error.WriteLine("A plan file is required: rc plan --out <file>.");
                return 2;
            }

            try
            {
                return Run(
                    outputPath,
                    parseResult.GetValue(severity) ?? [],
                    parseResult.GetValue(rule) ?? [],
                    parseResult.GetValue(category) ?? [],
                    parseResult.GetValue(confidence),
                    parseResult.GetValue(includeSpeculative),
                    parseResult.GetValue(search),
                    parseResult.GetValue(verbose));
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Plan failed: {ex.Message}");
                return 2;
            }
        });

        return command;
    }

    private static int Run(
        string outputPath,
        string[] severities,
        string[] ruleIds,
        string[] categories,
        int minimumConfidence,
        bool includeSpeculative,
        string? searchText,
        bool isVerbose)
    {
        var rules = RuleSelection.Select(ruleIds, out var ruleError);
        if (ruleError is not null)
        {
            Console.Error.WriteLine(ruleError);
            return 2;
        }

        var logger = new Formatting.ConsoleScanLogger(isVerbose);
        var reader = new WindowsRegistryReader();
        var probe = new PhysicalFileSystemProbe();
        var scanner = new RegistryScanner(reader, probe, new ProtectedPathGuard(), logger);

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
            return 2;
        }

        if (findings.Count == 0)
        {
            Console.Error.WriteLine("Nothing selected: the filters left no findings. Nothing was written.");
            return 4;
        }

        var plan = new PlanBuilder(reader).Build(findings, result.StartedAt);

        PlanWriter.Write(plan, outputPath);

        // The plan is journalled: it is the record of what the user selected
        // (ADR-018), so it belongs in the same audit trail as the scan that found it.
        var journal = new ActionJournal();
        journal.Record(
            "plan",
            JournalEntry.OutcomeOk,
            id: journal.JournalId,
            message: $"A plan for {plan.Entries.Count} target(s) was written to {outputPath}.");

        if (journal.Error is not null)
        {
            Console.Error.WriteLine($"The journal could not be written: {journal.Error}");
        }

        Console.WriteLine($"Wrote a plan for {plan.Entries.Count} target(s) to {outputPath}");
        Console.WriteLine($"  Scan {result.StartedAt:yyyy-MM-dd HH:mm:ss} · {result.Duration.TotalSeconds:F1} s · " +
                          $"{result.RulesRun} rules");

        foreach (var group in plan.Entries
                     .GroupBy(entry => entry.Risk)
                     .OrderBy(group => (int)group.Key))
        {
            Console.WriteLine($"  {FindingLabels.Tier(group.Key)}: {group.Count()}");
        }

        Console.WriteLine("  Nothing was removed. Applying a plan is a separate, confirmed step.");
        Console.WriteLine($"  Apply:   rc apply --plan {outputPath}");

        return 0;
    }
}
