using System.CommandLine;
using RegistryCleaner.Cli.Formatting;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Reporting;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Core.Scanning;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// The <c>rc scan</c> command: a read-only look at the registry.
/// </summary>
/// <remarks>
/// The command never writes to the registry. It builds a reader, runs the rule
/// catalog, and prints the findings in severity order. Exit code 1 means "there are
/// findings", which is what a script wants to branch on.
/// </remarks>
internal static class ScanCommand
{
    /// <summary>
    /// Creates the command.
    /// </summary>
    public static Command Create()
    {
        var command = new Command("scan", "Scan the registry for stale entries and list the findings. Read-only.");

        var severity = new Option<string[]>("--severity")
        {
            Description = "Only show these risk tiers: safe, low, moderate, high, critical. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var rule = new Option<string[]>("--rule")
        {
            Description = "Only show findings from this rule ID, such as R-005. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var category = new Option<string[]>("--category")
        {
            Description = "Only show findings in this category. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var confidence = new Option<int>("--confidence")
        {
            Description = "Only show findings at or above this confidence (0-100). Default: 70.",
            DefaultValueFactory = _ => 70,
        };

        var includeSpeculative = new Option<bool>("--include-speculative")
        {
            Description = "Include findings in the speculative band (confidence 40-69).",
        };

        var search = new Option<string>("--search")
        {
            Description = "Only show findings whose summary, explanation, evidence or path contains this text.",
        };

        var outFile = new Option<string>("--out")
        {
            Description = "Write the full result set to this JSON file.",
        };

        var json = new Option<bool>("--json")
        {
            Description = "Emit JSON to stdout instead of the console table.",
        };

        var verbose = new Option<bool>("--verbose")
        {
            Description = "Print scan diagnostics to stderr.",
        };

        command.Add(severity);
        command.Add(rule);
        command.Add(category);
        command.Add(confidence);
        command.Add(includeSpeculative);
        command.Add(search);
        command.Add(outFile);
        command.Add(json);
        command.Add(verbose);

        command.SetAction(parseResult =>
        {
            var severities = parseResult.GetValue(severity) ?? [];
            var ruleIds = parseResult.GetValue(rule) ?? [];
            var categories = parseResult.GetValue(category) ?? [];
            var minimumConfidence = parseResult.GetValue(confidence);
            var includeSpec = parseResult.GetValue(includeSpeculative);
            var searchText = parseResult.GetValue(search);
            var outputPath = parseResult.GetValue(outFile);
            var asJson = parseResult.GetValue(json);
            var isVerbose = parseResult.GetValue(verbose);

            try
            {
                return Run(severities, ruleIds, categories, minimumConfidence, includeSpec, searchText, outputPath, asJson, isVerbose);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Scan failed: {ex.Message}");
                return 2;
            }
        });

        return command;
    }

    private static int Run(
        string[] severities,
        string[] ruleIds,
        string[] categories,
        int minimumConfidence,
        bool includeSpeculative,
        string? searchText,
        string? outputPath,
        bool asJson,
        bool isVerbose)
    {
        var allowedTiers = ResolveTiers(severities, out var tierError);
        if (tierError is not null)
        {
            Console.Error.WriteLine(tierError);
            return 2;
        }

        var rules = RuleCatalog.Default;
        if (ruleIds.Length > 0)
        {
            var selected = new List<IRegistryRule>();

            foreach (var id in ruleIds)
            {
                // Asking for a rule by name is itself the opt-in, so the search covers
                // the whole catalog rather than only the rules that run by default.
                var found = RuleCatalog.Find(id.Trim());

                if (found is null)
                {
                    Console.Error.WriteLine($"Unknown rule ID '{id}'. Run 'rc rules' to list the catalog.");
                    return 2;
                }

                selected.Add(found);
            }

            rules = selected;
        }

        var logger = new ConsoleScanLogger(isVerbose);
        var reader = new WindowsRegistryReader();
        var probe = new PhysicalFileSystemProbe();
        var scanner = new RegistryScanner(reader, probe, new ProtectedPathGuard(), logger);

        var result = scanner.Scan(rules);

        var findings = Filter(result.Findings, allowedTiers, ruleIds, categories, minimumConfidence, includeSpeculative, searchText);

        if (asJson)
        {
            Console.WriteLine(JsonReportWriter.ToJson(result with { Findings = findings }));
        }
        else
        {
            WriteTable(result, findings, allowedTiers);
        }

        if (!string.IsNullOrWhiteSpace(outputPath))
        {
            File.WriteAllText(outputPath, JsonReportWriter.ToJson(result with { Findings = findings }));
            Console.Error.WriteLine($"Wrote {findings.Count} findings to {outputPath}");
        }

        return findings.Count > 0 ? 1 : 0;
    }

    /// <summary>
    /// Works out which risk tiers to show.
    /// </summary>
    private static HashSet<RiskTier> ResolveTiers(string[] severities, out string? error)
    {
        error = null;

        if (severities.Length == 0)
        {
            // Default: everything except the report-only critical tier.
            return [RiskTier.Safe, RiskTier.Low, RiskTier.Moderate, RiskTier.High];
        }

        var tiers = new HashSet<RiskTier>();

        foreach (var severity in severities)
        {
            if (!Labels.TryParseTier(severity, out var tier))
            {
                error = $"Unknown severity '{severity}'. Use safe, low, moderate, high or critical.";
                return [];
            }

            tiers.Add(tier);
        }

        return tiers;
    }

    /// <summary>
    /// Applies the command-line filters.
    /// </summary>
    private static IReadOnlyList<Finding> Filter(
        IReadOnlyList<Finding> findings,
        HashSet<RiskTier> allowedTiers,
        string[] ruleIds,
        string[] categories,
        int minimumConfidence,
        bool includeSpeculative,
        string? searchText)
    {
        var effectiveMinimum = minimumConfidence;

        if (includeSpeculative && effectiveMinimum > 40)
        {
            effectiveMinimum = 40;
        }

        return findings.Where(finding =>
        {
            if (!allowedTiers.Contains(finding.Risk))
            {
                return false;
            }

            if (ruleIds.Length > 0 &&
                !ruleIds.Any(id => string.Equals(id.Trim(), finding.RuleId, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            if (categories.Length > 0 &&
                !categories.Any(category =>
                    string.Equals(category.Trim(), finding.Category.ToString(), StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            if (finding.Confidence < effectiveMinimum)
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(searchText) && !Matches(finding, searchText))
            {
                return false;
            }

            return true;
        }).ToArray();
    }

    /// <summary>
    /// Returns whether a finding matches the search text.
    /// </summary>
    private static bool Matches(Finding finding, string searchText)
    {
        var needle = searchText.Trim();

        return finding.Summary.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || finding.Explanation.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || finding.Evidence.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || finding.Location.DisplayPath.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || (finding.SoftwareName?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    /// <summary>
    /// Writes the console table.
    /// </summary>
    private static void WriteTable(ScanResult result, IReadOnlyList<Finding> findings, HashSet<RiskTier> allowedTiers)
    {
        Console.WriteLine($"Registry scan — {Environment.MachineName} — {result.StartedAt:yyyy-MM-dd HH:mm:ss}");
        Console.WriteLine($"Scanned {result.RegistryViewsScanned} registry views · {result.RulesRun} rules · {result.Duration.TotalSeconds:F1} s");
        Console.WriteLine();

        if (findings.Count == 0)
        {
            Console.WriteLine("  No findings.");
            Console.WriteLine();
            return;
        }

        var table = new ConsoleTable("#", "TIER", "CONF", "RULE", "CATEGORY", "SUMMARY");

        for (var i = 0; i < findings.Count; i++)
        {
            var finding = findings[i];
            table.AddRow(
                (i + 1).ToString(),
                Labels.Tier(finding.Risk),
                $"{finding.Confidence}%",
                finding.RuleId,
                Labels.Category(finding.Category),
                finding.Summary);
        }

        table.Write(Console.Out);

        Console.WriteLine();

        var excluded = result.Findings.Count - findings.Count;
        var criticalCount = result.Findings.Count(finding => finding.Risk == RiskTier.Critical);

        var notes = new List<string> { $"{findings.Count} findings" };

        if (criticalCount > 0 && !allowedTiers.Contains(RiskTier.Critical))
        {
            notes.Add($"{criticalCount} critical tier excluded (--severity critical to show)");
        }
        else if (excluded > 0)
        {
            notes.Add($"{excluded} excluded by filters");
        }

        Console.WriteLine("  " + string.Join(" · ", notes));
        Console.WriteLine($"  Estimated registry bytes removable: {FormatBytes(result.EstimatedBytes)}");
        Console.WriteLine();
        Console.WriteLine("  Detail:  rc scan --json");
        Console.WriteLine("  Apply:   rc plan --out plan.json  →  rc apply --plan plan.json");
    }

    /// <summary>
    /// Formats a byte count for the summary line.
    /// </summary>
    private static string FormatBytes(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 KB";
        }

        if (bytes < 1024)
        {
            return $"{bytes} B";
        }

        if (bytes < 1024 * 1024)
        {
            return $"{bytes / 1024} KB";
        }

        return $"{bytes / (1024 * 1024)} MB";
    }
}
