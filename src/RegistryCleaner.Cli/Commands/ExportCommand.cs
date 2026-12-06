using System.CommandLine;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Reporting;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Core.Scanning;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// The <c>rc export</c> command: writes a report of the findings to a file.
/// </summary>
/// <remarks>
/// <para>
/// The report is written in HTML by default, and JSON on request. The HTML form is
/// the one a person reads; the JSON form is the one a script reads, and it is the
/// same shape <c>rc scan --json</c> emits.
/// </para>
/// <para>
/// The command is read-only, exactly like <c>rc scan</c>. It runs its own scan
/// rather than reading a saved result, so that the report always describes the
/// machine as it is at the moment the report is written.
/// </para>
/// </remarks>
internal static class ExportCommand
{
    /// <summary>
    /// Creates the command.
    /// </summary>
    public static Command Create()
    {
        var command = new Command(
            "export",
            "Scan the registry and write a report of the findings to a file. Read-only.");

        var outFile = new Option<string>("--out")
        {
            Description = "The file to write. The extension decides the format unless --format says otherwise.",
            Required = true,
        };

        var format = new Option<string>("--format")
        {
            Description = "The report format: html or json. Default: html, or json when the file ends in .json.",
            DefaultValueFactory = _ => "auto",
        };

        var severity = new Option<string[]>("--severity")
        {
            Description = "Only include these risk tiers: safe, low, moderate, high, critical. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var rule = new Option<string[]>("--rule")
        {
            Description = "Only include findings from this rule ID, such as R-005. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var category = new Option<string[]>("--category")
        {
            Description = "Only include findings in this category. Repeatable.",
            AllowMultipleArgumentsPerToken = true,
        };

        var confidence = new Option<int>("--confidence")
        {
            Description = "Only include findings at or above this confidence (0-100). Default: 70.",
            DefaultValueFactory = _ => 70,
        };

        var includeSpeculative = new Option<bool>("--include-speculative")
        {
            Description = "Include findings in the speculative band (confidence 40-69).",
        };

        var search = new Option<string>("--search")
        {
            Description = "Only include findings whose summary, explanation, evidence or path contains this text.",
        };

        var verbose = new Option<bool>("--verbose")
        {
            Description = "Print scan diagnostics to stderr.",
        };

        command.Add(outFile);
        command.Add(format);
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
                Console.Error.WriteLine("A report file is required: rc export --out <file>.");
                return 2;
            }

            try
            {
                return Run(
                    outputPath,
                    parseResult.GetValue(format) ?? "auto",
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
                Console.Error.WriteLine($"Export failed: {ex.Message}");
                return 2;
            }
        });

        return command;
    }

    private static int Run(
        string outputPath,
        string format,
        string[] severities,
        string[] ruleIds,
        string[] categories,
        int minimumConfidence,
        bool includeSpeculative,
        string? searchText,
        bool isVerbose)
    {
        var resolvedFormat = ResolveFormat(format, outputPath);

        if (resolvedFormat is null)
        {
            Console.Error.WriteLine($"Unknown format '{format}'. Use html or json.");
            return 2;
        }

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

        var filtered = result with { Findings = findings };

        var directory = Path.GetDirectoryName(Path.GetFullPath(outputPath));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var content = resolvedFormat == "json"
            ? JsonReportWriter.ToJson(filtered)
            : HtmlReportWriter.ToHtml(filtered);

        File.WriteAllText(outputPath, content);

        var journal = new ActionJournal();
        journal.Record(
            "export",
            JournalEntry.OutcomeOk,
            id: journal.JournalId,
            message: $"A {resolvedFormat} report for {findings.Count} finding(s) was written to {outputPath}.");

        if (journal.Error is not null)
        {
            Console.Error.WriteLine($"The journal could not be written: {journal.Error}");
        }

        Console.WriteLine($"Wrote {findings.Count} findings to {outputPath}");
        Console.WriteLine($"  Format: {resolvedFormat} · scan {result.StartedAt:yyyy-MM-dd HH:mm:ss} · " +
                          $"{result.Duration.TotalSeconds:F1} s · {result.RulesRun} rules");
        Console.WriteLine("  Nothing was changed: the scan is read-only.");

        return 0;
    }

    /// <summary>
    /// Works out which format to write.
    /// </summary>
    /// <remarks>
    /// The default follows the file extension, because <c>rc export --out report.json</c>
    /// producing HTML would surprise everybody. An explicit <c>--format</c> always wins.
    /// </remarks>
    private static string? ResolveFormat(string format, string outputPath)
    {
        var requested = format.Trim().ToLowerInvariant();

        if (requested is "html" or "json")
        {
            return requested;
        }

        if (requested != "auto")
        {
            return null;
        }

        return Path.GetExtension(outputPath).Equals(".json", StringComparison.OrdinalIgnoreCase)
            ? "json"
            : "html";
    }
}
