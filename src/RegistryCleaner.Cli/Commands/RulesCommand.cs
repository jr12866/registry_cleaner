using System.CommandLine;
using RegistryCleaner.Cli.Formatting;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// The <c>rc rules</c> command: lists the rule catalog.
/// </summary>
internal static class RulesCommand
{
    /// <summary>
    /// Creates the command.
    /// </summary>
    public static Command Create()
    {
        var command = new Command("rules", "List every detection rule with its tier and confidence baseline.");

        command.SetAction(_ =>
        {
            var table = new ConsoleTable("ID", "RULE", "CATEGORY", "TIER", "CONF", "RUNS", "DESCRIPTION");

            foreach (var rule in RuleCatalog.All)
            {
                table.AddRow(
                    rule.Id,
                    rule.Name,
                    FindingLabels.Category(rule.Category),
                    FindingLabels.Tier(rule.InherentRisk),
                    $"{rule.ConfidenceBaseline}%",
                    rule.IsEnabledByDefault ? "yes" : "opt-in",
                    rule.Description);
            }

            table.Write(Console.Out);
            Console.WriteLine();
            Console.WriteLine($"  {RuleCatalog.All.Count} rules, {RuleCatalog.Default.Count} of which run in a normal scan.");
            Console.WriteLine("  An opt-in rule runs when it is named: rc scan --rule R-021");
            Console.WriteLine("  Documentation: docs/RULES.md");
            return 0;
        });

        return command;
    }
}
