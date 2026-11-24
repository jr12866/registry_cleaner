using System.CommandLine;
using RegistryCleaner.Cli.Formatting;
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
            var table = new ConsoleTable("ID", "RULE", "CATEGORY", "TIER", "CONF", "DESCRIPTION");

            foreach (var rule in RuleCatalog.Default)
            {
                table.AddRow(
                    rule.Id,
                    rule.Name,
                    Labels.Category(rule.Category),
                    Labels.Tier(rule.InherentRisk),
                    $"{rule.ConfidenceBaseline}%",
                    rule.Description);
            }

            table.Write(Console.Out);
            Console.WriteLine();
            Console.WriteLine($"  {RuleCatalog.Default.Count} rules. Documentation: docs/RULES.md");
            return 0;
        });

        return command;
    }
}
