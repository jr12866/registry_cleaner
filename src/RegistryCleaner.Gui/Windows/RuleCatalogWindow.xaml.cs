using System.Windows;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.Gui.Resources;

namespace RegistryCleaner.Gui.Windows;

/// <summary>
/// One rule, as the catalog shows it.
/// </summary>
/// <param name="Id">The rule's stable identifier.</param>
/// <param name="Name">The rule's short name.</param>
/// <param name="Category">The family of residue the rule looks for.</param>
/// <param name="Tier">The tier the rule's findings start at.</param>
/// <param name="Confidence">The confidence the rule produces when every check passes.</param>
/// <param name="RunsByDefault">Whether the rule takes part in a normal scan.</param>
/// <param name="Description">What the rule looks for, in plain English.</param>
internal sealed record RuleRow(
    string Id,
    string Name,
    string Category,
    string Tier,
    int Confidence,
    bool RunsByDefault,
    string Description)
{
    /// <summary>Whether the rule runs on every scan, or has to be asked for by name.</summary>
    public string RunsByDefaultLabel =>
        RunsByDefault ? Strings.RuleRunsByDefault : Strings.RuleOptIn;
}

/// <summary>
/// Lists every rule the product knows about.
/// </summary>
/// <remarks>
/// The catalog is the answer to "what does this thing actually look for". A rule
/// that is not in here does not run, and a rule that is in here says exactly what it
/// looks for and what it will not look for.
/// </remarks>
public partial class RuleCatalogWindow : Window
{
    /// <summary>
    /// Creates the window.
    /// </summary>
    public RuleCatalogWindow()
    {
        InitializeComponent();

        var rows = new List<RuleRow>();

        foreach (var rule in RuleCatalog.All)
        {
            rows.Add(new RuleRow(
                rule.Id,
                rule.Name,
                FindingLabels.Category(rule.Category),
                FindingLabels.Tier(rule.InherentRisk),
                rule.ConfidenceBaseline,
                rule.IsEnabledByDefault,
                rule.Description));
        }

        Rules.ItemsSource = rows;
    }
}
