using RegistryCleaner.Core.Rules;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// Chooses which rules a command runs.
/// </summary>
/// <remarks>
/// Asking for a rule by name is itself the opt-in: <c>rc scan --rule R-022</c> runs a
/// rule that a normal scan leaves out, without the user having to know that some
/// rules are opt-in at all.
/// </remarks>
internal static class RuleSelection
{
    /// <summary>
    /// Resolves the requested rule IDs.
    /// </summary>
    /// <param name="ruleIds">The rule IDs the user asked for. Empty means the default set.</param>
    /// <param name="error">The reason the selection failed, if any.</param>
    public static IReadOnlyList<IRegistryRule> Select(string[] ruleIds, out string? error)
    {
        error = null;

        if (ruleIds.Length == 0)
        {
            return RuleCatalog.Default;
        }

        var selected = new List<IRegistryRule>();

        foreach (var id in ruleIds)
        {
            // The search covers the whole catalog rather than only the rules that run
            // by default, so that an opt-in rule can be requested by name.
            var found = RuleCatalog.Find(id.Trim());

            if (found is null)
            {
                error = $"Unknown rule ID '{id}'. Run 'rc rules' to list the catalog.";
                return [];
            }

            selected.Add(found);
        }

        return selected;
    }
}
