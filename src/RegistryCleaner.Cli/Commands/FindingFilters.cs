using RegistryCleaner.Cli.Formatting;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// The filters that narrow a scan down to the findings a user asked for.
/// </summary>
/// <remarks>
/// <para>
/// <c>rc scan</c> and <c>rc export</c> accept the same filters, and they have to mean
/// the same thing: a report that shows something the console did not would be a
/// report nobody can trust. So the filtering lives here, once.
/// </para>
/// </remarks>
internal static class FindingFilters
{
    /// <summary>
    /// Applies the command-line filters to a scan result.
    /// </summary>
    /// <param name="result">The scan result to filter.</param>
    /// <param name="severities">The risk tiers to keep. Empty means every tier except critical.</param>
    /// <param name="ruleIds">The rule IDs to keep. Empty means every rule.</param>
    /// <param name="categories">The categories to keep. Empty means every category.</param>
    /// <param name="minimumConfidence">The lowest confidence to keep.</param>
    /// <param name="includeSpeculative">Whether to open the speculative band (40–69).</param>
    /// <param name="searchText">Text that must appear in the finding.</param>
    /// <param name="error">The reason the filters could not be applied, if any.</param>
    /// <returns>The findings that passed the filters.</returns>
    public static IReadOnlyList<Finding> Apply(
        ScanResult result,
        string[] severities,
        string[] ruleIds,
        string[] categories,
        int minimumConfidence,
        bool includeSpeculative,
        string? searchText,
        out string? error)
    {
        error = null;

        var allowedTiers = ResolveTiers(severities, out error);
        if (error is not null)
        {
            return [];
        }

        var effectiveMinimum = minimumConfidence;

        if (includeSpeculative && effectiveMinimum > 40)
        {
            effectiveMinimum = 40;
        }

        return result.Findings.Where(finding =>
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
    /// Works out which risk tiers to show.
    /// </summary>
    public static HashSet<RiskTier> ResolveTiers(string[] severities, out string? error)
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
    /// Returns whether a finding matches the search text.
    /// </summary>
    public static bool Matches(Finding finding, string searchText)
    {
        var needle = searchText.Trim();

        return finding.Summary.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || finding.Explanation.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || finding.Evidence.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || finding.Location.DisplayPath.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || (finding.SoftwareName?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false);
    }
}
