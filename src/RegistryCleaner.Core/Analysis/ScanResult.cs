using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;

namespace RegistryCleaner.Core.Analysis;

/// <summary>
/// Everything one scan produced.
/// </summary>
public sealed record ScanResult
{
    /// <summary>
    /// Creates a scan result.
    /// </summary>
    public ScanResult(
        IReadOnlyList<Finding> findings,
        DateTimeOffset startedAt,
        TimeSpan duration,
        int rulesRun,
        int registryViewsScanned,
        int referencesIndexed)
    {
        Findings = findings;
        StartedAt = startedAt;
        Duration = duration;
        RulesRun = rulesRun;
        RegistryViewsScanned = registryViewsScanned;
        ReferencesIndexed = referencesIndexed;
    }

    /// <summary>The findings, ordered by risk and then by size.</summary>
    public IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>When the scan started.</summary>
    public DateTimeOffset StartedAt { get; init; }

    /// <summary>How long the scan took.</summary>
    public TimeSpan Duration { get; init; }

    /// <summary>How many rules ran.</summary>
    public int RulesRun { get; init; }

    /// <summary>How many registry views were read.</summary>
    public int RegistryViewsScanned { get; init; }

    /// <summary>How many GUID references the reference index holds.</summary>
    public int ReferencesIndexed { get; init; }

    /// <summary>The total estimated size of the findings.</summary>
    public long EstimatedBytes => Findings.Sum(finding => finding.EstimatedBytes);

    /// <summary>
    /// The number of findings in each risk tier.
    /// </summary>
    public IReadOnlyDictionary<RiskTier, int> CountsByTier =>
        Findings.GroupBy(finding => finding.Risk)
            .ToDictionary(group => group.Key, group => group.Count());
}
