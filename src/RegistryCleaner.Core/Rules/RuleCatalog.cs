using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Rules;

/// <summary>
/// The registry of rules the product knows about.
/// </summary>
/// <remarks>
/// Rule IDs are stable: they appear in findings, in plans, in journals, and in the
/// CLI's <c>--rule</c> filter, so they must never be reused or renumbered.
/// </remarks>
public static class RuleCatalog
{
    /// <summary>
    /// The rules shipped in this milestone.
    /// </summary>
    public static IReadOnlyList<IRegistryRule> Create() =>
    [
        new StaleUninstallRecord64Rule(),      // R-001
        new StaleUninstallRecord32Rule(),      // R-002
        new StaleUninstallRecordPerUserRule(), // R-003
        new BrokenAppPathRule(),              // R-004
        new OrphanedClsidRule(),              // R-005
    ];

    /// <summary>
    /// The shared, immutable rule list.
    /// </summary>
    public static IReadOnlyList<IRegistryRule> Default { get; } = Create();

    /// <summary>
    /// Returns the rule with the given ID.
    /// </summary>
    public static IRegistryRule? Find(string id) =>
        Default.FirstOrDefault(rule => string.Equals(rule.Id, id, StringComparison.OrdinalIgnoreCase));
}
