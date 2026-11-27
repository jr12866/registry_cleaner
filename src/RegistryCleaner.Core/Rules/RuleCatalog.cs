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
    /// Every rule the product knows about, including the opt-in ones.
    /// </summary>
    public static IReadOnlyList<IRegistryRule> All { get; } = Create();

    /// <summary>
    /// The rules that take part in a normal scan.
    /// </summary>
    /// <remarks>
    /// The opt-in rules are excluded here. They still appear in
    /// <see cref="All"/>, in <c>rc rules</c>, and in <c>rc scan --rule R-0xx</c> —
    /// asking for a rule by name is itself the opt-in.
    /// </remarks>
    public static IReadOnlyList<IRegistryRule> Default { get; } =
        All.Where(rule => rule.IsEnabledByDefault).ToArray();

    /// <summary>
    /// Returns the rule with the given ID.
    /// </summary>
    public static IRegistryRule? Find(string id) =>
        All.FirstOrDefault(rule => string.Equals(rule.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The rules shipped in this milestone.
    /// </summary>
    private static IReadOnlyList<IRegistryRule> Create() =>
    [
        new StaleUninstallRecord64Rule(),      // R-001
        new StaleUninstallRecord32Rule(),      // R-002
        new StaleUninstallRecordPerUserRule(), // R-003
        new BrokenAppPathRule(),               // R-004
        new OrphanedClsidRule(),               // R-005
        new OrphanedProgIdRule(),              // R-006
        new OrphanedTypeLibRule(),             // R-007
        new OrphanedAppIdRule(),               // R-008
        new BrokenBrowserHelperObjectRule(),   // R-009
        new BrokenShellExtensionRule(),        // R-010
        new BrokenContextMenuHandlerRule(),    // R-011
        new StaleStartupEntryRule(),           // R-012
        new StaleStartupApprovedRule(),        // R-013
        new OrphanedInstallerProductRule(),    // R-014
        new OrphanedInstallerComponentRule(),  // R-015
        new StaleFontRegistrationRule(),        // R-016
        new StalePrinterRegistrationRule(),     // R-017
        new StaleOdbcDsnRule(),                 // R-018
        new ShellNavigationResidueRule(),       // R-019
        new StalePolicyStartupRule(),           // R-020
        new LargeRegistryValueRule(),           // R-021
        new EmptyKeyRule(),                     // R-022
        new PendingFileOperationsRule(),        // R-023
    ];
}
