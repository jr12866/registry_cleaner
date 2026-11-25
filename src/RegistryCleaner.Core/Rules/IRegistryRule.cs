using RegistryCleaner.Core.Findings;

namespace RegistryCleaner.Core.Rules;

/// <summary>
/// One detection rule.
/// </summary>
/// <remarks>
/// <para>
/// A rule looks at one category of registry residue and yields findings that carry
/// evidence. It never removes anything: removal is a separate, later stage that
/// re-checks the target against the scan (ADR-007, ADR-014).
/// </para>
/// <para>
/// Rules are free to return no findings at all. A rule that cannot state a concrete
/// verifiable fact about a candidate may not produce a finding for it (ADR-015).
/// </para>
/// </remarks>
public interface IRegistryRule
{
    /// <summary>The stable rule ID, such as <c>R-001</c>.</summary>
    string Id { get; }

    /// <summary>The short human-readable name.</summary>
    string Name { get; }

    /// <summary>
    /// The longer description shown in the rule reference and in the finding detail.
    /// </summary>
    string Description { get; }

    /// <summary>The category this rule's findings belong to.</summary>
    FindingCategory Category { get; }

    /// <summary>
    /// The baseline risk tier. A finding starts here and may only be raised, never
    /// lowered, by the guard.
    /// </summary>
    RiskTier InherentRisk { get; }

    /// <summary>
    /// The confidence baseline this rule produces when every check passes.
    /// </summary>
    int ConfidenceBaseline { get; }

    /// <summary>
    /// Whether the rule takes part in a normal scan.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Most rules do. A few are opt-in because their findings are either very noisy
    /// or very expensive to produce, and a user has to ask for them by name
    /// (<c>rc scan --rule R-022</c>) or with <c>--include-opt-in</c>.
    /// </para>
    /// <para>
    /// An opt-in rule is still a first-class rule: it appears in the catalog, its
    /// findings carry evidence, and the safety guard applies to it like any other.
    /// </para>
    /// </remarks>
    bool IsEnabledByDefault => true;

    /// <summary>
    /// Scans and yields findings.
    /// </summary>
    IEnumerable<Finding> Scan(ScanContext context);
}
