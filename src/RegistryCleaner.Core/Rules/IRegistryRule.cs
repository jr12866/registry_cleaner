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
    /// Scans and yields findings.
    /// </summary>
    IEnumerable<Finding> Scan(ScanContext context);
}
