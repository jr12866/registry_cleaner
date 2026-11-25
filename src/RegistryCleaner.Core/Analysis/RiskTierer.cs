using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Analysis;

/// <summary>
/// Raises a finding's risk tier when its context makes it more dangerous than the
/// rule's baseline.
/// </summary>
/// <remarks>
/// <para>
/// A rule declares the risk of the category it looks for. The tierer applies the
/// context that the rule cannot see on its own: where the target sits in the
/// registry, and how good the evidence actually is. Like the protected-path guard,
/// it may only ever <em>raise</em> a tier, never lower one
/// (<c>docs/SAFETY.md</c> §2).
/// </para>
/// <para>
/// Two adjustments are made today:
/// </para>
/// <list type="number">
///   <item><description>
///     A target under <c>HKLM\SYSTEM</c> is raised to at least <see cref="RiskTier.High"/>.
///     The <c>SYSTEM</c> hive holds driver and service configuration, and a removal
///     there can change how the machine boots rather than how an application runs.
///   </description></item>
///   <item><description>
///     A finding whose evidence is speculative — confidence below 70 — is raised out of
///     the <see cref="RiskTier.Safe"/> tier. The safe tier claims that removing the
///     target cannot plausibly affect running software, and that claim needs verified
///     evidence behind it. A speculative finding may still be in the safe tier in the
///     sense that its rule says so, but it is never presented as the obvious win.
///   </description></item>
/// </list>
/// </remarks>
public sealed class RiskTierer
{
    /// <summary>
    /// The confidence at or above which evidence counts as verified.
    /// </summary>
    /// <remarks>
    /// The same threshold the CLI uses for the speculative band
    /// (<c>docs/SAFETY.md</c> §3): 70 is where a finding stops being an inference.
    /// </remarks>
    public const int VerifiedConfidenceFloor = 70;

    /// <summary>
    /// The hive subtree whose contents drive system and driver behavior.
    /// </summary>
    private const string SystemHivePath = @"SYSTEM";

    /// <summary>
    /// Evaluates a finding, returning it with a raised tier where the context calls
    /// for one.
    /// </summary>
    public Finding Evaluate(Finding finding)
    {
        var risk = finding.Risk;

        risk = ApplySystemTree(finding, risk);
        risk = ApplyEvidenceQuality(finding, risk);

        return risk == finding.Risk ? finding : finding.WithRisk(risk, finding.Selectable);
    }

    /// <summary>
    /// Raises a target that lives under the <c>SYSTEM</c> hive.
    /// </summary>
    private static RiskTier ApplySystemTree(Finding finding, RiskTier risk)
    {
        if (risk >= RiskTier.High || risk == RiskTier.Critical)
        {
            return risk;
        }

        var path = finding.Location.KeyPath;

        if (finding.Location.Hive != RegistryHive.HKEY_LOCAL_MACHINE)
        {
            return risk;
        }

        return path.StartsWith(SystemHivePath, StringComparison.OrdinalIgnoreCase)
            ? RiskTier.High
            : risk;
    }

    /// <summary>
    /// Keeps speculative evidence out of the safe tier.
    /// </summary>
    private static RiskTier ApplyEvidenceQuality(Finding finding, RiskTier risk)
    {
        if (risk != RiskTier.Safe)
        {
            return risk;
        }

        return finding.Confidence < VerifiedConfidenceFloor ? RiskTier.Low : risk;
    }
}
