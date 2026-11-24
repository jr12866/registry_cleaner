using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Analysis;

/// <summary>
/// Applies the confidence rules from <c>docs/SAFETY.md</c> §3.
/// </summary>
/// <remarks>
/// Confidence is the strength of the evidence, and it is reduced — never invented —
/// when a check could not be completed. The important rule is that an unverifiable
/// path never produces a claim that a file is missing; it produces a weaker claim.
/// </remarks>
public static class ConfidenceScorer
{
    /// <summary>
    /// The cap applied when a path could not be reached: a network share that is not
    /// mounted, removable media that is not inserted, or an environment variable that
    /// does not expand.
    /// </summary>
    public const int UnverifiableCap = 69;

    /// <summary>
    /// The cap applied when a path could not be parsed at all.
    /// </summary>
    public const int MalformedPathCap = 49;

    /// <summary>
    /// The cap applied when the registry view could not be determined unambiguously.
    /// </summary>
    public const int UndeterminedViewCap = 79;

    /// <summary>
    /// The cap applied when a referencing key exists but its own server could not be
    /// verified.
    /// </summary>
    public const int UnverifiableReferenceCap = 79;

    /// <summary>
    /// Returns the confidence a finding may carry after a filesystem probe.
    /// </summary>
    /// <param name="confidence">The confidence the rule produced.</param>
    /// <param name="probe">The outcome of the probe.</param>
    public static int AfterProbe(int confidence, FileProbeResult probe) =>
        probe == FileProbeResult.Unverifiable
            ? Math.Min(confidence, UnverifiableCap)
            : confidence;

    /// <summary>
    /// Returns the smaller of two confidences.
    /// </summary>
    public static int Cap(int confidence, int cap) => Math.Min(confidence, cap);
}
