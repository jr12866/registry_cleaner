using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Gui.Tests.Fakes;

/// <summary>
/// Builds findings for the tests.
/// </summary>
/// <remarks>
/// The findings live under a key of the test's own, so that the protected-path
/// guard leaves them alone and the tier the tests expect is the tier the view
/// model computes. A finding under a protected path would be raised to S5 and
/// could not be ticked, which is a different test.
/// </remarks>
internal static class TestFindings
{
    /// <summary>The key every test finding lives under.</summary>
    public const string Root = @"Software\RegistryCleanerGuiTests";

    /// <summary>
    /// Builds a finding.
    /// </summary>
    /// <param name="id">The finding's identifier.</param>
    /// <param name="risk">The tier it sits in.</param>
    /// <param name="ruleId">The rule that found it.</param>
    /// <param name="confidence">How strongly the evidence supports it.</param>
    /// <param name="category">The family it belongs to.</param>
    /// <param name="selectable">Whether it may be ticked at all.</param>
    /// <returns>The finding.</returns>
    public static Finding Make(
        string id,
        RiskTier risk,
        string ruleId = "R-019",
        int confidence = 95,
        FindingCategory category = FindingCategory.ShellHistory,
        bool? selectable = null)
    {
        var location = new RegistryLocation(
            RegistryHive.HKEY_CURRENT_USER,
            $@"{Root}\{id}",
            null,
            RegistryViewScope.Registry64);

        return new Finding(
            id,
            ruleId,
            location,
            $"The test finding {id}.",
            "A test finding, explained for the tests.",
            "The raw evidence of a test finding.",
            risk,
            confidence,
            category,
            $"Test {id}",
            EstimatedBytes: 1024)
        {
            Selectable = selectable ?? risk is not RiskTier.Critical,
        };
    }

    /// <summary>
    /// Builds a set of findings, one in each tier.
    /// </summary>
    /// <returns>The findings.</returns>
    public static IReadOnlyList<Finding> OneInEachTier() =>
    [
        Make("F-S1", RiskTier.Safe, "R-019", 95, FindingCategory.ShellHistory),
        Make("F-S2", RiskTier.Low, "R-013", 90, FindingCategory.Startup),
        Make("F-S3", RiskTier.Moderate, "R-005", 85, FindingCategory.ComRegistration),
        Make("F-S4", RiskTier.High, "R-008", 75, FindingCategory.ComRegistration),
        Make("F-S5", RiskTier.Critical, "R-023", 100, FindingCategory.SystemResidue),
    ];
}
