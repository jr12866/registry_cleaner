using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The labels and the filters that narrow a scan down to what the user asked for.
/// </summary>
/// <remarks>
/// <para>
/// These live in the core because two front-ends use them. The CLI filters with
/// them and the GUI filters with them, and the question one front-end asks the
/// user and the check the other one makes have to mean the same thing.
/// </para>
/// <para>
/// The findings here are built by hand rather than read from the registry: the
/// filters are about what a user sees, and nothing in that depends on a real
/// machine.
/// </para>
/// </remarks>
public sealed class FindingFiltersTests
{
    [Theory]
    [InlineData(RiskTier.Safe, "S1")]
    [InlineData(RiskTier.Low, "S2")]
    [InlineData(RiskTier.Moderate, "S3")]
    [InlineData(RiskTier.High, "S4")]
    [InlineData(RiskTier.Critical, "S5")]
    public void ATierHasAShortLabel(RiskTier tier, string expected)
    {
        Assert.Equal(expected, FindingLabels.Tier(tier));
    }

    [Fact]
    public void ATierThatDoesNotExistHasAPlaceholderLabel()
    {
        Assert.Equal("S?", FindingLabels.Tier((RiskTier)99));
    }

    [Theory]
    [InlineData("safe", RiskTier.Safe)]
    [InlineData("S2", RiskTier.Low)]
    [InlineData("moderate", RiskTier.Moderate)]
    [InlineData(" critical ", RiskTier.Critical)]
    public void ATierNameCanBeParsed(string text, RiskTier expected)
    {
        Assert.True(FindingLabels.TryParseTier(text, out var tier));
        Assert.Equal(expected, tier);
    }

    [Fact]
    public void ATierNameThatIsNotOneIsRejected()
    {
        Assert.False(FindingLabels.TryParseTier("sideways", out var tier));
        Assert.Equal(RiskTier.Safe, tier);
    }

    [Fact]
    public void ACategoryHasAHumanReadableLabel()
    {
        Assert.Equal("Stale app registration", FindingLabels.Category(FindingCategory.StaleApplicationRegistration));
        Assert.Equal("COM registration", FindingLabels.Category(FindingCategory.ComRegistration));
    }

    [Fact]
    public void ACategoryThatDoesNotExistIsCalledOther()
    {
        Assert.Equal("Other", FindingLabels.Category(FindingCategory.Unknown));
    }

    [Fact]
    public void NoSeverityMeansEveryTierExceptCritical()
    {
        var tiers = FindingFilters.ResolveTiers([], out var error);

        Assert.Null(error);
        Assert.Equal(4, tiers.Count);
        Assert.Contains(RiskTier.Safe, tiers);
        Assert.Contains(RiskTier.Low, tiers);
        Assert.Contains(RiskTier.Moderate, tiers);
        Assert.Contains(RiskTier.High, tiers);
        Assert.DoesNotContain(RiskTier.Critical, tiers);
    }

    [Fact]
    public void ASeverityThatIsNotOneIsAnError()
    {
        var tiers = FindingFilters.ResolveTiers(["sideways"], out var error);

        Assert.NotNull(error);
        Assert.Empty(tiers);
    }

    [Fact]
    public void TheFilterKeepsOnlyTheTiersThatWereAskedFor()
    {
        var findings = Apply(Result(), ["s3"], [], [], 0, false, null);

        Assert.Equal("F-0002", Assert.Single(findings).Id);
    }

    [Fact]
    public void TheFilterKeepsOnlyTheRulesThatWereAskedFor()
    {
        var findings = Apply(Result(), [], ["R-005"], [], 0, false, null);

        Assert.Equal("F-0002", Assert.Single(findings).Id);
    }

    [Fact]
    public void TheFilterKeepsOnlyTheCategoriesThatWereAskedFor()
    {
        var findings = Apply(Result(), [], [], ["Clutter"], 0, false, null);

        Assert.Equal("F-0003", Assert.Single(findings).Id);
    }

    [Fact]
    public void TheFilterKeepsOnlyTheFindingsThatAreConfidentEnough()
    {
        var findings = Apply(Result(), [], [], [], 90, false, null);

        Assert.Equal("F-0001", Assert.Single(findings).Id);
    }

    [Fact]
    public void TheSpeculativeBandIsClosedUnlessItIsAskedFor()
    {
        var findings = Apply(Result(), [], [], [], 70, false, null);

        Assert.Equal(3, findings.Count);
        Assert.DoesNotContain(findings, finding => finding.Id == "F-0003");
    }

    [Fact]
    public void TheSpeculativeBandOpensWhenItIsAskedFor()
    {
        var findings = Apply(Result(), [], [], [], 70, true, null);

        Assert.Equal(4, findings.Count);
        Assert.Contains(findings, finding => finding.Id == "F-0003");
    }

    [Fact]
    public void TheFilterKeepsOnlyTheFindingsThatMatchTheSearchText()
    {
        var findings = Apply(Result(), [], [], [], 0, false, "uninstall record");

        Assert.Equal("F-0001", Assert.Single(findings).Id);
    }

    [Fact]
    public void TheSearchMatchesTheSummary()
    {
        Assert.True(FindingFilters.Matches(Sample(), "uninstall record"));
    }

    [Fact]
    public void TheSearchMatchesTheExplanation()
    {
        Assert.True(FindingFilters.Matches(Sample(), "application directory"));
    }

    [Fact]
    public void TheSearchMatchesTheEvidence()
    {
        Assert.True(FindingFilters.Matches(Sample(), "InstallLocation"));
    }

    [Fact]
    public void TheSearchMatchesTheLocation()
    {
        Assert.True(FindingFilters.Matches(Sample(), "CurrentVersion"));
    }

    [Fact]
    public void TheSearchMatchesTheSoftwareName()
    {
        Assert.True(FindingFilters.Matches(Sample(), "Widget Suite"));
    }

    [Fact]
    public void TheSearchDoesNotMatchSomethingUnrelated()
    {
        Assert.False(FindingFilters.Matches(Sample(), "nothing to do with this finding"));
    }

    /// <summary>
    /// Applies the filters and insists that they were understood.
    /// </summary>
    private static IReadOnlyList<Finding> Apply(
        ScanResult result,
        string[] severities,
        string[] ruleIds,
        string[] categories,
        int minimumConfidence,
        bool includeSpeculative,
        string? searchText)
    {
        var findings = FindingFilters.Apply(
            result,
            severities,
            ruleIds,
            categories,
            minimumConfidence,
            includeSpeculative,
            searchText,
            out var error);

        Assert.Null(error);

        return findings;
    }

    /// <summary>
    /// A scan result with one finding in each of the tiers the filters care about.
    /// </summary>
    private static ScanResult Result() => Result(
        Build("F-0001", "R-001", RiskTier.Safe, 95, FindingCategory.StaleApplicationRegistration, "Stale uninstall record for Fabrikam Widget"),
        Build("F-0002", "R-005", RiskTier.Moderate, 85, FindingCategory.ComRegistration, "Orphaned COM class registration"),
        Build("F-0003", "R-021", RiskTier.Low, 55, FindingCategory.Clutter, "Empty shell extension key"),
        Build("F-0004", "R-013", RiskTier.High, 75, FindingCategory.Startup, "Stale startup approval record"));

    /// <summary>
    /// A scan result holding the given findings.
    /// </summary>
    private static ScanResult Result(params Finding[] findings) =>
        new(findings, DateTimeOffset.UtcNow, TimeSpan.FromSeconds(1), 21, 4, 0);

    /// <summary>
    /// A finding whose five searchable fields each hold different words.
    /// </summary>
    private static Finding Sample() =>
        Build("F-1000", "R-001", RiskTier.Low, 90, FindingCategory.StaleApplicationRegistration, "Stale uninstall record for Fabrikam Widget");

    /// <summary>
    /// Builds a finding.
    /// </summary>
    private static Finding Build(
        string id,
        string ruleId,
        RiskTier risk,
        int confidence,
        FindingCategory category,
        string summary) =>
        new(
            id,
            ruleId,
            new RegistryLocation(
                RegistryHive.HKEY_LOCAL_MACHINE,
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Fabrikam",
                null,
                RegistryViewScope.Default),
            summary,
            "The application directory was removed.",
            "InstallLocation does not exist.",
            risk,
            confidence,
            category,
            "Fabrikam Widget Suite");
}
