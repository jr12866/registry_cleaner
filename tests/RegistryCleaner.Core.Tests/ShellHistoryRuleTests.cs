using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-019 — shell navigation residue.
/// </summary>
public class ShellHistoryRuleTests
{
    /// <summary>
    /// The fixture every test in this class reads.
    /// </summary>
    private const string Fixture = "R-019-shell-history.reg";

    /// <summary>
    /// The paths the fixture names.
    /// </summary>
    private static readonly string[] Gone =
    [
        @"C:\Users\Joe\Documents\Gone.txt",
        @"C:\Users\Joe\Documents\Here.txt",
        @"C:\Users\Joe\Documents\GoneRun.txt",
        @"C:\Users\Joe\Documents\GoneMru.txt",
        @"C:\Users\Joe\Documents\GoneRecent.txt",
        @"C:\Users\Joe\Documents\GoneOpen.txt",
        @"C:\Program Files\Contoso\app.exe",
    ];

    [Fact]
    public void R019_FindsATypedPathThatPointsAtAFileThatIsGone()
    {
        var findings = RuleHarness.Run(new ShellNavigationResidueRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "TypedPaths");

        Assert.Equal("R-019", finding.RuleId);
        Assert.Equal(RiskTier.Safe, finding.Risk);
        Assert.Equal(95, finding.Confidence);
        Assert.Contains(@"C:\Users\Joe\Documents\Gone.txt", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R019_FindsAPathThatIsEmbeddedInABinaryMruBlob()
    {
        var findings = RuleHarness.Run(new ShellNavigationResidueRule(), Fixture);

        // The RunMRU default value holds the paths as UTF-16 inside a binary blob.
        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == string.Empty &&
            candidate.Location.KeyPath.EndsWith("RunMRU", StringComparison.Ordinal));

        Assert.Equal(95, finding.Confidence);
        Assert.Contains(@"C:\Users\Joe\Documents\GoneMru.txt", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R019_ReportsTheUserAssistEntryUnderItsRealName()
    {
        var findings = RuleHarness.Run(new ShellNavigationResidueRule(), Fixture);

        // The name of a UserAssist value is ROT13-encoded; the user sees the real one.
        var finding = Assert.Single(findings, candidate =>
            candidate.Location.KeyPath.Contains("UserAssist", StringComparison.Ordinal));

        Assert.Contains("app.exe", finding.Summary);
        Assert.Contains(@"C:\Program Files\Contoso\app.exe", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R019_ReportsEveryDeadEntryInTheHistory()
    {
        var findings = RuleHarness.Run(new ShellNavigationResidueRule(), Fixture);

        // Six entries hold a path that is gone, and the RunMRU blob holds two of
        // them in one value — which is one finding, not two.
        Assert.Equal(7, findings.Count);
    }

    [Fact]
    public void R019_DoesNotFindAnythingWhenEveryPathIsStillThere()
    {
        var findings = RuleHarness.Run(
            new ShellNavigationResidueRule(),
            Fixture,
            existingPaths: Gone);

        Assert.Empty(findings);
    }

    [Fact]
    public void R019_CapsConfidenceWhenThePathCannotBeVerified()
    {
        var findings = RuleHarness.Run(
            new ShellNavigationResidueRule(),
            Fixture,
            existingPaths: Gone,
            unverifiablePaths: [@"C:\Users\Joe\Documents\Gone.txt"]);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "TypedPaths");

        Assert.Equal(69, finding.Confidence);
        Assert.Contains("could not be verified", finding.Evidence);
        Assert.DoesNotContain("does not exist", finding.Evidence);
    }
}
