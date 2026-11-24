using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-004 — broken App Paths entries.
/// </summary>
public class AppPathRuleTests
{
    [Fact]
    public void R004_FindsAnEntryWhoseProgramIsGone()
    {
        var findings = RuleHarness.Run(new BrokenAppPathRule(), "R-004-app-paths-missing.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-004", finding.RuleId);
        Assert.Equal(RiskTier.Low, finding.Risk);
        Assert.Equal(95, finding.Confidence);

        // The program is gone entirely, so the whole key is the target.
        Assert.Null(finding.Location.ValueName);
        Assert.Contains(@"C:\Program Files\Contoso\contoso.exe", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R004_ReportsOnlyTheValueWhenTheProgramIsInstalledElsewhere()
    {
        var findings = RuleHarness.Run(
            new BrokenAppPathRule(),
            "R-004-app-paths-wrong-value.reg",
            [@"C:\Program Files\Fabrikam\Current\fabrikam.exe"]);

        var finding = Assert.Single(findings);
        Assert.Equal(95, finding.Confidence);

        // The registration still works, so only the value is the target.
        Assert.Equal(string.Empty, finding.Location.ValueName);
        Assert.Contains("wrong file", finding.Summary);
        Assert.Contains(@"C:\Program Files\Fabrikam\Current\fabrikam.exe", finding.Evidence);
    }

    [Fact]
    public void R004_DoesNotFindAHealthyEntry()
    {
        var findings = RuleHarness.Run(
            new BrokenAppPathRule(),
            "R-004-app-paths-healthy.reg",
            [@"C:\Program Files\Northwind\northwind.exe"]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R004_CapsConfidenceWhenThePathCannotBeVerified()
    {
        var findings = RuleHarness.Run(
            new BrokenAppPathRule(),
            "R-004-app-paths-missing.reg",
            existingPaths: null,
            unverifiablePaths: [@"C:\Program Files\Contoso\contoso.exe"]);

        var finding = Assert.Single(findings);
        Assert.Equal(69, finding.Confidence);
        Assert.Contains("could not be verified", finding.Evidence);
    }
}
