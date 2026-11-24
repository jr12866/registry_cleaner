using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-005 — orphaned CLSID registrations.
/// </summary>
public class ComRuleTests
{
    [Fact]
    public void R005_FindsAnOrphanedClass()
    {
        var findings = RuleHarness.Run(new OrphanedClsidRule(), "R-005-orphan-clsid.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-005", finding.RuleId);
        Assert.Equal(RiskTier.Moderate, finding.Risk);
        Assert.Equal(85, finding.Confidence);
        Assert.Contains(@"C:\Program Files\Contoso\comctl.dll", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
        Assert.Contains("no key", finding.Evidence);
    }

    [Fact]
    public void R005_DoesNotFindAClassThatIsStillInstalled()
    {
        var findings = RuleHarness.Run(
            new OrphanedClsidRule(),
            "R-005-orphan-clsid.reg",
            [@"C:\Program Files\Contoso\comctl.dll"]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R005_DoesNotFindAClassThatAnotherClassTreatsAs()
    {
        // The shared-COM regression: a class whose server is gone, but which another
        // registration redirects to, is still in use.
        var findings = RuleHarness.Run(
            new OrphanedClsidRule(),
            "R-005-shared-clsid-treatas.reg",
            [@"C:\Program Files\Contoso\present.dll"]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R005_DoesNotFindAClassThatAProgIDPointsAt()
    {
        // The same regression, reached through a ProgID rather than TreatAs.
        var findings = RuleHarness.Run(new OrphanedClsidRule(), "R-005-shared-clsid-progid.reg");

        Assert.Empty(findings);
    }

    [Fact]
    public void R005_CapsConfidenceWhenTheServerCannotBeVerified()
    {
        var findings = RuleHarness.Run(
            new OrphanedClsidRule(),
            "R-005-orphan-clsid.reg",
            existingPaths: null,
            unverifiablePaths: [@"C:\Program Files\Contoso\comctl.dll"]);

        var finding = Assert.Single(findings);
        Assert.Equal(69, finding.Confidence);
        Assert.Contains("could not be verified", finding.Evidence);
    }
}
