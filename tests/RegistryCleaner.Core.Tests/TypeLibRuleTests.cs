using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-007 — orphaned TypeLibs.
/// </summary>
public class TypeLibRuleTests
{
    [Fact]
    public void R007_FindsATypeLibWhoseFileIsGone()
    {
        var findings = RuleHarness.Run(new OrphanedTypeLibRule(), "R-007-orphan-typelib.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-007", finding.RuleId);
        Assert.Equal(RiskTier.Moderate, finding.Risk);
        Assert.Equal(85, finding.Confidence);
        Assert.Contains("orphan.tlb", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R007_DoesNotFindATypeLibThatIsInstalled()
    {
        var findings = RuleHarness.Run(
            new OrphanedTypeLibRule(),
            "R-007-live-typelib.reg",
            existingPaths: [@"C:\Program Files\Contoso\live.tlb"]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R007_DoesNotFindATypeLibThatAClassReferences()
    {
        var findings = RuleHarness.Run(new OrphanedTypeLibRule(), "R-007-referenced-typelib.reg");

        Assert.Empty(findings);
    }

    [Fact]
    public void R007_CapsConfidenceWhenTheLibraryCannotBeVerified()
    {
        var findings = RuleHarness.Run(
            new OrphanedTypeLibRule(),
            "R-007-orphan-typelib.reg",
            unverifiablePaths: [@"C:\Program Files\Contoso\orphan.tlb"]);

        var finding = Assert.Single(findings);
        Assert.Equal(69, finding.Confidence);
        Assert.Contains("could not be verified", finding.Evidence);
    }
}
