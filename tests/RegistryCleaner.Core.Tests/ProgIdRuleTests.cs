using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-006 — orphaned ProgIDs.
/// </summary>
public class ProgIdRuleTests
{
    [Fact]
    public void R006_FindsAProgIdWhoseClassIsGone()
    {
        var findings = RuleHarness.Run(new OrphanedProgIdRule(), "R-006-orphan-progid.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-006", finding.RuleId);
        Assert.Equal(RiskTier.Moderate, finding.Risk);
        Assert.Equal(80, finding.Confidence);
        Assert.Contains("Contoso.Orphan.Document", finding.Evidence);
        Assert.Contains("not registered", finding.Evidence);
    }

    [Fact]
    public void R006_DoesNotFindAProgIdWhoseClassIsInstalled()
    {
        var findings = RuleHarness.Run(
            new OrphanedProgIdRule(),
            "R-006-live-progid.reg",
            existingPaths: [@"C:\Program Files\Contoso\contoso.dll"]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R006_DoesNotFindAProgIdThatAnExtensionReferences()
    {
        // The class behind this ProgID is gone, but an extension names the ProgID,
        // so the registration is still in use.
        var findings = RuleHarness.Run(new OrphanedProgIdRule(), "R-006-referenced-progid.reg");

        Assert.Empty(findings);
    }

    [Fact]
    public void R006_ReportsAProgIdWhoseClassFileIsGone()
    {
        // The class is registered, but the file that implements it is not there.
        var findings = RuleHarness.Run(
            new OrphanedProgIdRule(),
            "R-006-live-progid.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-006", finding.RuleId);
        Assert.Contains("does not exist", finding.Evidence);
        Assert.Contains("contoso.dll", finding.Evidence);
    }

    [Fact]
    public void R006_DoesNotFindAProgIdWhoseClassIsInTheOtherStore()
    {
        // A 32-bit component registers its class in the 32-bit class store and its
        // ProgID in the shared one. The component is installed, so the ProgID is
        // not residue.
        var findings = RuleHarness.Run(
            new OrphanedProgIdRule(),
            "R-006-progid-class-in-other-store.reg",
            existingPaths: [@"C:\Program Files (x86)\Contoso\contoso.dll"]);

        Assert.Empty(findings);
    }
}
