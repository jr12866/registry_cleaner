using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-020 — stale Group Policy startup entries.
/// </summary>
public class PolicyStartupRuleTests
{
    /// <summary>
    /// The fixture every test in this class reads.
    /// </summary>
    private const string Fixture = "R-020-policy-startup.reg";

    [Fact]
    public void R020_FindsAPolicyEntryWhoseLocalProgramIsGone()
    {
        var findings = RuleHarness.Run(new StalePolicyStartupRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "Contoso Local");

        Assert.Equal("R-020", finding.RuleId);
        Assert.Equal(RiskTier.High, finding.Risk);
        Assert.Equal(75, finding.Confidence);
        Assert.Contains(@"C:\Program Files\Contoso\local-agent.exe", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R020_CapsConfidenceForATargetOnANetworkShare()
    {
        var findings = RuleHarness.Run(new StalePolicyStartupRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "Contoso Agent");

        // A share that is not mounted looks exactly like a program that is gone, so
        // the entry is never stated to be missing.
        Assert.Equal(69, finding.Confidence);
        Assert.Contains("could not be verified", finding.Evidence);
        Assert.DoesNotContain("does not exist", finding.Evidence);
    }

    [Fact]
    public void R020_ReportsThePerUserPolicyTreeToo()
    {
        var findings = RuleHarness.Run(new StalePolicyStartupRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "Contoso User");

        Assert.Equal(69, finding.Confidence);
        Assert.Contains(@"\\fileserver\apps\user-agent.exe", finding.Evidence);
    }

    [Fact]
    public void R020_SaysThatAPolicyAdministratorManagesTheEntry()
    {
        var findings = RuleHarness.Run(new StalePolicyStartupRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "Contoso Local");

        Assert.Contains("Group Policy", finding.Explanation);
        Assert.Contains("administrator", finding.Explanation);
        Assert.Contains("cannot be selected for removal", finding.Explanation);
    }

    [Fact]
    public void R020_DoesNotFindAnythingWhenTheProgramsAreThere()
    {
        var findings = RuleHarness.Run(
            new StalePolicyStartupRule(),
            Fixture,
            existingPaths:
            [
                @"\\fileserver\apps\setup.exe",
                @"\\fileserver\apps\user-agent.exe",
                @"C:\Program Files\Contoso\local-agent.exe",
            ]);

        Assert.Empty(findings);
    }
}
