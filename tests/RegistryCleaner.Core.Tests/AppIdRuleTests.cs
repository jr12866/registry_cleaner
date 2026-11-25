using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-008 — orphaned AppID groupings.
/// </summary>
public class AppIdRuleTests
{
    [Fact]
    public void R008_FindsAnAppIdWhoseClassIsGone()
    {
        var findings = RuleHarness.Run(
            new OrphanedAppIdRule(),
            "R-008-orphan-appid.reg",
            existingPaths: [@"C:\Program Files\Contoso\contoso.dll"]);

        var finding = Assert.Single(findings);
        Assert.Equal("R-008", finding.RuleId);
        Assert.Equal(RiskTier.High, finding.Risk);
        Assert.Equal(75, finding.Confidence);
        Assert.Contains("{88888888-8888-8888-8888-888888888888}", finding.Evidence);
        Assert.Contains("no longer registered", finding.Evidence);
    }

    [Fact]
    public void R008_DoesNotFindAnAppIdThatGroupsALiveClass()
    {
        var findings = RuleHarness.Run(
            new OrphanedAppIdRule(),
            "R-008-orphan-appid.reg",
            existingPaths: [@"C:\Program Files\Contoso\contoso.dll"]);

        Assert.DoesNotContain(findings, finding =>
            finding.Evidence.Contains("{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", StringComparison.Ordinal));
    }

    [Fact]
    public void R008_DoesNotFindAnAppIdThatNamesALiveService()
    {
        var findings = RuleHarness.Run(new OrphanedAppIdRule(), "R-008-orphan-appid.reg");

        Assert.DoesNotContain(findings, finding =>
            finding.Evidence.Contains("{EEEEEEEE-EEEE-EEEE-EEEE-EEEEEEEEEEEE}", StringComparison.Ordinal));
    }

    [Fact]
    public void R008_DoesNotFindAnAppIdThatNamesALocalServer()
    {
        var findings = RuleHarness.Run(new OrphanedAppIdRule(), "R-008-orphan-appid.reg");

        Assert.DoesNotContain(findings, finding =>
            finding.Evidence.Contains("{FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF}", StringComparison.Ordinal));
    }
}
