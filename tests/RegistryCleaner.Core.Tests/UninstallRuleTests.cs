using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-001, R-002 and R-003 — stale uninstall records.
/// </summary>
public class UninstallRuleTests
{
    private const string ContosoDirectory = @"C:\Program Files\Contoso\";
    private const string ContosoUninstaller = @"C:\Program Files\Contoso\unins000.exe";
    private const string LegacyDirectory = @"C:\Program Files (x86)\Legacy Tool\";
    private const string LegacyUninstaller = @"C:\Program Files (x86)\Legacy Tool\unins000.exe";
    private const string PerUserDirectory = @"C:\Users\joe\AppData\Local\Contoso Widget\";
    private const string PerUserUninstaller = @"C:\Users\joe\AppData\Local\Contoso Widget\unins000.exe";

    [Fact]
    public void R001_FindsAStaleUninstallRecord()
    {
        var findings = RuleHarness.Run(new StaleUninstallRecord64Rule(), "R-001-uninstall-stale.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-001", finding.RuleId);
        Assert.Equal(RiskTier.Low, finding.Risk);
        Assert.Equal(95, finding.Confidence);
        Assert.Equal("Contoso Widget Suite", finding.SoftwareName);
        Assert.Contains(ContosoDirectory, finding.Evidence);
        Assert.Contains(ContosoUninstaller, finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R001_DoesNotFindAHealthyUninstallRecord()
    {
        var findings = RuleHarness.Run(
            new StaleUninstallRecord64Rule(),
            "R-001-uninstall-healthy.reg",
            [@"C:\Program Files\Fabrikam\Tool\", @"C:\Program Files\Fabrikam\Tool\unins000.exe"]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R001_SkipsSystemComponents()
    {
        var findings = RuleHarness.Run(new StaleUninstallRecord64Rule(), "R-001-uninstall-systemcomponent.reg");

        Assert.Empty(findings);
    }

    [Fact]
    public void R001_ReportsAMalformedRecordWithLessConfidence()
    {
        var findings = RuleHarness.Run(new StaleUninstallRecord64Rule(), "R-001-uninstall-no-displayname.reg");

        var finding = Assert.Single(findings);
        Assert.True(
            finding.Confidence <= 60,
            $"A record with no DisplayName must not be reported confidently, but was {finding.Confidence}.");
        Assert.Contains("DisplayName", finding.Explanation);
    }

    [Fact]
    public void R002_FindsAStaleRecordInThe32BitView()
    {
        var findings = RuleHarness.Run(new StaleUninstallRecord32Rule(), "R-002-uninstall-stale-32bit.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-002", finding.RuleId);
        Assert.Equal(95, finding.Confidence);
        Assert.Equal(Registry.RegistryViewScope.Registry32, finding.Location.View);
        Assert.Contains(LegacyDirectory, finding.Evidence);
    }

    [Fact]
    public void R001_IgnoresThe32BitView()
    {
        var findings = RuleHarness.Run(new StaleUninstallRecord64Rule(), "R-002-uninstall-stale-32bit.reg");

        Assert.Empty(findings);
    }

    [Fact]
    public void R003_FindsAStalePerUserRecord()
    {
        var findings = RuleHarness.Run(new StaleUninstallRecordPerUserRule(), "R-003-uninstall-stale-peruser.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-003", finding.RuleId);
        Assert.Equal(95, finding.Confidence);
        Assert.Equal(Registry.RegistryHive.HKEY_CURRENT_USER, finding.Location.Hive);
        Assert.Contains(PerUserDirectory, finding.Evidence);
    }

    [Fact]
    public void R001_LowersConfidenceWhenTheUninstallerIsStillThere()
    {
        var findings = RuleHarness.Run(
            new StaleUninstallRecord64Rule(),
            "R-001-uninstall-stale.reg",
            [ContosoUninstaller]);

        var finding = Assert.Single(findings);
        Assert.True(
            finding.Confidence is > 0 and < 70,
            $"Only one of the two paths is missing, so the confidence must fall, but was {finding.Confidence}.");
        Assert.Contains(ContosoDirectory, finding.Evidence);
        Assert.DoesNotContain(ContosoUninstaller, finding.Evidence);
    }

    [Fact]
    public void R001_CapsConfidenceWhenThePathCannotBeVerified()
    {
        var findings = RuleHarness.Run(
            new StaleUninstallRecord64Rule(),
            "R-001-uninstall-stale.reg",
            existingPaths: null,
            unverifiablePaths: [ContosoDirectory, ContosoUninstaller]);

        var finding = Assert.Single(findings);
        Assert.True(
            finding.Confidence is > 0 and <= 69,
            $"An unverifiable path must be capped at 69, but was {finding.Confidence}.");
        Assert.Contains("could not be verified", finding.Evidence);
        Assert.DoesNotContain("does not exist", finding.Evidence);
    }
}
