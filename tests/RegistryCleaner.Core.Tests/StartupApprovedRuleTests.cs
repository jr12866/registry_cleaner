using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-013 — stale startup approval records.
/// </summary>
public class StartupApprovedRuleTests
{
    /// <summary>
    /// The Startup folder the fixture's approval records refer to.
    /// </summary>
    private const string StartupFolder = @"C:\Users\Test\Startup";

    [Fact]
    public void R013_FindsAnApprovalRecordWithNoStartupEntry()
    {
        var findings = RuleHarness.Run(new StaleStartupApprovedRule([StartupFolder]), "R-013-stale-startup-approved.reg");

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "Contoso Removed");

        Assert.Equal("R-013", finding.RuleId);
        Assert.Equal(RiskTier.Low, finding.Risk);
        Assert.Equal(90, finding.Confidence);
        Assert.Contains("no startup entry", finding.Summary);
        Assert.Contains("Contoso Removed", finding.Evidence);
    }

    [Fact]
    public void R013_DoesNotFindAnApprovalRecordWhoseEntryIsStillThere()
    {
        var findings = RuleHarness.Run(new StaleStartupApprovedRule([StartupFolder]), "R-013-stale-startup-approved.reg");

        Assert.DoesNotContain(findings, finding =>
            finding.Location.ValueName == "Contoso Updater");
    }

    [Fact]
    public void R013_FindsAnApprovalRecordForARemovedShortcut()
    {
        var findings = RuleHarness.Run(new StaleStartupApprovedRule([StartupFolder]), "R-013-stale-startup-approved.reg");

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "Removed Shortcut.lnk");

        Assert.Equal("R-013", finding.RuleId);
        Assert.Contains("no file", finding.Summary);
    }

    [Fact]
    public void R013_DoesNotFindAnApprovalRecordWhoseShortcutIsStillThere()
    {
        var findings = RuleHarness.Run(
            new StaleStartupApprovedRule([StartupFolder]),
            "R-013-stale-startup-approved.reg",
            existingPaths: [@"C:\Users\Test\Startup\Contoso Shortcut.lnk"]);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.ValueName == "Contoso Shortcut.lnk");
    }

    [Fact]
    public void R013_ChecksThe32BitRunKeyForARun32Approval()
    {
        // "Run32" approves the 32-bit copy of the Run key, which is a different
        // set of entries.
        var findings = RuleHarness.Run(new StaleStartupApprovedRule([StartupFolder]), "R-013-stale-startup-approved.reg");

        Assert.DoesNotContain(findings, finding =>
            finding.Location.ValueName == "Contoso Agent");
    }

    [Fact]
    public void R013_FindsARun32ApprovalWithNoEntry()
    {
        var findings = RuleHarness.Run(new StaleStartupApprovedRule([StartupFolder]), "R-013-stale-startup-approved.reg");

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "Contoso Old Agent");

        Assert.Equal("R-013", finding.RuleId);
        Assert.Contains("Registry32", finding.Evidence);
    }
}
