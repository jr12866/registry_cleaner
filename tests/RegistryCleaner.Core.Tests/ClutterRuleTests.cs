using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-021, R-022 and R-023 — the survey rules and the pending-operations report.
/// </summary>
public class ClutterRuleTests
{
    [Fact]
    public void R021_FindsAValueThatHoldsMoreThan512Kilobytes()
    {
        var findings = RuleHarness.Run(new LargeRegistryValueRule(), "R-021-large-value.reg");

        var finding = Assert.Single(findings);

        Assert.Equal("R-021", finding.RuleId);
        Assert.Equal(RiskTier.Critical, finding.Risk);
        Assert.Equal(100, finding.Confidence);
        Assert.Equal("HugeCache", finding.Location.ValueName);
        Assert.Equal(@"SOFTWARE\Contoso\Cache", finding.Location.KeyPath);
        Assert.Equal(600002, finding.EstimatedBytes);
    }

    [Fact]
    public void R021_ReportsTheValueAndTheKeyItLivesIn()
    {
        var findings = RuleHarness.Run(new LargeRegistryValueRule(), "R-021-large-value.reg");

        var finding = Assert.Single(findings);

        Assert.Contains("HugeCache", finding.Evidence);
        Assert.Contains(@"SOFTWARE\Contoso\Cache", finding.Evidence);
        Assert.Contains("512 KB threshold", finding.Evidence);
    }

    [Fact]
    public void R021_OffersNoRemovalOfAnOversizedValue()
    {
        var findings = RuleHarness.Run(new LargeRegistryValueRule(), "R-021-large-value.reg");

        var finding = Assert.Single(findings);

        // A critical finding is never selectable.
        Assert.False(finding.Selectable);
        Assert.Contains("informational only", finding.Explanation);
    }

    [Fact]
    public void R021_DoesNotFindAnythingWhenEveryValueIsSmall()
    {
        var findings = RuleHarness.Run(new LargeRegistryValueRule(), "R-021-small-values.reg");

        Assert.Empty(findings);
    }

    [Fact]
    public void R022_FindsAKeyThatHoldsNothing()
    {
        var findings = RuleHarness.Run(new EmptyKeyRule(), "R-022-empty-keys.reg");

        var finding = Assert.Single(findings);

        Assert.Equal("R-022", finding.RuleId);
        Assert.Equal(RiskTier.Safe, finding.Risk);
        Assert.Equal(90, finding.Confidence);
        Assert.Equal(FindingKind.Key, finding.Kind);
        Assert.Equal(@"Software\Contoso\Empty", finding.Location.KeyPath);
        Assert.Contains("no values and no subkeys", finding.Evidence);
    }

    [Fact]
    public void R022_DoesNotFindAKeyThatHoldsAValue()
    {
        var findings = RuleHarness.Run(new EmptyKeyRule(), "R-022-no-empty-keys.reg");

        Assert.Empty(findings);
    }

    [Fact]
    public void R022_IsOptIn()
    {
        var rule = new EmptyKeyRule();

        // The rule never takes part in a normal scan: the user has to ask for it.
        Assert.False(rule.IsEnabledByDefault);
        Assert.Contains("opt-in", rule.Description);
    }

    [Fact]
    public void R023_ReportsTheQueueAndHowManyOperationsItHolds()
    {
        var findings = RuleHarness.Run(new PendingFileOperationsRule(), "R-023-pending-operations.reg");

        Assert.Equal(2, findings.Count);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "PendingFileRenameOperations");

        Assert.Equal("R-023", finding.RuleId);
        Assert.Equal(RiskTier.Critical, finding.Risk);
        Assert.Equal(FindingCategory.SystemResidue, finding.Category);
        Assert.Contains("2 pending file operations", finding.Summary);
        Assert.Contains("queues 2 pending file operations", finding.Evidence);
    }

    [Fact]
    public void R023_ReportsTheSecondQueueVariant()
    {
        var findings = RuleHarness.Run(new PendingFileOperationsRule(), "R-023-pending-operations.reg");

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "PendingFileRenameOperations2");

        Assert.Contains("1 pending file operation", finding.Summary);
    }

    [Fact]
    public void R023_OffersNoRemovalOfTheQueue()
    {
        var findings = RuleHarness.Run(new PendingFileOperationsRule(), "R-023-pending-operations.reg");

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "PendingFileRenameOperations");

        Assert.False(finding.Selectable);
        Assert.Contains("next boot", finding.Explanation);
        Assert.Contains("reboot is pending", finding.Explanation);
    }

    [Fact]
    public void R023_DoesNotFindAnythingWhenNoQueueIsPresent()
    {
        var findings = RuleHarness.Run(
            new PendingFileOperationsRule(),
            "R-023-no-pending-operations.reg");

        Assert.Empty(findings);
    }
}
