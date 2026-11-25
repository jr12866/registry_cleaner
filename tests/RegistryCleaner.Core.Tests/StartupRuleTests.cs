using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-012 — stale startup entries.
/// </summary>
public class StartupRuleTests
{
    [Fact]
    public void R012_FindsAStartupEntryThatRunsAProgramThatIsGone()
    {
        var findings = RuleHarness.Run(new StaleStartupEntryRule(), "R-012-stale-startup.reg");

        Assert.Equal(3, findings.Count);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "Contoso Updater");

        Assert.Equal("R-012", finding.RuleId);
        Assert.Equal(RiskTier.Low, finding.Risk);
        Assert.Equal(95, finding.Confidence);
        Assert.Contains("updater.exe", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R012_TakesTheWholePathFromAnUnquotedCommandLine()
    {
        // "C:\Program Files\Contoso\launcher.exe /silent" must not be cut at the
        // first space.
        var findings = RuleHarness.Run(new StaleStartupEntryRule(), "R-012-stale-startup.reg");

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "Contoso Launcher");

        Assert.Contains(@"C:\Program Files\Contoso\launcher.exe", finding.Evidence);
    }

    [Fact]
    public void R012_StripsTheQuotesFromAQuotedCommandLine()
    {
        var findings = RuleHarness.Run(new StaleStartupEntryRule(), "R-012-stale-startup.reg");

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.ValueName == "Contoso Tray");

        Assert.Contains(@"C:\Program Files\Contoso\tray.exe", finding.Evidence);
    }

    [Fact]
    public void R012_DoesNotFindAStartupEntryThatIsInstalled()
    {
        var findings = RuleHarness.Run(
            new StaleStartupEntryRule(),
            "R-012-stale-startup.reg",
            existingPaths:
            [
                @"C:\Program Files\Contoso\updater.exe",
                @"C:\Program Files\Contoso\launcher.exe",
                @"C:\Program Files\Contoso\tray.exe",
            ]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R012_CapsConfidenceWhenTheProgramCannotBeVerified()
    {
        var findings = RuleHarness.Run(
            new StaleStartupEntryRule(),
            "R-012-stale-startup.reg",
            existingPaths:
            [
                @"C:\Program Files\Contoso\launcher.exe",
                @"C:\Program Files\Contoso\tray.exe",
            ],
            unverifiablePaths: [@"C:\Program Files\Contoso\updater.exe"]);

        var finding = Assert.Single(findings);
        Assert.Equal(69, finding.Confidence);
        Assert.Contains("could not be verified", finding.Evidence);
    }
}
