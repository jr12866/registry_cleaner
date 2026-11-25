using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-009, R-010 and R-011 — the shell integration rules.
/// </summary>
public class ShellExtensionRuleTests
{
    [Fact]
    public void R009_FindsABrowserHelperObjectWhoseClassIsGone()
    {
        var findings = RuleHarness.Run(new BrokenBrowserHelperObjectRule(), "R-009-orphan-bho.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-009", finding.RuleId);
        Assert.Equal(RiskTier.Low, finding.Risk);
        Assert.Equal(90, finding.Confidence);
        Assert.Contains("bho.dll", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R009_DoesNotFindABrowserHelperObjectThatIsInstalled()
    {
        var findings = RuleHarness.Run(
            new BrokenBrowserHelperObjectRule(),
            "R-009-orphan-bho.reg",
            existingPaths: [@"C:\Program Files\Contoso\bho.dll"]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R010_FindsABrokenShellExtensionHandler()
    {
        var findings = RuleHarness.Run(new BrokenShellExtensionRule(), "R-010-broken-shell-extension.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-010", finding.RuleId);
        Assert.Equal(RiskTier.Moderate, finding.Risk);
        Assert.Equal(85, finding.Confidence);
        Assert.Contains("shell.dll", finding.Evidence);
    }

    [Fact]
    public void R010_LeavesTheContextMenuHandlersToR011()
    {
        // One broken handler must be reported once, not twice.
        var findings = RuleHarness.Run(new BrokenShellExtensionRule(), "R-010-broken-shell-extension.reg");

        Assert.DoesNotContain(findings, finding => finding.Evidence.Contains("menu.dll", StringComparison.Ordinal));
    }

    [Fact]
    public void R010_DoesNotFindAHandlerThatIsInstalled()
    {
        var findings = RuleHarness.Run(
            new BrokenShellExtensionRule(),
            "R-010-broken-shell-extension.reg",
            existingPaths: [@"C:\Program Files\Contoso\shell.dll", @"C:\Program Files\Contoso\menu.dll"]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R010_ReadsAHandlerThatIsNamedAfterItsOwnClass()
    {
        // A shared handler is registered under its own class ID, with a description
        // in its value rather than a class ID.
        var findings = RuleHarness.Run(
            new BrokenShellExtensionRule(),
            "R-010-handler-named-after-class.reg");

        var finding = Assert.Single(findings);
        Assert.Contains("shared.dll", finding.Evidence);
    }

    [Fact]
    public void R011_FindsABrokenContextMenuHandler()
    {
        var findings = RuleHarness.Run(new BrokenContextMenuHandlerRule(), "R-010-broken-shell-extension.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-011", finding.RuleId);
        Assert.Equal(RiskTier.Moderate, finding.Risk);
        Assert.Equal(85, finding.Confidence);
        Assert.Contains("menu.dll", finding.Evidence);
    }

    [Fact]
    public void R011_DoesNotFindAContextMenuHandlerThatIsInstalled()
    {
        var findings = RuleHarness.Run(
            new BrokenContextMenuHandlerRule(),
            "R-010-broken-shell-extension.reg",
            existingPaths: [@"C:\Program Files\Contoso\menu.dll"]);

        Assert.Empty(findings);
    }
}
