using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Reporting;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The HTML report — what a user opens when they want to read the findings properly.
/// </summary>
/// <remarks>
/// The report has to survive the values it carries: registry paths contain
/// ampersands and angle brackets often enough that escaping is not optional, and a
/// report that renders as broken markup is worse than no report at all.
/// </remarks>
public sealed class HtmlReportWriterTests
{
    [Fact]
    public void TheReportContainsEveryFinding()
    {
        var result = BuildResult(
            new Finding(
                "F-0001",
                "R-001",
                new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", null, RegistryViewScope.Registry64),
                "'Contoso Widget Suite' is still listed in Apps & Features",
                "The program is gone but the record is not.",
                "InstallLocation 'C:\\Program Files\\Contoso\\' does not exist.",
                RiskTier.Low,
                95,
                FindingCategory.StaleApplicationRegistration));

        var html = HtmlReportWriter.ToHtml(result);

        Assert.Contains("Contoso Widget Suite", html, StringComparison.Ordinal);
        Assert.Contains("R-001", html, StringComparison.Ordinal);
        Assert.Contains("InstallLocation", html, StringComparison.Ordinal);
        Assert.Contains("S2 — Low", html, StringComparison.Ordinal);
    }

    [Fact]
    public void MarkupInAValueIsEscapedRatherThanRendered()
    {
        var result = BuildResult(
            new Finding(
                "F-0001",
                "R-001",
                new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, "Software\\Contoso", null, RegistryViewScope.Default),
                "A summary with <script>alert('x')</script> in it",
                "An explanation & a claim",
                "Evidence with <b>markup</b> & an ampersand",
                RiskTier.Safe,
                95,
                FindingCategory.ShellHistory));

        var html = HtmlReportWriter.ToHtml(result);

        Assert.DoesNotContain("<script>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<b>markup</b>", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        Assert.Contains("&amp;", html, StringComparison.Ordinal);
    }

    [Fact]
    public void TheReportCountsTheFindingsInEachTier()
    {
        var result = BuildResult(
            new Finding(
                "F-0001",
                "R-019",
                new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths", null, RegistryViewScope.Default),
                "A recent folder is gone",
                "Shell history.",
                "The path does not exist.",
                RiskTier.Safe,
                95,
                FindingCategory.ShellHistory));

        var html = HtmlReportWriter.ToHtml(result);

        // One finding in the safe tier, and none in the others.
        Assert.Contains("<span class=\"tier-count\">1</span>", html, StringComparison.Ordinal);
        Assert.Contains("<span class=\"tier-count\">0</span>", html, StringComparison.Ordinal);
    }

    [Fact]
    public void TheReportSaysThatNothingWasChanged()
    {
        var html = HtmlReportWriter.ToHtml(BuildResult());

        Assert.Contains("did not write to either", html, StringComparison.Ordinal);
        Assert.Contains("No findings", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// Builds a scan result around the given findings.
    /// </summary>
    private static ScanResult BuildResult(params Finding[] findings) =>
        new(
            findings,
            new DateTimeOffset(2026, 11, 26, 9, 30, 0, TimeSpan.Zero),
            TimeSpan.FromSeconds(1.5),
            rulesRun: 23,
            registryViewsScanned: 4,
            referencesIndexed: 6416);
}
