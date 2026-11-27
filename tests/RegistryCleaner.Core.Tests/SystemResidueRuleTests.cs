using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Rules.Catalog;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-016, R-017 and R-018 — fonts, printers and ODBC data sources.
/// </summary>
public class SystemResidueRuleTests
{
    private const string ContosoFont = @"C:\Program Files\Contoso\Fonts\contoso.ttf";
    private const string ContosoSerifFont = @"C:\Program Files\Contoso\Fonts\contoso-serif.ttf";
    private const string ContosoDriverDll =
        @"C:\Windows\System32\DriverStore\FileRepository\contoso.inf_amd64\contoso.dll";
    private const string ContosoOdbcDll = @"C:\Program Files\Contoso\odbc.dll";

    [Fact]
    public void R016_FindsAThirdPartyFontThatIsGone()
    {
        var findings = RuleHarness.Run(new StaleFontRegistrationRule(), "R-016-fonts-stale.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-016", finding.RuleId);
        Assert.Equal(RiskTier.Moderate, finding.Risk);
        Assert.Equal(80, finding.Confidence);
        Assert.Equal(FindingKind.Value, finding.Kind);
        Assert.Equal("Contoso Sans (TrueType)", finding.Location.ValueName);
        Assert.Contains(ContosoFont, finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R016_DoesNotFindAFontInTheWindowsFontDirectory()
    {
        // The font directory belongs to Windows (docs/SAFETY.md §4.3). A font file
        // in it is never reported, whatever the probe says — and here the probe
        // would say that the file is missing.
        var findings = RuleHarness.Run(new StaleFontRegistrationRule(), "R-016-fonts-inbox.reg");

        Assert.Empty(findings);
    }

    [Fact]
    public void R016_FindsAFontInThe32BitView()
    {
        var findings = RuleHarness.Run(new StaleFontRegistrationRule(), "R-016-fonts-32bit.reg");

        var finding = Assert.Single(findings);
        Assert.Equal(80, finding.Confidence);
        Assert.Contains(ContosoSerifFont, finding.Evidence);
    }

    [Fact]
    public void R016_CapsConfidenceWhenTheFontFileCannotBeVerified()
    {
        var findings = RuleHarness.Run(
            new StaleFontRegistrationRule(),
            "R-016-fonts-stale.reg",
            existingPaths: null,
            unverifiablePaths: [ContosoFont]);

        var finding = Assert.Single(findings);
        Assert.Equal(69, finding.Confidence);
        Assert.Contains("could not be verified", finding.Evidence);
        Assert.DoesNotContain("does not exist", finding.Evidence);
    }

    [Fact]
    public void R016_DoesNotFindAFontThatIsStillInstalled()
    {
        var findings = RuleHarness.Run(
            new StaleFontRegistrationRule(),
            "R-016-fonts-stale.reg",
            [ContosoFont]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R017_FindsAPrinterWhoseDriverFileIsGone()
    {
        var findings = RuleHarness.Run(
            new StalePrinterRegistrationRule(),
            "R-017-printer-stale-driver.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-017", finding.RuleId);
        Assert.Equal(RiskTier.High, finding.Risk);
        Assert.Equal(85, finding.Confidence);
        Assert.Equal(FindingKind.Key, finding.Kind);
        Assert.Contains(
            @"SYSTEM\CurrentControlSet\Control\Print\Printers\Contoso Laser 4000",
            finding.Location.KeyPath);
        Assert.Contains(ContosoDriverDll, finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R017_FindsAPrinterWhoseDriverRegistrationIsAbsent()
    {
        var findings = RuleHarness.Run(
            new StalePrinterRegistrationRule(),
            "R-017-printer-driver-absent.reg");

        var finding = Assert.Single(findings);
        Assert.Equal(85, finding.Confidence);
        Assert.Contains("no driver registration exists", finding.Evidence);
    }

    [Fact]
    public void R017_DoesNotFindAPrinterThatStillWorks()
    {
        var findings = RuleHarness.Run(
            new StalePrinterRegistrationRule(),
            "R-017-printer-live.reg",
            [ContosoDriverDll]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R017_DoesNotFindAPrinterWhoseDriverIsRegisteredWithTheSpooler()
    {
        // The spooler keeps its driver registrations under the print
        // environments, one key per driver model version. A driver that is
        // registered there is installed.
        var findings = RuleHarness.Run(
            new StalePrinterRegistrationRule(),
            "R-017-printer-driver-in-environment.reg");

        Assert.Empty(findings);
    }

    [Fact]
    public void R017_CapsConfidenceWhenTheDriverFileCannotBeVerified()
    {
        var findings = RuleHarness.Run(
            new StalePrinterRegistrationRule(),
            "R-017-printer-stale-driver.reg",
            existingPaths: null,
            unverifiablePaths: [ContosoDriverDll]);

        var finding = Assert.Single(findings);
        Assert.Equal(69, finding.Confidence);
        Assert.Contains("could not be verified", finding.Evidence);
        Assert.DoesNotContain("does not exist", finding.Evidence);
    }

    [Fact]
    public void R017_FindsAPrinterWhosePortIsGone()
    {
        // The port is the weak signal, so the finding is reported with less
        // confidence than a missing driver.
        var findings = RuleHarness.Run(
            new StalePrinterRegistrationRule(),
            "R-017-printer-missing-port.reg",
            [ContosoDriverDll]);

        var finding = Assert.Single(findings);
        Assert.Equal(70, finding.Confidence);
        Assert.Contains("EP27A4C0:CONTOSO", finding.Evidence);
    }

    [Fact]
    public void R017_ReportsAMonitorWhoseDriverFileIsGone()
    {
        // A monitor that names its driver by bare file name is left alone: the
        // driver store resolves it, so there is nothing on disk that can be
        // missing.
        var findings = RuleHarness.Run(new StalePrinterRegistrationRule(), "R-017-monitors.reg");

        var finding = Assert.Single(findings);
        Assert.Contains(@"Print\Monitors\Contoso Monitor", finding.Location.KeyPath);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R018_FindsADsnWhoseDriverIsNotRegistered()
    {
        var findings = RuleHarness.Run(new StaleOdbcDsnRule(), "R-018-dsn-stale.reg");

        var finding = Assert.Single(findings);
        Assert.Equal("R-018", finding.RuleId);
        Assert.Equal(RiskTier.Moderate, finding.Risk);
        Assert.Equal(85, finding.Confidence);
        Assert.Equal(FindingKind.Key, finding.Kind);
        Assert.Contains("Contoso Warehouse", finding.Location.KeyPath);
        Assert.Contains("Contoso ODBC Driver", finding.Evidence);
        Assert.Contains("not registered", finding.Evidence);
    }

    [Fact]
    public void R018_DoesNotFindADsnWhoseDriverIsRegistered()
    {
        var findings = RuleHarness.Run(
            new StaleOdbcDsnRule(),
            "R-018-dsn-live.reg",
            [ContosoOdbcDll]);

        Assert.Empty(findings);
    }

    [Fact]
    public void R018_FindsADsnWhoseDriverFileIsGone()
    {
        // The driver is registered, but the file that implements it is not there.
        // One supporting signal is missing, so the confidence is lowered.
        var findings = RuleHarness.Run(new StaleOdbcDsnRule(), "R-018-dsn-live.reg");

        var finding = Assert.Single(findings);
        Assert.Equal(75, finding.Confidence);
        Assert.Contains(ContosoOdbcDll, finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R018_DoesNotFindADsnWithoutADriverValue()
    {
        // No driver, no evidence, no finding.
        var findings = RuleHarness.Run(new StaleOdbcDsnRule(), "R-018-dsn-no-driver.reg");

        Assert.Empty(findings);
    }

    [Fact]
    public void R018_FindsA32BitDsnWhoseDriverIsOnlyRegisteredInThe64BitView()
    {
        var findings = RuleHarness.Run(new StaleOdbcDsnRule(), "R-018-dsn-32bit.reg");

        var finding = Assert.Single(findings);
        Assert.Equal(85, finding.Confidence);
        Assert.Contains("Contoso Legacy ODBC Driver", finding.Evidence);
    }

    [Fact]
    public void R018_DoesNotFindAUserDsnWhoseDriverIsRegistered()
    {
        var findings = RuleHarness.Run(
            new StaleOdbcDsnRule(),
            "R-018-dsn-user.reg",
            [ContosoOdbcDll]);

        Assert.Empty(findings);
    }
}
