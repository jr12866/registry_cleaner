using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Rules.Catalog;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-014 and R-015 — the Windows Installer's product and component records.
/// </summary>
/// <remarks>
/// Both rules live in the installer database, and both refuse to report anything they
/// cannot state a concrete fact about: a product record whose cached package is gone
/// and which registers itself nowhere, and a component record whose product is gone
/// and which no feature names.
/// </remarks>
public class InstallerRuleTests
{
    /// <summary>The product record fixture.</summary>
    private const string ProductFixture = "R-014-orphaned-installer-product-record.reg";

    /// <summary>The component record fixture.</summary>
    private const string ComponentFixture = "R-015-orphaned-installer-component.reg";

    /// <summary>The component record fixture whose key name carries a revision suffix.</summary>
    private const string RevisionFixture = "R-015-installer-component-revision.reg";

    /// <summary>The component record fixture whose key name carries the whole product code.</summary>
    private const string FullCodeFixture = "R-015-installer-component-full-code.reg";

    /// <summary>The product whose cached package is gone and which registers nowhere.</summary>
    private const string OrphanProduct = "99E80CA9B0328E74791254777B1F42AE";

    /// <summary>The product whose cached package is still on disk.</summary>
    private const string CachedProduct = "55E3C1B7D4A8E2F4C9B3D2E6A5F0C188";

    /// <summary>The product that registers itself in the uninstall tree.</summary>
    private const string RegisteredProduct = "71F9E2D4A3B685C4E8D1A7C0B9F2E346";

    /// <summary>The package of the product whose package is still on disk.</summary>
    private const string CachedPackage = @"C:\Windows\Installer\contoso-cached.msi";

    /// <summary>The component whose product is registered nowhere.</summary>
    private const string OrphanComponent = "99E80CA9B0328E74D4C3B2A1F6E5B8A4";

    /// <summary>The component whose product is still registered in the class store.</summary>
    private const string RegisteredComponent = "55E3C1B7D4A8E2F4E5D4C3B2A7F6C9B4";

    /// <summary>The component whose product is still installed.</summary>
    private const string InstalledComponent = "71F9E2D4A3B685C4F6E5D4C3B8A7D0C4";

    /// <summary>The component a remaining feature still names.</summary>
    private const string ReferencedComponent = "B8A7F6E5D0C9F1E4A7F6E5D4C9B8E1D4";

    /// <summary>The component whose product is registered for the current user.</summary>
    private const string PerUserComponent = "C0B9A8F6E2D103F4C1D0E9F7F3E21504";

    [Fact]
    public void R014_FindsAProductRecordWhoseCachedPackageIsGone()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), ProductFixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.KeyPath.EndsWith($@"\Products\{OrphanProduct}", StringComparison.Ordinal));

        Assert.Equal("R-014", finding.RuleId);
        Assert.Equal(RiskTier.Moderate, finding.Risk);
        Assert.Equal(85, finding.Confidence);
        Assert.Equal(FindingCategory.InstallerDatabase, finding.Category);
    }

    [Fact]
    public void R014_NamesTheProductCodeAndTheMissingPackageAsEvidence()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), ProductFixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.KeyPath.EndsWith($@"\Products\{OrphanProduct}", StringComparison.Ordinal));

        Assert.Contains(
            "9AC08E99-230B-47E8-9721-4577B7F124EA",
            finding.Evidence,
            StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"contoso-orphan.msi", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R014_DoesNotFindAProductWhosePackageIsStillThere()
    {
        var findings = RuleHarness.Run(
            new OrphanedInstallerProductRule(),
            ProductFixture,
            existingPaths: [CachedPackage]);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith($@"\Products\{CachedProduct}", StringComparison.Ordinal));
    }

    [Fact]
    public void R014_DoesNotFindAProductThatRegistersItself()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), ProductFixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith($@"\Products\{RegisteredProduct}", StringComparison.Ordinal));
    }

    [Fact]
    public void R015_FindsAComponentRecordWhoseProductIsGone()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerComponentRule(), ComponentFixture);

        var finding = Assert.Single(findings);

        Assert.Equal("R-015", finding.RuleId);
        Assert.Equal(RiskTier.High, finding.Risk);
        Assert.Equal(70, finding.Confidence);
        Assert.Equal(FindingCategory.InstallerDatabase, finding.Category);
        Assert.Equal(
            $@"Installer\Components\{OrphanComponent}",
            finding.Location.KeyPath);
    }

    [Fact]
    public void R015_NamesTheComponentAndTheProductCodeAsEvidence()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerComponentRule(), ComponentFixture);

        var finding = Assert.Single(findings);

        Assert.Contains(OrphanComponent, finding.Evidence);
        Assert.Contains("9AC08E99-230B-", finding.Evidence);
        Assert.Contains("D4C3B2A1F6E5B8A4", finding.Evidence);
        Assert.Contains("No product record", finding.Evidence);
        Assert.Contains("no feature", finding.Evidence);
    }

    [Fact]
    public void R015_DoesNotFindAComponentWhoseProductIsStillRegistered()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerComponentRule(), ComponentFixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith($@"\Components\{RegisteredComponent}", StringComparison.Ordinal));
    }

    [Fact]
    public void R015_DoesNotFindAComponentWhoseProductIsStillInstalled()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerComponentRule(), ComponentFixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith($@"\Components\{InstalledComponent}", StringComparison.Ordinal));
    }

    [Fact]
    public void R015_DoesNotFindAComponentThatAFeatureNames()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerComponentRule(), ComponentFixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith($@"\Components\{ReferencedComponent}", StringComparison.Ordinal));
    }

    [Fact]
    public void R015_DoesNotFindAComponentWhoseProductIsRegisteredForTheUser()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerComponentRule(), ComponentFixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith($@"\Components\{PerUserComponent}", StringComparison.Ordinal));
    }

    [Fact]
    public void R015_DoesNotFindAKeyThatIsNotAComponentCode()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerComponentRule(), ComponentFixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith(@"\Components\NotAComponentCode", StringComparison.Ordinal));
    }

    [Fact]
    public void R015_FindsAComponentRecordWithARevisionSuffix()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerComponentRule(), RevisionFixture);

        var finding = Assert.Single(findings);

        Assert.Equal("R-015", finding.RuleId);
        Assert.Equal(70, finding.Confidence);
        Assert.Contains("D4C3B2A1F6E5B8A4", finding.Evidence);
    }

    [Fact]
    public void R015_FindsAComponentRecordWhoseKeyNameCarriesTheWholeProductCode()
    {
        // The longer shape: the whole packed product code, then the whole packed
        // component code. The product code can then be named in full.
        var findings = RuleHarness.Run(new OrphanedInstallerComponentRule(), FullCodeFixture);

        var finding = Assert.Single(findings);

        Assert.Equal("R-015", finding.RuleId);
        Assert.Equal(70, finding.Confidence);
        Assert.Contains("{9AC08E99-230B-47E8-9721-4577B7F124EA}", finding.Evidence);
        Assert.Contains("D4C3B2A1F6E5B8A4C9D0E1F2A3B4C5D6", finding.Evidence);
    }

    [Fact]
    public void R015_LowersConfidenceWhenATreeCannotBeRead()
    {
        // A registry that holds the component record and none of the trees the rule
        // cross-checks against: the record is still reported, but with less confidence,
        // because the cross-check could not be completed.
        var reader = new FakeRegistryReader();
        reader.AddString(
            RegistryHive.HKEY_CLASSES_ROOT,
            $@"Installer\Components\{OrphanComponent}",
            "ProductCode",
            "{9AC08E99-230B-47E8-9721-4577B7F124EA}");

        var findings = RuleHarness.Run(new OrphanedInstallerComponentRule(), reader);

        var finding = Assert.Single(findings);

        Assert.Equal(60, finding.Confidence);
        Assert.Contains("could not be read", finding.Evidence);
    }
}
