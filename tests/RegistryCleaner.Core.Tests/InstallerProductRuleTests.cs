using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Rules.Catalog;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// R-014 — orphaned Windows Installer product records.
/// </summary>
/// <remarks>
/// The rule needs two things to be true before it reports a product record: the
/// product's cached package must be gone, and the product must register itself
/// nowhere. The fixture holds a product for each combination, so each condition can
/// be checked on its own.
/// </remarks>
public class InstallerProductRuleTests
{
    /// <summary>The fixture.</summary>
    private const string Fixture = "R-014-orphaned-installer-product.reg";

    /// <summary>The product whose cached package is gone and which registers nowhere.</summary>
    private const string Orphan = "11111111222233334444555555555510";

    /// <summary>The same product under the per-user SID.</summary>
    private const string PerUserOrphan = "11111111222233334444555555555560";

    /// <summary>A product whose package is gone and that has no class store record.</summary>
    private const string Unregistered = "11111111222233334444555555555570";

    /// <summary>A product whose package is on disk and which registers nowhere.</summary>
    private const string Cached = "11111111222233334444555555555590";

    /// <summary>The package of the product whose package is still there.</summary>
    private const string CachedPackage = @"C:\Windows\Installer\contoso-cached.msi";

    /// <summary>The package that cannot be reached.</summary>
    private const string UnreachablePackage = @"C:\Windows\Installer\contoso-unreachable.msi";

    [Fact]
    public void R014_FindsAProductRecordWhoseCachedPackageIsGone()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.KeyPath.EndsWith($@"\Products\{Orphan}", StringComparison.Ordinal));

        Assert.Equal("R-014", finding.RuleId);
        Assert.Equal(RiskTier.Moderate, finding.Risk);
        Assert.Equal(85, finding.Confidence);
        Assert.Equal(FindingCategory.InstallerDatabase, finding.Category);
        Assert.Contains("Contoso Widget Suite", finding.Summary);
    }

    [Fact]
    public void R014_NamesTheProductCodeAndTheMissingPackageAsEvidence()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.KeyPath.EndsWith($@"\Products\{Orphan}", StringComparison.Ordinal));

        Assert.Contains("11111111-2222-3333-4444-555555555501", finding.Evidence);
        Assert.Contains(@"contoso-orphan.msi", finding.Evidence);
        Assert.Contains("does not exist", finding.Evidence);
    }

    [Fact]
    public void R014_NamesTheClassStoreRecordInTheEvidence()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.KeyPath.EndsWith($@"\Products\{Orphan}", StringComparison.Ordinal));

        Assert.Contains($@"SOFTWARE\Classes\Installer\Products\{Orphan}", finding.Evidence);
    }

    [Fact]
    public void R014_FindsAProductRecordUnderThePerUserSid()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.KeyPath.EndsWith($@"\Products\{PerUserOrphan}", StringComparison.Ordinal));

        Assert.Equal("R-014", finding.RuleId);
        Assert.Contains("Contoso Personal Tool", finding.Summary);
    }

    [Fact]
    public void R014_FindsAProductRecordThatHasNoClassStoreRecord()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.KeyPath.EndsWith($@"\Products\{Unregistered}", StringComparison.Ordinal));

        Assert.Equal("R-014", finding.RuleId);
        Assert.DoesNotContain(@"SOFTWARE\Classes\Installer\Products", finding.Evidence);
    }

    [Fact]
    public void R014_DoesNotFindAProductThatRegistersItselfInThe64BitView()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith(@"\Products\11111111222233334444555555555520", StringComparison.Ordinal));
    }

    [Fact]
    public void R014_DoesNotFindAProductThatRegistersItselfInThe32BitView()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith(@"\Products\11111111222233334444555555555530", StringComparison.Ordinal));
    }

    [Fact]
    public void R014_DoesNotFindAProductThatRegistersItselfInThePerUserTree()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith(@"\Products\11111111222233334444555555555540", StringComparison.Ordinal));
    }

    [Fact]
    public void R014_DoesNotFindAProductRegisteredByAFeatureRecord()
    {
        // A feature of a product gets an uninstall record of its own, under the
        // product's code. That is still a registration of the product.
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith(@"\Products\22222222333344445555666666666630", StringComparison.Ordinal));
    }

    [Fact]
    public void R014_DoesNotFindAProductRegisteredByAnInstallerManagedRecord()
    {
        // A key name that is a bare GUID is not the installer's form — unless the
        // entry says it belongs to the installer.
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith(@"\Products\22222222333344445555666666666610", StringComparison.Ordinal));
    }

    [Fact]
    public void R014_FindsAProductThatOnlyABareGuidRecordMentions()
    {
        // The record exists, but nothing says it belongs to the installer, so the
        // product registers itself nowhere.
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        var finding = Assert.Single(findings, candidate =>
            candidate.Location.KeyPath.EndsWith(@"\Products\22222222333344445555666666666620", StringComparison.Ordinal));

        Assert.Equal("R-014", finding.RuleId);
        Assert.Contains("Contoso Bare Unregistered Tool", finding.Summary);
    }

    [Fact]
    public void R014_DoesNotFindAProductWhosePackageCannotBeReached()
    {
        var findings = RuleHarness.Run(
            new OrphanedInstallerProductRule(),
            Fixture,
            unverifiablePaths: [UnreachablePackage]);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith(@"\Products\11111111222233334444555555555550", StringComparison.Ordinal));
    }

    [Fact]
    public void R014_DoesNotFindAProductWhosePackageIsStillThere()
    {
        var findings = RuleHarness.Run(
            new OrphanedInstallerProductRule(),
            Fixture,
            existingPaths: [CachedPackage]);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith($@"\Products\{Cached}", StringComparison.Ordinal));
    }

    [Fact]
    public void R014_DoesNotFindAProductThatNamesNoPackage()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith(@"\Products\11111111222233334444555555555580", StringComparison.Ordinal));
    }

    [Fact]
    public void R014_DoesNotFindAKeyThatIsNotAProductCode()
    {
        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), Fixture);

        Assert.DoesNotContain(findings, finding =>
            finding.Location.KeyPath.EndsWith(@"\Products\NotAProductCode", StringComparison.Ordinal));
    }

    [Fact]
    public void R014_FindsNothingWhenTheInstallDatabaseIsAbsent()
    {
        // A registry that holds no install database at all: there is nothing to judge,
        // and the rule must not fail.
        var reader = new FakeRegistryReader();
        reader.AddKey(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Classes\Installer\Products");

        var findings = RuleHarness.Run(new OrphanedInstallerProductRule(), reader);

        Assert.Empty(findings);
    }
}
