using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Core.Scanning;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The scoring stage: the confidence scorer and the risk tierer.
/// </summary>
/// <remarks>
/// <para>
/// Risk and confidence are independent axes (ADR-003). "How bad if I am wrong" is the
/// tier; "how sure am I" is the confidence. The scorer only ever lowers a
/// confidence, and the tierer only ever raises a tier — neither can argue the other
/// way.
/// </para>
/// </remarks>
public sealed class ScoringTests
{
    [Fact]
    public void AnUnverifiablePathCapsTheConfidence()
    {
        Assert.Equal(69, ConfidenceScorer.AfterProbe(90, FileProbeResult.Unverifiable));
    }

    [Fact]
    public void AMissingPathDoesNotLowerTheConfidence()
    {
        Assert.Equal(90, ConfidenceScorer.AfterProbe(90, FileProbeResult.Missing));
        Assert.Equal(90, ConfidenceScorer.AfterProbe(90, FileProbeResult.Exists));
    }

    [Fact]
    public void ARuleMayNotRaiseItsOwnConfidenceToTheCap()
    {
        // An unverifiable uninstall record is 65, not 69: nothing about it was
        // proven, and the cap only takes a confidence down.
        Assert.Equal(60, ConfidenceScorer.AfterProbe(60, FileProbeResult.Unverifiable));
    }

    [Fact]
    public void TheTiererRaisesATargetUnderTheSystemHive()
    {
        var finding = Build(
            new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, @"SYSTEM\CurrentControlSet\Control\Print\Printers\Old", null, RegistryViewScope.Default),
            RiskTier.Low,
            90);

        var evaluated = new RiskTierer().Evaluate(finding);

        Assert.Equal(RiskTier.High, evaluated.Risk);
    }

    [Fact]
    public void TheTiererKeepsSpeculativeEvidenceOutOfTheSafeTier()
    {
        var finding = Build(
            new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", null, RegistryViewScope.Default),
            RiskTier.Safe,
            60);

        var evaluated = new RiskTierer().Evaluate(finding);

        Assert.Equal(RiskTier.Low, evaluated.Risk);
    }

    [Fact]
    public void TheTiererNeverLowersATier()
    {
        var finding = Build(
            new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", null, RegistryViewScope.Default),
            RiskTier.Moderate,
            40);

        var evaluated = new RiskTierer().Evaluate(finding);

        Assert.Equal(RiskTier.Moderate, evaluated.Risk);
    }

    [Fact]
    public void TheScannerAppliesTheTiererToEveryFinding()
    {
        var rule = new StubRule(
            new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", null, RegistryViewScope.Default),
            RiskTier.Safe,
            60);

        var scanner = new RegistryScanner(new FakeRegistryReader(), new FakeFileSystemProbe(), new ProtectedPathGuard());
        var result = scanner.Scan([rule]);

        var finding = Assert.Single(result.Findings);
        Assert.Equal(RiskTier.Low, finding.Risk);
    }

    private static Finding Build(RegistryLocation location, RiskTier risk, int confidence) =>
        new(
            "F-0001",
            "R-TEST",
            location,
            "summary",
            "explanation",
            "evidence",
            risk,
            confidence,
            FindingCategory.Clutter);

    /// <summary>
    /// A rule that returns one finding, so that the scoring stage can be tested
    /// without a real detection.
    /// </summary>
    private sealed class StubRule : IRegistryRule
    {
        private readonly RegistryLocation _location;
        private readonly RiskTier _risk;
        private readonly int _confidence;

        public StubRule(RegistryLocation location, RiskTier risk, int confidence)
        {
            _location = location;
            _risk = risk;
            _confidence = confidence;
        }

        public string Id => "R-TEST";

        public string Name => "Test rule";

        public string Description => "Returns one finding.";

        public FindingCategory Category => FindingCategory.Clutter;

        public RiskTier InherentRisk => RiskTier.Safe;

        public int ConfidenceBaseline => 90;

        public IEnumerable<Finding> Scan(ScanContext context)
        {
            yield return new Finding(
                Id,
                Id,
                _location,
                "summary",
                "explanation",
                "evidence",
                _risk,
                _confidence,
                Category);
        }
    }
}
