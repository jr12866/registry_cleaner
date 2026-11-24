using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Core.Scanning;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The scanner applies the safety guard to every finding, whatever rule produced it.
/// </summary>
/// <remarks>
/// The guard is the last thing between a rule and a broken machine. It is applied in
/// the scanner rather than in each rule, so a rule has no way to opt out of it
/// (ADR-008).
/// </remarks>
public sealed class ScannerGuardTests
{
    [Fact]
    public void AProtectedFindingIsRaisedToCriticalAndMadeUnselectable()
    {
        var rule = new StubRule(
            new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, @"SAM", null, RegistryViewScope.Default),
            RiskTier.Low);

        var result = Scan(rule);

        var finding = Assert.Single(result.Findings);
        Assert.Equal(RiskTier.Critical, finding.Risk);
        Assert.False(finding.Selectable);
    }

    [Fact]
    public void AnUnprotectedFindingKeepsItsTier()
    {
        var rule = new StubRule(
            new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", null, RegistryViewScope.Default),
            RiskTier.Low);

        var result = Scan(rule);

        var finding = Assert.Single(result.Findings);
        Assert.Equal(RiskTier.Low, finding.Risk);
        Assert.True(finding.Selectable);
    }

    [Fact]
    public void FindingsAreOrderedByRiskAndThenBySize()
    {
        var rule = new StubRule(
            [
                new StubFinding(new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\A", null, RegistryViewScope.Default), RiskTier.Low, 0),
                new StubFinding(new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\B", null, RegistryViewScope.Default), RiskTier.Moderate, 10),
                new StubFinding(new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\C", null, RegistryViewScope.Default), RiskTier.Low, 100),
            ]);

        var result = Scan(rule);

        Assert.Equal(
            [RiskTier.Low, RiskTier.Low, RiskTier.Moderate],
            result.Findings.Select(finding => finding.Risk).ToArray());
    }

    [Fact]
    public void EveryFindingGetsAnIdentifier()
    {
        var rule = new StubRule(
        [
            new StubFinding(new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\A", null, RegistryViewScope.Default), RiskTier.Low, 0),
            new StubFinding(new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\B", null, RegistryViewScope.Default), RiskTier.Low, 0),
        ]);

        var result = Scan(rule);

        Assert.Equal(["F-0001", "F-0002"], result.Findings.Select(finding => finding.Id).ToArray());
    }

    private static Core.Analysis.ScanResult Scan(IRegistryRule rule)
    {
        var reader = new FakeRegistryReader();
        var scanner = new RegistryScanner(reader, new FakeFileSystemProbe(), new ProtectedPathGuard());

        return scanner.Scan([rule]);
    }

    /// <summary>
    /// A rule that returns the findings it is given, so that the scanner's own
    /// behaviour can be tested without a real detection.
    /// </summary>
    private sealed class StubRule : IRegistryRule
    {
        private readonly StubFinding[] _findings;

        public StubRule(RegistryLocation location, RiskTier risk)
            : this([new StubFinding(location, risk, 0)])
        {
        }

        public StubRule(StubFinding[] findings)
        {
            _findings = findings;
        }

        public string Id => "R-TEST";

        public string Name => "Test rule";

        public string Description => "Returns the findings it was given.";

        public FindingCategory Category => FindingCategory.Clutter;

        public RiskTier InherentRisk => RiskTier.Low;

        public int ConfidenceBaseline => 90;

        public IEnumerable<Finding> Scan(ScanContext context) =>
            _findings.Select(stub => new Finding(
                Id,
                Id,
                stub.Location,
                "summary",
                "explanation",
                "evidence",
                stub.Risk,
                90,
                Category,
                null,
                stub.EstimatedBytes));
    }

    private readonly record struct StubFinding(RegistryLocation Location, RiskTier Risk, long EstimatedBytes);
}
