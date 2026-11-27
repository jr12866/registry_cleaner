using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The plan file — the hand-off between reviewing a finding and removing it.
/// </summary>
/// <remarks>
/// The plan records the state of each target at the moment it was reviewed, so that
/// the apply step can tell whether anything changed in between. That makes the
/// recorded state part of the safety model, not a convenience.
/// </remarks>
public sealed class PlanBuilderTests
{
    [Fact]
    public void ThePlanRecordsTheSelectedTargets()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(
            RegistryHive.HKEY_LOCAL_MACHINE,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Contoso",
            "DisplayName",
            "Contoso Widget Suite");

        var finding = new Finding(
            "F-0001",
            "R-001",
            new RegistryLocation(
                RegistryHive.HKEY_LOCAL_MACHINE,
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Contoso",
                null,
                RegistryViewScope.Registry64),
            "'Contoso Widget Suite' is still listed in Apps & Features",
            "The program is gone.",
            "InstallLocation does not exist.",
            RiskTier.Low,
            95,
            FindingCategory.StaleApplicationRegistration);

        var plan = new PlanBuilder(reader).Build([finding], DateTimeOffset.UtcNow);

        var entry = Assert.Single(plan.Entries);
        Assert.Equal("F-0001", entry.Id);
        Assert.Equal("R-001", entry.RuleId);
        Assert.Equal(RiskTier.Low, entry.Risk);
        Assert.Equal(FindingKind.Key, entry.Kind);
        Assert.Null(entry.ValueName);
        Assert.Equal(PlanDocument.CurrentSchemaVersion, plan.SchemaVersion);
    }

    [Fact]
    public void ThePlanCapturesTheCurrentStateOfTheTarget()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", "Path", @"C:\Contoso");

        var finding = new Finding(
            "F-0002",
            "R-004",
            new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", null, RegistryViewScope.Default),
            "A broken App Paths entry",
            "The program is gone.",
            "The path does not exist.",
            RiskTier.Low,
            95,
            FindingCategory.StaleApplicationRegistration);

        var plan = new PlanBuilder(reader).Build([finding], DateTimeOffset.UtcNow);

        var value = Assert.Single(Assert.Single(plan.Entries).CurrentValues);
        Assert.Equal("Path", value.Name);
        Assert.Equal(RegistryValueKind.String, value.Kind);
        Assert.NotNull(value.Sha256);
    }

    [Fact]
    public void ThePlanNeverRecordsTheContentsOfACredential()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", "Password", "hunter2");
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", "Path", @"C:\Contoso");

        var finding = new Finding(
            "F-0003",
            "R-004",
            new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", null, RegistryViewScope.Default),
            "A broken App Paths entry",
            "The program is gone.",
            "The path does not exist.",
            RiskTier.Low,
            95,
            FindingCategory.StaleApplicationRegistration);

        var plan = new PlanBuilder(reader).Build([finding], DateTimeOffset.UtcNow);

        var values = Assert.Single(plan.Entries).CurrentValues;

        var password = values.Single(value => value.Name == "Password");
        Assert.Null(password.Sha256);

        var path = values.Single(value => value.Name == "Path");
        Assert.NotNull(path.Sha256);

        // The secret itself never reaches the file.
        Assert.DoesNotContain("hunter2", PlanWriter.ToJson(plan), StringComparison.Ordinal);
    }

    [Fact]
    public void AValueTargetIsRecordedAsAValue()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", "Path", @"C:\Contoso");

        var finding = new Finding(
            "F-0004",
            "R-013",
            new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", "Path", RegistryViewScope.Default),
            "A stale approval record",
            "The entry is gone.",
            "The path does not exist.",
            RiskTier.Low,
            90,
            FindingCategory.Startup);

        var plan = new PlanBuilder(reader).Build([finding], DateTimeOffset.UtcNow);

        var entry = Assert.Single(plan.Entries);
        Assert.Equal(FindingKind.Value, entry.Kind);
        Assert.Equal("Path", entry.ValueName);
    }
}
