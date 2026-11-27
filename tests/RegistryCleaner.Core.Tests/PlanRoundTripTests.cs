using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The plan file, read back after it is written.
/// </summary>
/// <remarks>
/// <para>
/// A plan is written by one command and read by the next, so the two halves have to
/// agree. This is the test that says they do: write a plan, read it back, and check
/// that nothing was lost or renamed on the way.
/// </para>
/// <para>
/// The round trip matters more than it looks. The plan names its enums — the hive,
/// the view, the risk tier — rather than numbering them, so that a person reading
/// the file sees <c>HKEY_LOCAL_MACHINE</c> and not <c>0</c>. A reader that expected
/// numbers would fail on every plan the tool has ever written.
/// </para>
/// </remarks>
public sealed class PlanRoundTripTests
{
    [Fact]
    public void APlanReadsBackAsItWasWritten()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "DisplayName", "Contoso Widget Suite");
        reader.AddValue(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "InstallDate", RegistryValueKind.DWord, 20260101);

        var finding = new Finding(
            "F-0001",
            "R-001",
            new RegistryLocation(
                RegistryHive.HKEY_LOCAL_MACHINE,
                @"SOFTWARE\Contoso",
                null,
                RegistryViewScope.Registry64),
            "'Contoso Widget Suite' is still listed in Apps & Features",
            "The program is gone.",
            "InstallLocation does not exist.",
            RiskTier.Moderate,
            88,
            FindingCategory.StaleApplicationRegistration);

        var original = new PlanBuilder(reader).Build([finding], DateTimeOffset.UtcNow);

        var read = PlanReader.FromJson(PlanWriter.ToJson(original));

        Assert.Equal(original.SchemaVersion, read.SchemaVersion);
        Assert.Equal(original.CreatedUtc, read.CreatedUtc);
        Assert.Equal(original.ScanStartedAt, read.ScanStartedAt);
        Assert.Equal(original.Machine, read.Machine);
        Assert.Equal(original.User, read.User);

        var entry = Assert.Single(read.Entries);
        var source = Assert.Single(original.Entries);

        Assert.Equal(source.Id, entry.Id);
        Assert.Equal(source.RuleId, entry.RuleId);
        Assert.Equal(source.Hive, entry.Hive);
        Assert.Equal(source.KeyPath, entry.KeyPath);
        Assert.Equal(source.ValueName, entry.ValueName);
        Assert.Equal(source.View, entry.View);
        Assert.Equal(source.Kind, entry.Kind);
        Assert.Equal(source.Risk, entry.Risk);
        Assert.Equal(source.Confidence, entry.Confidence);
        Assert.Equal(source.Summary, entry.Summary);
        Assert.Equal(source.Evidence, entry.Evidence);
        Assert.Equal(source.EstimatedBytes, entry.EstimatedBytes);

        Assert.Equal(2, entry.CurrentValues.Count);

        var name = entry.CurrentValues.Single(value => value.Name == "DisplayName");
        Assert.Equal(RegistryValueKind.String, name.Kind);
        Assert.NotNull(name.Sha256);

        var date = entry.CurrentValues.Single(value => value.Name == "InstallDate");
        Assert.Equal(RegistryValueKind.DWord, date.Kind);
    }

    [Fact]
    public void AValueTargetKeepsItsValueNameAcrossTheRoundTrip()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", "Path", @"C:\Contoso");

        var finding = new Finding(
            "F-0002",
            "R-013",
            new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", "Path", RegistryViewScope.Default),
            "A stale approval record",
            "The entry is gone.",
            "The path does not exist.",
            RiskTier.Critical,
            100,
            FindingCategory.Startup);

        var original = new PlanBuilder(reader).Build([finding], DateTimeOffset.UtcNow);

        var entry = Assert.Single(PlanReader.FromJson(PlanWriter.ToJson(original)).Entries);

        Assert.Equal(FindingKind.Value, entry.Kind);
        Assert.Equal("Path", entry.ValueName);
        Assert.Equal(RiskTier.Critical, entry.Risk);
    }

    [Fact]
    public void APlanThatIsNotJsonIsRefusedWithAClearMessage()
    {
        var error = Assert.Throws<FormatException>(() => PlanReader.FromJson("{ this is not a plan"));

        Assert.Contains("could not be read", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void APlanFileIsWrittenAndReadBackFromDisk()
    {
        var reader = new FakeRegistryReader();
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

        var original = new PlanBuilder(reader).Build([finding], DateTimeOffset.UtcNow);

        var directory = Path.Combine(Path.GetTempPath(), "registry-cleaner-tests", Guid.NewGuid().ToString("N"));
        var path = Path.Combine(directory, "plan.json");

        try
        {
            PlanWriter.Write(original, path);

            Assert.True(File.Exists(path));
            Assert.Equal(original.Entries.Count, PlanReader.Read(path).Entries.Count);
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }
}
