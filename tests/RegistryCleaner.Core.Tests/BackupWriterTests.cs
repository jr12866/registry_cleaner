using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The backup writer — the thing that has to be right before anything is removed.
/// </summary>
/// <remarks>
/// A backup that is quietly wrong is worse than no backup, because it is believed.
/// These tests check that the writer captures what it says it captures, that it
/// refuses to keep a backup that does not verify, and that it notices when a target
/// has changed since the plan was written.
/// </remarks>
public sealed class BackupWriterTests : IDisposable
{
    private readonly string _directory = Path.Combine(
        Path.GetTempPath(),
        "registry-cleaner-tests",
        Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public void ABackupHoldsTheRegFileAndTheManifest()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "DisplayName", "Contoso Widget Suite");

        var result = Write(reader, KeyTarget(@"SOFTWARE\Contoso"));

        Assert.True(File.Exists(result.RegFilePath));
        Assert.True(File.Exists(result.ManifestPath));
        Assert.Equal("backup.reg", Path.GetFileName(result.RegFilePath));
        Assert.Equal("manifest.json", Path.GetFileName(result.ManifestPath));
    }

    [Fact]
    public void TheManifestRecordsTheHashOfTheRegFile()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "DisplayName", "Contoso");

        var result = Write(reader, KeyTarget(@"SOFTWARE\Contoso"));

        var expected = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(result.RegFilePath)))
            .ToLowerInvariant();

        Assert.Equal(expected, result.Manifest.BackupSha256);
        Assert.Equal(expected, result.Verification.Sha256);
    }

    [Fact]
    public void ABackupVerifiesBeforeItIsKept()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "DisplayName", "Contoso");

        var result = Write(reader, KeyTarget(@"SOFTWARE\Contoso"));

        Assert.True(result.Verification.IsValid);
        Assert.Empty(result.Verification.Problems);
    }

    [Fact]
    public void TheManifestRecordsWhereTheKeyPhysicallyLives()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso\Widget", "Name", "Contoso Widget");

        var result = Write(reader, UserTarget(@"Software\Contoso\Widget"));

        var entry = Assert.Single(result.Manifest.Entries);
        var captured = Assert.Single(entry.CapturedKeys);

        // Without this, a restore cannot tell the machine's class store from the
        // user's, and puts the key back in the wrong one.
        var store = Assert.Single(captured.Stores!);
        Assert.Equal(RegistryHive.HKEY_CURRENT_USER, store.Hive);
        Assert.Equal(@"Software\Contoso\Widget", store.KeyPath);
        Assert.Equal(RegistryViewScope.Registry64, store.View);
        Assert.Equal("Contoso Widget", Assert.Single(store.Values).String);
    }

    [Fact]
    public void AValueTargetCapturesOnlyItsOwnValue()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso\Widget", "Name", "Contoso Widget");
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso\Widget", "Other", "Something Else");

        var result = Write(reader, UserValueTarget(@"Software\Contoso\Widget", "Name"));

        var captured = Assert.Single(Assert.Single(result.Manifest.Entries).CapturedKeys);

        Assert.Equal("Name", Assert.Single(captured.Values).Name);

        // Only the value that was removed. The rest of the key's values are none of
        // the backup's business, and a restore that put them back would overwrite
        // whatever the user has written since.
        var store = Assert.Single(captured.Stores!);
        Assert.Equal("Name", Assert.Single(store.Values).Name);
    }

    [Fact]
    public void TheStoresSurviveTheRoundTripThroughJson()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso\Widget", "Name", "Contoso Widget");

        var result = Write(reader, UserTarget(@"Software\Contoso\Widget"));

        var manifest = BackupManifestSerializer.Read(result.ManifestPath);

        Assert.Equal(BackupManifest.CurrentSchemaVersion, manifest.SchemaVersion);

        var captured = Assert.Single(Assert.Single(manifest.Entries).CapturedKeys);

        var store = Assert.Single(captured.Stores!);
        Assert.Equal(RegistryHive.HKEY_CURRENT_USER, store.Hive);
        Assert.Equal(@"Software\Contoso\Widget", store.KeyPath);
        Assert.Equal("Contoso Widget", Assert.Single(store.Values).String);
    }

    [Fact]
    public void AKeyTargetIsCapturedWithItsWholeSubtree()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "DisplayName", "Contoso");
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso\Child", "Inner", "value");
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso\Child\Grandchild", "Deep", "value");

        var result = Write(reader, KeyTarget(@"SOFTWARE\Contoso"));

        var entry = Assert.Single(result.Manifest.Entries);
        Assert.Equal(BackupEntryState.Captured, entry.State);

        // The key itself, the child, and the grandchild.
        Assert.Equal(3, entry.CapturedKeys.Count);
        Assert.Contains(entry.CapturedKeys, key => key.KeyPath.EndsWith("Child", StringComparison.Ordinal));
        Assert.Contains(entry.CapturedKeys, key => key.KeyPath.EndsWith("Grandchild", StringComparison.Ordinal));

        // The .reg file holds all three.
        var regText = File.ReadAllText(result.RegFilePath, System.Text.Encoding.Unicode);
        Assert.Contains(@"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso\Child", regText, StringComparison.Ordinal);
        Assert.Contains(@"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso\Child\Grandchild", regText, StringComparison.Ordinal);
    }

    [Fact]
    public void AValueTargetIsCapturedAsThatOneValue()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", "Keep", "kept");
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso", "Remove", "removed");

        var result = Write(reader, ValueTarget(@"Software\Contoso", "Remove"));

        var entry = Assert.Single(result.Manifest.Entries);
        Assert.Equal(FindingKind.Value, entry.Kind);
        Assert.Equal(BackupEntryState.Captured, entry.State);

        var value = Assert.Single(entry.OriginalValues);
        Assert.Equal("Remove", value.Name);
        Assert.Equal("removed", value.String);

        // The sibling value is not in the backup: only the target is.
        var regText = File.ReadAllText(result.RegFilePath, System.Text.Encoding.Unicode);
        Assert.DoesNotContain("Keep", regText, StringComparison.Ordinal);
    }

    [Fact]
    public void AValueTypeIsKeptExactly()
    {
        var reader = new FakeRegistryReader();
        reader.AddValue(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "List", RegistryValueKind.MultiString, new[] { "A", "B" });
        reader.AddValue(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "Blob", RegistryValueKind.Binary, new byte[] { 0x01, 0x02 });
        reader.AddValue(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "Size", RegistryValueKind.DWord, 42u);
        reader.AddValue(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "Install", RegistryValueKind.ExpandString, @"%ProgramFiles%\Contoso");

        var result = Write(reader, KeyTarget(@"SOFTWARE\Contoso"));

        var entry = Assert.Single(result.Manifest.Entries);

        var list = entry.OriginalValues.Single(value => value.Name == "List");
        Assert.Equal(RegistryValueKind.MultiString, list.Kind);
        Assert.Equal(new[] { "A", "B" }, list.MultiString);

        var blob = entry.OriginalValues.Single(value => value.Name == "Blob");
        Assert.Equal(RegistryValueKind.Binary, blob.Kind);
        Assert.Equal(new byte[] { 0x01, 0x02 }, Convert.FromBase64String(blob.Base64!));

        var size = entry.OriginalValues.Single(value => value.Name == "Size");
        Assert.Equal(RegistryValueKind.DWord, size.Kind);
        Assert.Equal(42, size.Number);

        var install = entry.OriginalValues.Single(value => value.Name == "Install");
        Assert.Equal(RegistryValueKind.ExpandString, install.Kind);
        Assert.Equal(@"%ProgramFiles%\Contoso", install.String);
    }

    [Fact]
    public void ATargetThatHasGoneIsRecordedAsMissing()
    {
        var reader = new FakeRegistryReader();

        var result = Write(reader, KeyTarget(@"SOFTWARE\Gone"));

        var entry = Assert.Single(result.Manifest.Entries);
        Assert.Equal(BackupEntryState.Missing, entry.State);
        Assert.Empty(entry.CapturedKeys);
    }

    [Fact]
    public void ATargetThatChangedSinceThePlanWasWrittenIsMarkedChanged()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "DisplayName", "Contoso now");

        // The plan recorded a hash of the value as it was when the user reviewed it.
        var target = KeyTarget(@"SOFTWARE\Contoso");
        var changed = target with
        {
            CurrentValues =
            [
                new PlanValue(
                    "DisplayName",
                    RegistryValueKind.String,
                    10,
                    "0000000000000000000000000000000000000000000000000000000000000000"),
            ],
        };

        var result = Write(reader, changed);

        var entry = Assert.Single(result.Manifest.Entries);
        Assert.Equal(BackupEntryState.Changed, entry.State);

        // The backup still holds the value as it is *now*, so that a restore would
        // put back what is really there.
        Assert.Equal("Contoso now", entry.OriginalValues.Single().String);
    }

    [Fact]
    public void TheManifestIsReadableJson()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "DisplayName", "Contoso");

        var result = Write(reader, KeyTarget(@"SOFTWARE\Contoso"));

        var manifest = BackupManifestSerializer.Read(result.ManifestPath);

        Assert.Equal(result.Manifest.BackupId, manifest.BackupId);
        Assert.Equal(result.Manifest.BackupSha256, manifest.BackupSha256);
        Assert.Equal(result.Manifest.Entries.Count, manifest.Entries.Count);
    }

    [Fact]
    public void EveryEntryIsPreserved()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\One", "Name", "one");
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Two", "Name", "two");

        var result = Write(
            reader,
            KeyTarget(@"SOFTWARE\One"),
            KeyTarget(@"SOFTWARE\Two"));

        Assert.Equal(2, result.Manifest.Entries.Count);
    }

    /// <summary>
    /// Writes a backup into the test's temporary directory.
    /// </summary>
    private BackupResult Write(IRegistryReader reader, params PlanEntry[] entries)
    {
        var plan = new PlanDocument(
            PlanDocument.CurrentSchemaVersion,
            DateTimeOffset.UtcNow,
            Environment.MachineName,
            Environment.UserName,
            DateTimeOffset.UtcNow,
            entries);

        var writer = new BackupWriter(reader, _directory);

        return writer.Write(plan, Path.Combine(_directory, "backup"));
    }

    /// <summary>
    /// Builds a plan entry that targets a key.
    /// </summary>
    private static PlanEntry KeyTarget(string keyPath) => new(
        "F-0001",
        "R-001",
        RegistryHive.HKEY_LOCAL_MACHINE,
        keyPath,
        null,
        RegistryViewScope.Registry64,
        FindingKind.Key,
        RiskTier.Low,
        95,
        "summary",
        "evidence",
        0,
        []);

    /// <summary>
    /// Builds a plan entry that targets a key under the current user.
    /// </summary>
    private static PlanEntry UserTarget(string keyPath) => new(
        "F-0001",
        "R-001",
        RegistryHive.HKEY_CURRENT_USER,
        keyPath,
        null,
        RegistryViewScope.Registry64,
        FindingKind.Key,
        RiskTier.Low,
        95,
        "summary",
        "evidence",
        0,
        []);

    /// <summary>
    /// Builds a plan entry that targets a value under the current user.
    /// </summary>
    private static PlanEntry UserValueTarget(string keyPath, string valueName) => new(
        "F-0001",
        "R-001",
        RegistryHive.HKEY_CURRENT_USER,
        keyPath,
        valueName,
        RegistryViewScope.Registry64,
        FindingKind.Value,
        RiskTier.Low,
        95,
        "summary",
        "evidence",
        0,
        []);

    /// <summary>
    /// Builds a plan entry that targets a value.
    /// </summary>
    private static PlanEntry ValueTarget(string keyPath, string valueName) => new(
        "F-0001",
        "R-013",
        RegistryHive.HKEY_CURRENT_USER,
        keyPath,
        valueName,
        RegistryViewScope.Default,
        FindingKind.Value,
        RiskTier.Low,
        90,
        "summary",
        "evidence",
        0,
        []);
}
