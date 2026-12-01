using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The restore service — the step that puts a machine back.
/// </summary>
/// <remarks>
/// <para>
/// A restore is trusted because of what it refuses to do. It must not put back
/// something the backup never captured, it must not put back a value it cannot
/// reproduce exactly, it must not write anything at all when it is asked to dry run,
/// and it must leave the backup where it is. Those are the rules the tests here hold
/// it to; the round trip against a real registry is proved separately.
/// </para>
/// </remarks>
public sealed class RestoreServiceTests : IDisposable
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
    public void ItRestoresAValueWithItsExactType()
    {
        var writer = new FakeRegistryWriter();

        Restore(writer, Manifest(
            Entry("F-0001",
                new CapturedKey(@"Software\Contoso\Widget",
                [
                    new BackupValue("Name", RegistryValueKind.String, String: "Contoso Widget"),
                    new BackupValue("Path", RegistryValueKind.ExpandString, String: @"%ProgramFiles%\Contoso"),
                    new BackupValue("Tags", RegistryValueKind.MultiString, MultiString: ["alpha", "beta"]),
                    new BackupValue("Blob", RegistryValueKind.Binary, Base64: Convert.ToBase64String([1, 2, 3])),
                    new BackupValue("Count", RegistryValueKind.DWord, Number: 42),
                    new BackupValue("Big", RegistryValueKind.QWord, Number: 1234567890123),
                ]))));

        var values = writer.Calls
            .Where(call => call.Operation == "SetValue")
            .ToDictionary(call => call.Location.ValueName!, call => call.Value!.Value);

        Assert.Equal(6, values.Count);

        Assert.Equal(RegistryValueKind.String, values["Name"].Kind);
        Assert.Equal("Contoso Widget", values["Name"].Data);

        // An expand-string goes back unexpanded: it was read unexpanded, and
        // expanding it now would write a different value.
        Assert.Equal(RegistryValueKind.ExpandString, values["Path"].Kind);
        Assert.Equal(@"%ProgramFiles%\Contoso", values["Path"].Data);

        Assert.Equal(RegistryValueKind.MultiString, values["Tags"].Kind);
        Assert.Equal(new[] { "alpha", "beta" }, (string[])values["Tags"].Data!);

        // Binary data is the same bytes, not a re-encoding of them.
        Assert.Equal(RegistryValueKind.Binary, values["Blob"].Kind);
        Assert.Equal(new byte[] { 1, 2, 3 }, (byte[])values["Blob"].Data!);

        Assert.Equal(RegistryValueKind.DWord, values["Count"].Kind);
        Assert.Equal(42u, values["Count"].Data);

        Assert.Equal(RegistryValueKind.QWord, values["Big"].Kind);
        Assert.Equal(1234567890123ul, values["Big"].Data);
    }

    [Fact]
    public void ItCreatesTheParentKeysBeforeTheValues()
    {
        var writer = new FakeRegistryWriter();

        Restore(writer, Manifest(
            Entry("F-0002",
                new CapturedKey(@"Software\Contoso\Widget\Deep",
                [
                    new BackupValue("Name", RegistryValueKind.String, String: "Deep"),
                ]),
                new CapturedKey(@"Software\Contoso\Widget",
                [
                    new BackupValue("Name", RegistryValueKind.String, String: "Widget"),
                ]))));

        var operations = writer.Calls.Select(call => call.Operation).ToArray();

        // A key is made before the values that go into it, and the shallow key is
        // made before the deep one: a value cannot be written into a key that is
        // not there yet, and a child key cannot be made under a parent that is not
        // there yet.
        Assert.Equal("CreateKey", operations[0]);
        Assert.Equal("SetValue", operations[1]);
        Assert.Equal("CreateKey", operations[2]);
        Assert.Equal("SetValue", operations[3]);

        var created = writer.Calls
            .Where(call => call.Operation == "CreateKey")
            .Select(call => call.Location.KeyPath)
            .ToArray();

        Assert.Equal(@"Software\Contoso\Widget", created[0]);
        Assert.Equal(@"Software\Contoso\Widget\Deep", created[1]);
    }

    [Fact]
    public void ItSkipsAnEntryThatWasAlreadyGone()
    {
        var writer = new FakeRegistryWriter();

        var result = Restore(writer, Manifest(
            Entry("F-0003", BackupEntryState.Missing,
                new CapturedKey(@"Software\Contoso\Gone",
                [
                    new BackupValue("Name", RegistryValueKind.String, String: "Gone"),
                ]))));

        Assert.Empty(writer.Calls);

        var item = Assert.Single(result.Items);
        Assert.Equal(RestoreOutcome.Skipped, item.Outcome);
        Assert.Contains("nothing to restore", item.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ItSkipsAnEntryThatHadAlreadyChanged()
    {
        var writer = new FakeRegistryWriter();

        // The apply never removed this one: the user never saw the state it was in.
        // Putting it back would overwrite whatever the user has done since.
        var result = Restore(writer, Manifest(
            Entry("F-0004", BackupEntryState.Changed,
                new CapturedKey(@"Software\Contoso\Changed",
                [
                    new BackupValue("Name", RegistryValueKind.String, String: "Changed"),
                ]))));

        Assert.Empty(writer.Calls);

        var item = Assert.Single(result.Items);
        Assert.Equal(RestoreOutcome.Skipped, item.Outcome);
        Assert.Contains("changed", item.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ItLeavesOutAValueItCannotRestoreExactly()
    {
        var writer = new FakeRegistryWriter();

        // REG_NONE carries no data, so there is nothing to write.
        var result = Restore(writer, Manifest(
            Entry("F-0005",
                new CapturedKey(@"Software\Contoso\Widget",
                [
                    new BackupValue("Name", RegistryValueKind.String, String: "Widget"),
                    new BackupValue("Nothing", RegistryValueKind.Unknown, String: string.Empty),
                ]))));

        var written = writer.Calls.Where(call => call.Operation == "SetValue").ToArray();

        Assert.Single(written);
        Assert.Equal("Name", written[0].Location.ValueName);

        var item = Assert.Single(result.Items);
        Assert.Equal(RestoreOutcome.Partial, item.Outcome);
        Assert.Contains("cannot be restored exactly", item.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.True(result.IsPartial);
    }

    [Fact]
    public void ADryRunWritesNothing()
    {
        var writer = new FakeRegistryWriter();

        var result = Restore(writer, Manifest(
            Entry("F-0006",
                new CapturedKey(@"Software\Contoso\Widget",
                [
                    new BackupValue("Name", RegistryValueKind.String, String: "Widget"),
                ]))), dryRun: true);

        Assert.Empty(writer.Calls);

        var item = Assert.Single(result.Items);
        Assert.Equal(RestoreOutcome.WouldRestore, item.Outcome);
        Assert.Equal(1, result.WouldRestoreCount);
        Assert.True(result.IsDryRun);
    }

    [Fact]
    public void ItReportsAWriteThatFailed()
    {
        var writer = new FakeRegistryWriter
        {
            Result = RegistryWriteResult.Failed("The value 'Name' could not be written: access is denied."),
        };

        var result = Restore(writer, Manifest(
            Entry("F-0007",
                new CapturedKey(@"Software\Contoso\Widget",
                [
                    new BackupValue("Name", RegistryValueKind.String, String: "Widget"),
                ]))));

        var item = Assert.Single(result.Items);
        Assert.Equal(RestoreOutcome.Failed, item.Outcome);
        Assert.Contains("access is denied", item.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.True(result.IsPartial);
    }

    [Fact]
    public void ItJournalsEveryRestoredItem()
    {
        var journal = new RecordingJournal();

        Restore(
            new FakeRegistryWriter(),
            Manifest(
                Entry("F-0008",
                    new CapturedKey(@"Software\Contoso\Widget",
                    [
                        new BackupValue("Name", RegistryValueKind.String, String: "Widget"),
                    ]))),
            journal: journal);

        var entry = Assert.Single(journal.Entries);
        Assert.Equal("restore", entry.Action);
        Assert.Equal(JournalEntry.OutcomeOk, entry.Outcome);
        Assert.Equal("F-0008", entry.Id);
        Assert.Contains("Contoso", entry.Target);
    }

    [Fact]
    public void ItJournalsASkippedItemAsSkipped()
    {
        var journal = new RecordingJournal();

        Restore(
            new FakeRegistryWriter(),
            Manifest(Entry("F-0009", BackupEntryState.Missing)),
            journal: journal);

        var entry = Assert.Single(journal.Entries);
        Assert.Equal("restore", entry.Action);
        Assert.Equal(JournalEntry.OutcomeSkipped, entry.Outcome);
    }

    [Fact]
    public void ItIsIdempotent()
    {
        var manifest = Manifest(
            Entry("F-0010",
                new CapturedKey(@"Software\Contoso\Widget",
                [
                    new BackupValue("Name", RegistryValueKind.String, String: "Widget"),
                ])));

        var first = new FakeRegistryWriter();
        var second = new FakeRegistryWriter();

        var firstResult = Restore(first, manifest);
        var secondResult = Restore(second, manifest);

        // Running it twice asks for exactly the same writes, so the registry it
        // leaves behind is the same both times.
        Assert.Equal(
            first.Calls.Select(call => (call.Operation, call.Location.KeyPath, call.Location.ValueName)),
            second.Calls.Select(call => (call.Operation, call.Location.KeyPath, call.Location.ValueName)));

        Assert.Equal(firstResult.RestoredCount, secondResult.RestoredCount);
        Assert.Equal(firstResult.Items[0].Outcome, secondResult.Items[0].Outcome);
    }

    [Fact]
    public void ItLeavesTheBackupAlone()
    {
        Directory.CreateDirectory(_directory);

        var manifestPath = Path.Combine(_directory, BackupWriter.ManifestFileName);
        BackupManifestSerializer.Write(
            Manifest(Entry("F-0011",
                new CapturedKey(@"Software\Contoso\Widget",
                [
                    new BackupValue("Name", RegistryValueKind.String, String: "Widget"),
                ]))),
            manifestPath);

        Restore(new FakeRegistryWriter(), Manifest(Entry("F-0012")));

        // The backup is the archive. The user removes it by hand, when they are sure.
        Assert.True(Directory.Exists(_directory));
        Assert.True(File.Exists(manifestPath));
    }

    [Fact]
    public void ItRestoresFromABackupOnDisk()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso\Widget", "Name", "Contoso Widget");

        var directory = WriteBackup(reader);

        var writer = new FakeRegistryWriter();
        var result = new RestoreService(writer, new RecordingJournal()).RestoreFrom(directory);

        Assert.Equal(1, result.RestoredCount);
        Assert.False(result.IsPartial);

        Assert.Contains(writer.Calls, call => call.Operation == "CreateKey");
        Assert.Contains(writer.Calls, call => call.Operation == "SetValue");
    }

    [Fact]
    public void ItRefusesABackupWithNoManifest()
    {
        Directory.CreateDirectory(_directory);

        var writer = new FakeRegistryWriter();

        var failure = Assert.Throws<RestoreBackupException>(() =>
            new RestoreService(writer, new RecordingJournal()).RestoreFrom(_directory));

        Assert.Equal(RestoreBackupFailure.NotFound, failure.Failure);
        Assert.Empty(writer.Calls);
    }

    [Fact]
    public void ItRefusesAManifestItCannotRead()
    {
        Directory.CreateDirectory(_directory);
        File.WriteAllText(Path.Combine(_directory, BackupWriter.ManifestFileName), "this is not a manifest");

        var writer = new FakeRegistryWriter();

        var failure = Assert.Throws<RestoreBackupException>(() =>
            new RestoreService(writer, new RecordingJournal()).RestoreFrom(_directory));

        Assert.Equal(RestoreBackupFailure.Unreadable, failure.Failure);
        Assert.Empty(writer.Calls);
    }

    [Fact]
    public void ItRefusesAManifestInAnotherFormat()
    {
        Directory.CreateDirectory(_directory);

        BackupManifestSerializer.Write(
            new BackupManifest(
                BackupManifest.CurrentSchemaVersion + 1,
                "20261126-205314-6797",
                DateTimeOffset.UtcNow,
                "DESKTOP-ABC",
                "CORP\\joe",
                null,
                "f5d98cf0d8923564caa4dbd52d2625062867e04872f67773cd273eb0105fc5a6",
                []),
            Path.Combine(_directory, BackupWriter.ManifestFileName));

        var writer = new FakeRegistryWriter();

        var failure = Assert.Throws<RestoreBackupException>(() =>
            new RestoreService(writer, new RecordingJournal()).RestoreFrom(_directory));

        Assert.Equal(RestoreBackupFailure.WrongSchema, failure.Failure);
        Assert.Empty(writer.Calls);
    }

    [Fact]
    public void ItRefusesABackupThatDoesNotVerify()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso\Widget", "Name", "Contoso Widget");

        var directory = WriteBackup(reader);

        // The file has been changed since the backup was written.
        File.AppendAllText(Path.Combine(directory, BackupWriter.RegFileName), "\n; tampered\r\n");

        var writer = new FakeRegistryWriter();

        var failure = Assert.Throws<RestoreBackupException>(() =>
            new RestoreService(writer, new RecordingJournal()).RestoreFrom(directory));

        Assert.Equal(RestoreBackupFailure.DoesNotVerify, failure.Failure);
        Assert.NotEmpty(failure.Problems);

        // A backup that does not verify costs nothing but a refusal: not one value
        // was written.
        Assert.Empty(writer.Calls);
    }

    /// <summary>
    /// Writes a real backup into the test's temporary directory.
    /// </summary>
    private string WriteBackup(IRegistryReader reader)
    {
        var plan = new PlanDocument(
            PlanDocument.CurrentSchemaVersion,
            DateTimeOffset.UtcNow,
            Environment.MachineName,
            Environment.UserName,
            DateTimeOffset.UtcNow,
            [
                new PlanEntry(
                    "F-0001",
                    "R-001",
                    RegistryHive.HKEY_CURRENT_USER,
                    @"Software\Contoso\Widget",
                    null,
                    RegistryViewScope.Registry64,
                    FindingKind.Key,
                    RiskTier.Low,
                    95,
                    "summary",
                    "evidence",
                    0,
                    []),
            ]);

        var directory = Path.Combine(_directory, "backup");

        new BackupWriter(reader, _directory).Write(plan, directory);

        return directory;
    }

    /// <summary>
    /// Runs a restore.
    /// </summary>
    private static RestoreResult Restore(
        IRegistryWriter writer,
        BackupManifest manifest,
        bool dryRun = false,
        RecordingJournal? journal = null)
    {
        var service = new RestoreService(writer, journal ?? new RecordingJournal());

        return service.Restore(manifest, dryRun);
    }

    /// <summary>
    /// A manifest holding the given entries.
    /// </summary>
    private static BackupManifest Manifest(params BackupEntry[] entries) =>
        new(
            BackupManifest.CurrentSchemaVersion,
            "20261126-205314-6797",
            DateTimeOffset.UtcNow,
            "DESKTOP-ABC",
            "CORP\\joe",
            "20261126-204109-77c2",
            "f5d98cf0d8923564caa4dbd52d2625062867e04872f67773cd273eb0105fc5a6",
            entries);

    /// <summary>
    /// A backup entry, with the keys it captured.
    /// </summary>
    private static BackupEntry Entry(string id, params CapturedKey[] keys) =>
        Entry(id, BackupEntryState.Captured, keys);

    /// <summary>
    /// A backup entry in a particular state, with the keys it captured.
    /// </summary>
    private static BackupEntry Entry(
        string id,
        BackupEntryState state,
        params CapturedKey[] keys) =>
        new(
            id,
            "R-001",
            RegistryHive.HKEY_CURRENT_USER,
            @"Software\Contoso\Widget",
            null,
            RegistryViewScope.Registry64,
            FindingKind.Key,
            RiskTier.Low,
            95,
            "The evidence.",
            [],
            [],
            keys,
            state);

    /// <summary>
    /// A journal that keeps what it was told.
    /// </summary>
    private sealed class RecordingJournal : IAuditJournal
    {
        public List<JournalEntry> Entries { get; } = [];

        public void Write(JournalEntry entry) => Entries.Add(entry);
    }
}
