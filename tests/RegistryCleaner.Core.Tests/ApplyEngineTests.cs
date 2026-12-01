using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The apply engine — the step that changes the machine.
/// </summary>
/// <remarks>
/// <para>
/// An apply is the one operation in the tool that can do damage, so the tests here
/// are mostly about what it <em>does not</em> do: it does not remove a target that
/// changed since the review, it does not remove a protected target, it does not
/// remove anything at all when the backup cannot be written, and it does not remove
/// an elevated-tier target the user did not authorize.
/// </para>
/// </remarks>
public sealed class ApplyEngineTests : IDisposable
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
    public void ItRemovesAKeyTarget()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        var result = Apply(reader, writer, Plan(reader, [KeyFinding("F-0001", @"Software\Contoso\Widget")]));

        var call = Assert.Single(writer.Calls);
        Assert.Equal("DeleteKeyTree", call.Operation);
        Assert.Equal(@"Software\Contoso\Widget", call.Location.KeyPath);
        Assert.Equal(1, result.RemovedCount);
        Assert.Equal(0, result.SkippedCount);
        Assert.False(result.IsPartial);
    }

    [Fact]
    public void ItRemovesAValueTarget()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        var result = Apply(
            reader,
            writer,
            Plan(reader, [ValueFinding("F-0002", @"Software\Contoso\Tool", "Version")]));

        var call = Assert.Single(writer.Calls);
        Assert.Equal("DeleteValue", call.Operation);
        Assert.Equal("Version", call.Location.ValueName);
        Assert.Equal(1, result.RemovedCount);
    }

    [Fact]
    public void ItSkipsATargetThatChangedSinceThePlanWasWritten()
    {
        var reader = Registry();
        var plan = Plan(reader, [KeyFinding("F-0003", @"Software\Contoso\Changed")]);

        // The value changes after the review, before the apply.
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso\Changed", "Version", "2.0");

        var writer = new FakeRegistryWriter();
        var result = Apply(reader, writer, plan);

        Assert.Empty(writer.Calls);
        var item = Assert.Single(result.Items);
        Assert.Equal(ApplyOutcome.Skipped, item.Outcome);
        Assert.Contains("changed", item.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ItSkipsATargetThatNoLongerExists()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        // The target was never there — the plan records it, the backup finds nothing.
        var result = Apply(reader, writer, Plan(reader, [KeyFinding("F-0004", @"Software\Contoso\Gone")]));

        Assert.Empty(writer.Calls);
        var item = Assert.Single(result.Items);
        Assert.Equal(ApplyOutcome.Skipped, item.Outcome);
        Assert.Contains("no longer exists", item.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ItSkipsAProtectedTarget()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        var plan = Plan(reader,
        [
            Finding(
                "F-0005",
                "R-020",
                RegistryHive.HKEY_LOCAL_MACHINE,
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Policy",
                null,
                RiskTier.Low),
        ]);

        var result = Apply(reader, writer, plan);

        Assert.Empty(writer.Calls);
        var item = Assert.Single(result.Items);
        Assert.Equal(ApplyOutcome.Skipped, item.Outcome);
        Assert.Contains("Group Policy", item.Reason);
    }

    [Fact]
    public void ItSkipsATargetInTheCriticalTier()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        var result = Apply(reader, writer, Plan(reader, [KeyFinding("F-0006", @"Software\Contoso\Widget", RiskTier.Critical)]));

        Assert.Empty(writer.Calls);
        var item = Assert.Single(result.Items);
        Assert.Equal(ApplyOutcome.Skipped, item.Outcome);
    }

    [Fact]
    public void ItRefusesAnS3SelectionThatWasNotAuthorized()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        var plan = Plan(reader, [KeyFinding("F-0007", @"Software\Contoso\Widget", RiskTier.Moderate)]);

        var error = Assert.Throws<ApplyNotAuthorizedException>(() =>
            Apply(reader, writer, plan, new ApplyPolicy { Confirmed = true }));

        Assert.Contains("--accept-moderate", error.Message);
        Assert.Empty(writer.Calls);
    }

    [Fact]
    public void ItRefusesAnS4SelectionThatWasNotAuthorized()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        var plan = Plan(reader, [KeyFinding("F-0008", @"Software\Contoso\Widget", RiskTier.High)]);

        var error = Assert.Throws<ApplyNotAuthorizedException>(() =>
            Apply(reader, writer, plan, new ApplyPolicy { Confirmed = true, AcceptModerate = true }));

        Assert.Contains("--accept-high", error.Message);
        Assert.Empty(writer.Calls);
    }

    [Fact]
    public void ItRemovesAnS3SelectionThatWasAuthorized()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        var plan = Plan(reader, [KeyFinding("F-0009", @"Software\Contoso\Widget", RiskTier.Moderate)]);

        var result = Apply(reader, writer, plan, new ApplyPolicy { Confirmed = true, AcceptModerate = true });

        Assert.Equal(1, result.RemovedCount);
    }

    [Fact]
    public void ItRemovesNothingInADryRun()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        var result = Apply(
            reader,
            writer,
            Plan(reader, [KeyFinding("F-0010", @"Software\Contoso\Widget")]),
            new ApplyPolicy { Confirmed = true, DryRun = true });

        Assert.Empty(writer.Calls);
        Assert.Equal(0, result.RemovedCount);
        Assert.Equal(1, result.WouldRemoveCount);
        Assert.True(result.IsDryRun);
    }

    [Fact]
    public void ItReportsARemovalThatFailed()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter
        {
            Result = RegistryWriteResult.Failed("The key is held by another process."),
        };

        var result = Apply(reader, writer, Plan(reader, [KeyFinding("F-0011", @"Software\Contoso\Widget")]));

        var item = Assert.Single(result.Items);
        Assert.Equal(ApplyOutcome.Failed, item.Outcome);
        Assert.True(result.IsPartial);
        Assert.Equal(1, result.FailedCount);
    }

    [Fact]
    public void ItWritesTheBackupBeforeItRemovesAnything()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        var result = Apply(reader, writer, Plan(reader, [KeyFinding("F-0012", @"Software\Contoso\Widget")]));

        Assert.True(File.Exists(result.RegFilePath));
        Assert.True(Directory.Exists(result.BackupDirectory));
    }

    [Fact]
    public void ItRemovesNothingWhenTheBackupCannotBeWritten()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        var error = Assert.Throws<IOException>(() => Apply(
            reader,
            writer,
            Plan(reader, [KeyFinding("F-0013", @"Software\Contoso\Widget")]),
            backupWriter: new FailingBackupWriter()));

        Assert.Contains("backup", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(writer.Calls);
    }

    [Fact]
    public void ItSkipsATargetThatChangedAfterTheBackupWasTaken()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();

        // The target changes between the backup and the removal — the window the
        // plan's hashes exist to close.
        var result = Apply(
            reader,
            writer,
            Plan(reader, [KeyFinding("F-0014", @"Software\Contoso\Changed")]),
            backupWriter: new MutatingBackupWriter(reader, @"Software\Contoso\Changed", _directory));

        Assert.Empty(writer.Calls);
        var item = Assert.Single(result.Items);
        Assert.Equal(ApplyOutcome.Skipped, item.Outcome);
        Assert.Contains("changed", item.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ItJournalsEveryAction()
    {
        var reader = Registry();
        var writer = new FakeRegistryWriter();
        var journal = new RecordingJournal();

        Apply(reader, writer, Plan(reader, [KeyFinding("F-0015", @"Software\Contoso\Widget")]), journal: journal);

        var entry = Assert.Single(journal.Entries);
        Assert.Equal("apply", entry.Action);
        Assert.Equal(JournalEntry.OutcomeOk, entry.Outcome);
        Assert.Equal("F-0015", entry.Id);
        Assert.Contains("Contoso", entry.Target);
    }

    [Theory]
    [InlineData(RiskTier.Safe, "--yes")]
    [InlineData(RiskTier.Low, "--yes")]
    [InlineData(RiskTier.Moderate, "--yes", "--accept-moderate")]
    [InlineData(RiskTier.High, "--yes", "--accept-high")]
    public void TheAuthorizationATierNeedsIsTheSameEverywhere(RiskTier tier, params string[] expected)
    {
        // The command line asks for exactly what the engine checks for, so the rule
        // that maps a tier onto an authorization has to live in one place.
        var missing = ApplyPolicy.MissingAuthorizations(tier, confirmed: false, acceptModerate: false, acceptHigh: false);

        Assert.Equal(expected, missing.ToArray());

        var covered = ApplyPolicy.MissingAuthorizations(tier, confirmed: true, acceptModerate: true, acceptHigh: true);

        Assert.Empty(covered);
    }

    /// <summary>
    /// The registry the tests work against.
    /// </summary>
    private static FakeRegistryReader Registry()
    {
        var reader = new FakeRegistryReader();

        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso\Widget", "Name", "Contoso Widget");
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso\Tool", "Version", "1.0");
        reader.AddString(RegistryHive.HKEY_CURRENT_USER, @"Software\Contoso\Changed", "Version", "1.0");

        reader.AddString(
            RegistryHive.HKEY_LOCAL_MACHINE,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Policy",
            "Value",
            "policy");

        return reader;
    }

    /// <summary>
    /// A finding that targets a key.
    /// </summary>
    private static Finding KeyFinding(string id, string keyPath, RiskTier risk = RiskTier.Low) =>
        Finding(id, "R-001", RegistryHive.HKEY_CURRENT_USER, keyPath, null, risk);

    /// <summary>
    /// A finding that targets a value.
    /// </summary>
    private static Finding ValueFinding(string id, string keyPath, string valueName) =>
        Finding(id, "R-001", RegistryHive.HKEY_CURRENT_USER, keyPath, valueName, RiskTier.Low);

    /// <summary>
    /// A finding.
    /// </summary>
    private static Finding Finding(
        string id,
        string ruleId,
        RegistryHive hive,
        string keyPath,
        string? valueName,
        RiskTier risk) =>
        new(
            id,
            ruleId,
            new RegistryLocation(hive, keyPath, valueName, RegistryViewScope.Registry64),
            $"Finding {id}",
            "The explanation.",
            "The evidence.",
            risk,
            95,
            FindingCategory.StaleApplicationRegistration);

    /// <summary>
    /// Builds a plan from findings, the way the plan command does.
    /// </summary>
    private static PlanDocument Plan(IRegistryReader reader, IReadOnlyList<Finding> findings) =>
        new PlanBuilder(reader).Build(findings, DateTimeOffset.UtcNow);

    /// <summary>
    /// Runs the engine over a plan.
    /// </summary>
    private ApplyResult Apply(
        IRegistryReader reader,
        FakeRegistryWriter writer,
        PlanDocument plan,
        ApplyPolicy? policy = null,
        IBackupWriter? backupWriter = null,
        RecordingJournal? journal = null)
    {
        var engine = new ApplyEngine(
            reader,
            writer,
            new ProtectedPathGuard(),
            backupWriter ?? new BackupWriter(reader, _directory),
            journal ?? new RecordingJournal());

        return engine.Apply(plan, policy ?? new ApplyPolicy { Confirmed = true });
    }

    /// <summary>
    /// A journal that keeps what it was told.
    /// </summary>
    private sealed class RecordingJournal : IAuditJournal
    {
        public List<JournalEntry> Entries { get; } = [];

        public void Write(JournalEntry entry) => Entries.Add(entry);
    }

    /// <summary>
    /// A backup writer that cannot write a backup.
    /// </summary>
    private sealed class FailingBackupWriter : IBackupWriter
    {
        public BackupResult Write(
            PlanDocument plan,
            string? directory = null,
            CancellationToken cancellation = default) =>
            throw new IOException("The backup could not be written.");
    }

    /// <summary>
    /// A backup writer that changes the registry after it has written the backup.
    /// </summary>
    /// <remarks>
    /// This is the window the plan's hashes exist to close: the backup is taken, and
    /// then the target changes before it is removed.
    /// </remarks>
    private sealed class MutatingBackupWriter : IBackupWriter
    {
        private readonly IRegistryReader _reader;
        private readonly string _keyPath;
        private readonly BackupWriter _inner;

        public MutatingBackupWriter(IRegistryReader reader, string keyPath, string rootDirectory)
        {
            _reader = reader;
            _keyPath = keyPath;

            // The root directory matters: without it the backup goes to the real
            // %ProgramData%\RegistryCleaner\Backups, and every run of the test suite
            // leaves a folder there.
            _inner = new BackupWriter(reader, rootDirectory);
        }

        public BackupResult Write(
            PlanDocument plan,
            string? directory = null,
            CancellationToken cancellation = default)
        {
            var result = _inner.Write(plan, directory, cancellation);

            if (_reader is FakeRegistryReader fake)
            {
                fake.AddString(RegistryHive.HKEY_CURRENT_USER, _keyPath, "Version", "2.0");
            }

            return result;
        }
    }
}
