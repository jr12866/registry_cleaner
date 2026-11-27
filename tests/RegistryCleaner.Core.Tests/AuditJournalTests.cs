using System.Text.Json;
using RegistryCleaner.Core.Journaling;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The audit journal — the record of what the tool did.
/// </summary>
/// <remarks>
/// The journal is the answer to "what did it do, and why". It has to survive the
/// thing it describes, so it is append-only, flushed to disk on every entry, and
/// written as one JSON object per line: a line that was written can be read, and a
/// line that was half-written is one bad line rather than a corrupt document.
/// </remarks>
public sealed class AuditJournalTests : IDisposable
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
    public void AnEntryIsWrittenAndReadBack()
    {
        var path = Path.Combine(_directory, "journal.jsonl");
        var journal = new AuditJournal(path);

        journal.Write(new JournalEntry(
            DateTimeOffset.UtcNow,
            "scan",
            JournalEntry.OutcomeOk,
            Id: "20261126-200200-a41f",
            Message: "3 findings."));

        var entries = AuditJournal.Read(path);

        var entry = Assert.Single(entries);
        Assert.Equal("scan", entry.Action);
        Assert.Equal(JournalEntry.OutcomeOk, entry.Outcome);
        Assert.Equal("20261126-200200-a41f", entry.Id);
        Assert.Equal("3 findings.", entry.Message);
    }

    [Fact]
    public void EntriesAreAppendedAndNeverOverwritten()
    {
        var path = Path.Combine(_directory, "journal.jsonl");
        var journal = new AuditJournal(path);

        journal.Write(new JournalEntry(DateTimeOffset.UtcNow, "scan", JournalEntry.OutcomeOk));
        journal.Write(new JournalEntry(DateTimeOffset.UtcNow, "apply", JournalEntry.OutcomeOk));
        journal.Write(new JournalEntry(DateTimeOffset.UtcNow, "restore", JournalEntry.OutcomeFailed, Message: "no backup"));

        var entries = AuditJournal.Read(path);

        Assert.Equal(3, entries.Count);
        Assert.Equal(["scan", "apply", "restore"], entries.Select(entry => entry.Action).ToArray());
    }

    [Fact]
    public void TheFileIsOneJsonObjectPerLine()
    {
        var path = Path.Combine(_directory, "journal.jsonl");
        var journal = new AuditJournal(path);

        journal.Write(new JournalEntry(DateTimeOffset.UtcNow, "scan", JournalEntry.OutcomeOk));
        journal.Write(new JournalEntry(DateTimeOffset.UtcNow, "plan", JournalEntry.OutcomeOk));

        var lines = File.ReadAllLines(path);

        Assert.Equal(2, lines.Length);

        foreach (var line in lines)
        {
            var entry = JsonSerializer.Deserialize<JournalEntry>(line, new JsonSerializerOptions
            {
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            });

            Assert.NotNull(entry);
        }
    }

    [Fact]
    public void ADamagedLineIsSkippedAndTheRestStillReads()
    {
        var path = Path.Combine(_directory, "journal.jsonl");
        var journal = new AuditJournal(path);

        journal.Write(new JournalEntry(DateTimeOffset.UtcNow, "scan", JournalEntry.OutcomeOk));
        journal.Write(new JournalEntry(DateTimeOffset.UtcNow, "apply", JournalEntry.OutcomeOk));

        // A line that was cut off by a crash.
        File.AppendAllText(path, "{\"timestampUtc\":\"2026-11-26T20:0");

        var entries = AuditJournal.Read(path);

        Assert.Equal(2, entries.Count);
    }

    [Fact]
    public void AFailedEntryIsRecordedWithItsReason()
    {
        var path = Path.Combine(_directory, "journal.jsonl");
        var journal = new AuditJournal(path);

        journal.Write(new JournalEntry(
            DateTimeOffset.UtcNow,
            "apply",
            JournalEntry.OutcomeFailed,
            Id: "backup-1",
            RuleId: "R-001",
            Target: @"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso",
            Risk: "Low",
            Confidence: 95,
            Evidence: "The path does not exist.",
            Message: "Access denied."));

        var entry = Assert.Single(AuditJournal.Read(path));

        Assert.Equal(JournalEntry.OutcomeFailed, entry.Outcome);
        Assert.Equal("R-001", entry.RuleId);
        Assert.Equal(@"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso", entry.Target);
        Assert.Equal("Access denied.", entry.Message);
    }

    [Fact]
    public void AJournalThatCannotBeWrittenIsReportedRatherThanThrown()
    {
        // A path that cannot be a file: the journal is under a file, not a directory.
        Directory.CreateDirectory(_directory);
        var blocked = Path.Combine(_directory, "blocked");
        File.WriteAllText(blocked, "not a directory");

        var journal = new AuditJournal(Path.Combine(blocked, "journal.jsonl"));

        var written = journal.TryWrite(
            new JournalEntry(DateTimeOffset.UtcNow, "scan", JournalEntry.OutcomeOk),
            out var error);

        Assert.False(written);
        Assert.NotNull(error);
    }

    [Fact]
    public void TheJournalDirectoryIsCreatedIfItIsNotThere()
    {
        var path = Path.Combine(_directory, "journals", "sub", "journal.jsonl");

        new AuditJournal(path).Write(new JournalEntry(DateTimeOffset.UtcNow, "scan", JournalEntry.OutcomeOk));

        Assert.True(File.Exists(path));
    }
}
