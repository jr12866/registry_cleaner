using System.IO;
using RegistryCleaner.Core.Configuration;
using RegistryCleaner.Core.Journaling;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// The journal the GUI writes to.
/// </summary>
/// <remarks>
/// <para>
/// Every action is journalled, and a journal that cannot be written is a reason to
/// stop when the action changes something (ADR-018). A read-only action is the
/// opposite case: a machine that will not let the tool write to
/// <c>%ProgramData%</c> should still be scannable, so there the failure is reported
/// and nothing more happens.
/// </para>
/// <para>
/// The Core owns the format and the durability — <see cref="AuditJournal"/> writes
/// the line and flushes it — and this class only decides what a failure means.
/// </para>
/// </remarks>
internal sealed class GuiAuditJournal : IAuditJournal
{
    private readonly AuditJournal? _journal;
    private readonly bool _required;
    private string? _error;

    /// <summary>
    /// Opens a journal.
    /// </summary>
    /// <param name="journalId">
    /// The identifier the journal is filed under. Defaults to a fresh one, which is
    /// what a scan or an export gets.
    /// </param>
    /// <param name="required">
    /// Whether a failure to write the journal is fatal. True for the actions that
    /// change something.
    /// </param>
    public GuiAuditJournal(string? journalId = null, bool required = false)
    {
        _required = required;

        JournalId = journalId ?? RegistryCleanerPaths.NewId();

        try
        {
            _journal = new AuditJournal(Path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _error = ex.Message;

            if (_required)
            {
                throw;
            }
        }
    }

    /// <summary>The first failure the journal reported, if any.</summary>
    public string? Error => _error;

    /// <summary>The identifier the journal is filed under.</summary>
    public string JournalId { get; }

    /// <summary>The file the journal is written to.</summary>
    public string Path => RegistryCleanerPaths.Journal(JournalId);

    /// <summary>
    /// Records an action.
    /// </summary>
    /// <exception cref="IOException">
    /// The entry could not be written, and the journal is required.
    /// </exception>
    public void Record(
        string action,
        string outcome,
        string? id = null,
        string? ruleId = null,
        string? target = null,
        string? risk = null,
        int? confidence = null,
        string? evidence = null,
        string? message = null) =>
        Write(new JournalEntry(
            DateTimeOffset.UtcNow,
            action,
            outcome,
            id,
            ruleId,
            target,
            risk,
            confidence,
            evidence,
            message));

    /// <inheritdoc />
    /// <exception cref="IOException">
    /// The entry could not be written, and the journal is required.
    /// </exception>
    public void Write(JournalEntry entry)
    {
        if (_journal is null)
        {
            if (_required)
            {
                throw new IOException($"The journal could not be opened: {_error}");
            }

            return;
        }

        if (!_journal.TryWrite(entry, out var error))
        {
            _error ??= error;

            if (_required)
            {
                throw new IOException($"The journal entry could not be written: {error}");
            }
        }
    }
}
