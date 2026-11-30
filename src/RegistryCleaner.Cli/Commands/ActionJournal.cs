using RegistryCleaner.Core.Configuration;
using RegistryCleaner.Core.Journaling;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// The journal a command writes to.
/// </summary>
/// <remarks>
/// <para>
/// Every command writes a journal entry for what it did (ADR-018). The read-only
/// commands treat a journal that cannot be written as a problem worth reporting but
/// not worth refusing to scan over — a machine that will not let the tool write to
/// <c>%ProgramData%</c> should still be scannable.
/// </para>
/// <para>
/// The mutating commands are the opposite: there, a journal that cannot be written is
/// a reason to stop, because the journal is the record of what was done.
/// </para>
/// </remarks>
internal sealed class ActionJournal : IAuditJournal
{
    private readonly AuditJournal? _journal;
    private readonly bool _required;
    private string? _error;

    /// <summary>
    /// Opens a journal.
    /// </summary>
    /// <param name="journalId">
    /// The identifier the journal is filed under. Defaults to a fresh one, which is
    /// what a scan, a plan, or an export gets.
    /// </param>
    /// <param name="required">
    /// Whether a failure to write the journal is fatal. True for the commands that
    /// change something.
    /// </param>
    public ActionJournal(string? journalId = null, bool required = false)
    {
        _required = required;
        JournalId = journalId ?? RegistryCleanerPaths.NewId();

        try
        {
            _journal = new AuditJournal(RegistryCleanerPaths.Journal(JournalId));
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

    /// <summary>
    /// The first failure the journal reported, if any.
    /// </summary>
    public string? Error => _error;

    /// <summary>
    /// The identifier the journal is filed under.
    /// </summary>
    public string JournalId { get; }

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
        string? message = null)
    {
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
    }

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
