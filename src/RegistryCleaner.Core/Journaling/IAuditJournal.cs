namespace RegistryCleaner.Core.Journaling;

/// <summary>
/// The journal a command writes to.
/// </summary>
/// <remarks>
/// <para>
/// This is the seam between the commands that change something and the file the
/// record ends up in. A command that mutates the registry takes one of these, and
/// cannot run without one: a machine on which the tool is about to remove registry
/// keys should not be able to remove them unrecorded (ADR-018).
/// </para>
/// <para>
/// Writing is expected to be durable — flushed to disk before the call returns —
/// and to fail loudly. A journal that cannot be written is a reason to stop, not a
/// reason to carry on without one.
/// </para>
/// </remarks>
public interface IAuditJournal
{
    /// <summary>
    /// Appends an entry.
    /// </summary>
    /// <param name="entry">The entry to record.</param>
    /// <exception cref="IOException">The entry could not be written.</exception>
    void Write(JournalEntry entry);
}
