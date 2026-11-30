using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RegistryCleaner.Core.Journaling;

/// <summary>
/// The audit journal: an append-only record of what the tool did.
/// </summary>
/// <remarks>
/// <para>
/// The journal is a JSON Lines file — one JSON object per line. That format is
/// chosen because it survives a crash: a line that was written is a line that can be
/// read, and a line that was half-written is one bad line at the end of the file
/// rather than a corrupt document.
/// </para>
/// <para>
/// Writing is append-only and never rewrites history. A journal that can be edited
/// is not evidence of anything.
/// </para>
/// </remarks>
public sealed class AuditJournal : IAuditJournal
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly object _lock = new();

    /// <summary>
    /// Creates a journal that writes to the given file.
    /// </summary>
    /// <param name="path">The journal file. Its directory is created if needed.</param>
    public AuditJournal(string path)
    {
        Path = path;
    }

    /// <summary>
    /// The file the journal is written to.
    /// </summary>
    public string Path { get; }

    /// <summary>
    /// Appends an entry.
    /// </summary>
    /// <remarks>
    /// The write is flushed to disk before the method returns: the whole point of a
    /// journal is that it survives the thing it is describing.
    /// </remarks>
    /// <exception cref="IOException">The journal could not be written.</exception>
    public void Write(JournalEntry entry)
    {
        var line = JsonSerializer.Serialize(entry, Options);

        lock (_lock)
        {
            var directory = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(Path));

            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            using var stream = new FileStream(
                Path,
                FileMode.Append,
                FileAccess.Write,
                FileShare.Read);

            using var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            writer.WriteLine(line);
            writer.Flush();
            stream.Flush(flushToDisk: true);
        }
    }

    /// <summary>
    /// Appends an entry, swallowing the failure.
    /// </summary>
    /// <remarks>
    /// Used for the read-only commands, where a machine that will not let the tool
    /// write a journal should still be scannable. The mutating commands do not use
    /// this: there, a journal that cannot be written is a reason to stop.
    /// </remarks>
    /// <param name="entry">The entry to write.</param>
    /// <param name="error">The failure, when there was one.</param>
    /// <returns>Whether the entry was written.</returns>
    public bool TryWrite(JournalEntry entry, out string? error)
    {
        try
        {
            Write(entry);
            error = null;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = ex.Message;
            return false;
        }
    }

    /// <summary>
    /// Reads the entries back.
    /// </summary>
    /// <remarks>
    /// A line that cannot be parsed is skipped rather than failing the read: a
    /// truncated last line after a crash should not hide every entry before it.
    /// </remarks>
    public static IReadOnlyList<JournalEntry> Read(string path)
    {
        if (!File.Exists(path))
        {
            return [];
        }

        var entries = new List<JournalEntry>();

        foreach (var line in File.ReadAllLines(path))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            try
            {
                var entry = JsonSerializer.Deserialize<JournalEntry>(line, Options);

                if (entry is not null)
                {
                    entries.Add(entry);
                }
            }
            catch (JsonException)
            {
                // A damaged line is skipped; the rest of the journal still reads.
            }
        }

        return entries;
    }
}
