using System.Text;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// Writes a backup in the Windows Registry Editor export format.
/// </summary>
/// <remarks>
/// <para>
/// The <c>.reg</c> format is the one registry backup format a user can already use:
/// double-click the file, and the Registry Editor offers to import it. That matters
/// more than elegance, because the day the tool is broken, the user should be able to
/// put their machine back with the tools Windows already has.
/// </para>
/// <para>
/// Two details of the format are easy to get wrong and expensive to get wrong:
/// </para>
/// <list type="bullet">
///   <item><description>
///     The file is written as <b>UTF-16 little-endian with a byte-order mark</b>. The
///     Registry Editor refuses an ANSI or UTF-8 <c>.reg</c> file, so a backup written
///     in the wrong encoding is a backup that cannot be imported.
///   </description></item>
///   <item><description>
///     An expand-string is written as <c>hex(2)</c> and a multi-string as
///     <c>hex(7)</c>, not as text. Both are stored unexpanded, and the text form
///     would lose the type — an expand-string restored as a plain string no longer
///     expands, and a multi-string restored as a string is not a list any more.
///   </description></item>
/// </list>
/// </remarks>
public static class RegFileExporter
{
    /// <summary>
    /// The header the Registry Editor expects at the top of a version 5.00 file.
    /// </summary>
    private const string Header = "Windows Registry Editor Version 5.00";

    /// <summary>
    /// Renders the given keys as a <c>.reg</c> document.
    /// </summary>
    /// <param name="keys">The keys and their values, in the order they should appear.</param>
    /// <remarks>
    /// A <c>.reg</c> file holds one section per key. Two findings can easily point at
    /// the same key — three stale entries under one folder is the usual case — so
    /// sections for the same path are merged into one, and the values they hold are
    /// merged into one list. The Registry Editor tolerates a repeated section, but a
    /// file that says the same thing twice is a file nobody can read.
    /// </remarks>
    public static string ToRegFile(IEnumerable<RegFileKey> keys)
    {
        var builder = new StringBuilder();

        builder.AppendLine(Header);
        builder.AppendLine();

        foreach (var key in Merge(keys))
        {
            builder.Append('[').Append(key.KeyPath).AppendLine("]");

            foreach (var value in key.Values)
            {
                builder.AppendLine(FormatValue(value));
            }

            builder.AppendLine();
        }

        return builder.ToString();
    }

    /// <summary>
    /// Merges the keys that share a path into one key each.
    /// </summary>
    /// <remarks>
    /// The first value seen for a name wins. Two captures of the same value can only
    /// differ if the registry changed between them, and the earlier capture is the
    /// one the plan was written against.
    /// </remarks>
    private static IReadOnlyList<RegFileKey> Merge(IEnumerable<RegFileKey> keys)
    {
        var order = new List<string>();
        var values = new Dictionary<string, Dictionary<string, RegFileValue>>(StringComparer.OrdinalIgnoreCase);

        foreach (var key in keys)
        {
            if (!values.TryGetValue(key.KeyPath, out var merged))
            {
                merged = new Dictionary<string, RegFileValue>(StringComparer.OrdinalIgnoreCase);
                values[key.KeyPath] = merged;
                order.Add(key.KeyPath);
            }

            foreach (var value in key.Values)
            {
                if (!merged.ContainsKey(value.Name))
                {
                    merged[value.Name] = value;
                }
            }
        }

        return order
            .Select(path => new RegFileKey(path, values[path].Values.ToArray()))
            .ToArray();
    }

    /// <summary>
    /// Renders the given keys as the bytes of a <c>.reg</c> file.
    /// </summary>
    /// <remarks>
    /// The bytes carry the UTF-16 little-endian byte-order mark that the Registry
    /// Editor looks for.
    /// </remarks>
    public static byte[] ToRegFileBytes(IEnumerable<RegFileKey> keys) =>
        Encoding.Unicode.GetPreamble()
            .Concat(Encoding.Unicode.GetBytes(ToRegFile(keys)))
            .ToArray();

    /// <summary>
    /// Formats one value as a <c>.reg</c> assignment.
    /// </summary>
    public static string FormatValue(RegFileValue value)
    {
        var name = value.Name.Length == 0
            ? "@"
            : $"\"{EscapeName(value.Name)}\"";

        return $"{name}={FormatData(value)}";
    }

    /// <summary>
    /// Formats a value's data in the form its type requires.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The forms below are the ones the Registry Editor actually accepts. That was
    /// checked against the real importer rather than assumed, because the format has
    /// near-misses that fail silently:
    /// </para>
    /// <list type="bullet">
    ///   <item><description>
    ///     A 64-bit integer is written as <c>hex(b)</c> with eight bytes.
    ///     <c>qword:</c> and <c>hex(q):</c> both look right and both are dropped by the
    ///     importer without a word of complaint — the value simply does not come back.
    ///   </description></item>
    ///   <item><description>
    ///     A 32-bit integer is written as <c>dword:</c>, which the Registry Editor
    ///     writes itself. <c>hex(d):</c> is not accepted.
    ///   </description></item>
    ///   <item><description>
    ///     Binary data is written as <c>hex:</c>, whatever its length.
    ///   </description></item>
    /// </list>
    /// </remarks>
    public static string FormatData(RegFileValue value) => value.Kind switch
    {
        RegistryValueKind.String => $"\"{EscapeText(value.AsText())}\"",

        // hex(2) is an expand-string: UTF-16 little-endian, unexpanded, terminated.
        RegistryValueKind.ExpandString => $"hex(2):{FormatBytes(EncodeText(value.AsText()))}",

        // hex(7) is a multi-string: each entry terminated, and the list terminated.
        RegistryValueKind.MultiString => $"hex(7):{FormatBytes(EncodeMultiString(value.AsMultiString()))}",

        RegistryValueKind.Binary => $"hex:{FormatBytes(value.AsBytes())}",

        RegistryValueKind.DWord => $"dword:{((uint)value.AsNumber()).ToString("x8")}",

        RegistryValueKind.QWord => $"hex(b):{FormatBytes(BitConverter.GetBytes(value.AsNumber()))}",

        _ => "-",
    };

    /// <summary>
    /// Encodes text as UTF-16 little-endian, with the terminator the Registry Editor
    /// writes.
    /// </summary>
    private static byte[] EncodeText(string text)
    {
        var bytes = new List<byte>(Encoding.Unicode.GetBytes(text));

        bytes.Add(0);
        bytes.Add(0);

        return bytes.ToArray();
    }

    /// <summary>
    /// Encodes a multi-string: each entry terminated with a NUL, and the list itself
    /// terminated with a second NUL.
    /// </summary>
    private static byte[] EncodeMultiString(IReadOnlyList<string> entries)
    {
        var builder = new List<byte>();

        foreach (var entry in entries)
        {
            builder.AddRange(Encoding.Unicode.GetBytes(entry));
            builder.Add(0);
            builder.Add(0);
        }

        // The terminator of the list itself.
        builder.Add(0);
        builder.Add(0);

        return builder.ToArray();
    }

    /// <summary>
    /// Formats bytes the way the Registry Editor does: two hex digits per byte,
    /// separated by commas.
    /// </summary>
    private static string FormatBytes(byte[] bytes) =>
        string.Join(",", bytes.Select(value => value.ToString("x2")));

    /// <summary>
    /// Escapes a value name.
    /// </summary>
    private static string EscapeName(string name) =>
        name.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal);

    /// <summary>
    /// Escapes a value's text.
    /// </summary>
    private static string EscapeText(string text) =>
        text.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal);
}
