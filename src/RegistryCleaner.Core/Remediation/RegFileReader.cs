using System.Text;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// Reads a <c>.reg</c> file back.
/// </summary>
/// <remarks>
/// <para>
/// This is the other half of <see cref="RegFileExporter"/>, and it is written as an
/// independent parser rather than as a mirror of the writer. The point of verifying a
/// backup is to prove that the file on disk says what the manifest claims; a verifier
/// that reuses the writer's own assumptions proves nothing about the file that a
/// Registry Editor would actually read.
/// </para>
/// <para>
/// The parser handles what the Registry Editor produces: UTF-16 and UTF-8 files,
/// comments, blank lines, values continued across lines with a trailing backslash,
/// and string values that span several lines.
/// </para>
/// </remarks>
public static class RegFileReader
{
    /// <summary>
    /// The version line the Registry Editor writes at the top of every file.
    /// </summary>
    private const string Header = "Windows Registry Editor Version";

    /// <summary>
    /// Reads a <c>.reg</c> file.
    /// </summary>
    /// <param name="bytes">The file's bytes.</param>
    /// <exception cref="FormatException">The file is not a readable registry export.</exception>
    public static IReadOnlyList<RegFileKey> Parse(byte[] bytes)
    {
        var text = Decode(bytes);

        var keys = new List<RegFileKey>();
        var values = new List<RegFileValue>();
        string? currentPath = null;

        foreach (var line in LogicalLines(text))
        {
            if (line.Length == 0 || line[0] == ';')
            {
                continue;
            }

            if (line.StartsWith(Header, StringComparison.OrdinalIgnoreCase))
            {
                // The Registry Editor writes a version line at the top of every file.
                continue;
            }

            if (line[0] == '[')
            {
                if (currentPath is not null)
                {
                    keys.Add(new RegFileKey(currentPath, values));
                    values = [];
                }

                var close = line.IndexOf(']');
                if (close < 0)
                {
                    throw new FormatException($"Unterminated key header: '{line}'.");
                }

                currentPath = line[1..close].Trim();
                continue;
            }

            if (currentPath is null)
            {
                throw new FormatException($"A value was declared before any key header: '{line}'.");
            }

            values.Add(ParseValue(line));
        }

        if (currentPath is not null)
        {
            keys.Add(new RegFileKey(currentPath, values));
        }

        return keys;
    }

    /// <summary>
    /// Reads a <c>.reg</c> file from disk.
    /// </summary>
    public static IReadOnlyList<RegFileKey> ParseFile(string path) => Parse(File.ReadAllBytes(path));

    /// <summary>
    /// Decodes the file's bytes, honouring the byte-order mark.
    /// </summary>
    private static string Decode(byte[] bytes)
    {
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        }

        // No mark: the Registry Editor writes UTF-16, but a file without one is
        // usually UTF-8. A byte-order mark is the only reliable signal.
        return Encoding.UTF8.GetString(bytes);
    }

    /// <summary>
    /// Splits the file into logical lines.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Two things make a line continue. A trailing backslash continues the line, and
    /// the Registry Editor uses that for long binary values — the backslash and the
    /// line break are removed, and the two halves are joined directly.
    /// </para>
    /// <para>
    /// An unterminated quoted string also continues the line, but there the line
    /// break is part of the text and is kept.
    /// </para>
    /// </remarks>
    private static IEnumerable<string> LogicalLines(string text)
    {
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var pending = new StringBuilder();
        var joinWithNewline = true;

        foreach (var raw in lines)
        {
            if (pending.Length > 0)
            {
                if (joinWithNewline)
                {
                    pending.Append('\n');
                }

                pending.Append(raw);
            }
            else
            {
                pending.Append(raw);
            }

            var current = pending.ToString();

            if (IsInsideString(current))
            {
                // The string is still open: the line break is part of its text.
                joinWithNewline = true;
                continue;
            }

            if (current.EndsWith('\\'))
            {
                // A continued line: the backslash and the break are removed.
                pending.Length -= 1;
                joinWithNewline = false;
                continue;
            }

            yield return current;
            pending.Clear();
            joinWithNewline = true;
        }

        if (pending.Length > 0)
        {
            yield return pending.ToString();
        }
    }

    /// <summary>
    /// Returns whether the line ends inside an unterminated quoted string.
    /// </summary>
    private static bool IsInsideString(string line)
    {
        var inString = false;
        var index = 0;

        while (index < line.Length)
        {
            var character = line[index];

            if (character == '\\' && inString && index + 1 < line.Length)
            {
                // An escaped character; the next one does not end the string.
                index += 2;
                continue;
            }

            if (character == '"')
            {
                inString = !inString;
            }

            index++;
        }

        return inString;
    }

    /// <summary>
    /// Parses one value assignment.
    /// </summary>
    private static RegFileValue ParseValue(string line)
    {
        var equals = line.IndexOf('=');
        if (equals <= 0)
        {
            throw new FormatException($"Cannot parse the value assignment '{line}'.");
        }

        var left = line[..equals].Trim();
        var right = line[(equals + 1)..].Trim();

        var name = left == "@"
            ? string.Empty
            : Unquote(left);

        return new RegFileValue(name, ParseKind(right, out var data), data);
    }

    /// <summary>
    /// Works out the type of a value from the form of its data.
    /// </summary>
    private static RegistryValueKind ParseKind(string data, out object? value)
    {
        if (data.Length == 0)
        {
            value = string.Empty;
            return RegistryValueKind.String;
        }

        if (data == "-")
        {
            // REG_NONE: a value with no data at all.
            value = null;
            return RegistryValueKind.Unknown;
        }

        if (data.StartsWith("\"", StringComparison.Ordinal))
        {
            value = Unquote(data);
            return RegistryValueKind.String;
        }

        if (data.StartsWith("hex(2):", StringComparison.OrdinalIgnoreCase))
        {
            value = DecodeText(ParseHex(data[7..]));
            return RegistryValueKind.ExpandString;
        }

        if (data.StartsWith("hex(7):", StringComparison.OrdinalIgnoreCase))
        {
            value = ParseMultiString(ParseHex(data[7..]));
            return RegistryValueKind.MultiString;
        }

        if (data.StartsWith("hex(b):", StringComparison.OrdinalIgnoreCase))
        {
            // The Registry Editor writes a 64-bit integer this way: eight bytes,
            // little-endian. It is the only form it accepts for one.
            value = unchecked((long)BitConverter.ToUInt64(ParseHex(data[7..])));
            return RegistryValueKind.QWord;
        }

        if (data.StartsWith("hex(d):", StringComparison.OrdinalIgnoreCase))
        {
            value = unchecked((int)BitConverter.ToUInt32(ParseHex(data[7..])));
            return RegistryValueKind.DWord;
        }

        if (data.StartsWith("hex(q):", StringComparison.OrdinalIgnoreCase))
        {
            // Not a form the Registry Editor imports, but a readable spelling of the
            // same thing. It is never written by this tool.
            value = unchecked((long)BitConverter.ToUInt64(ParseHex(data[7..])));
            return RegistryValueKind.QWord;
        }

        if (data.StartsWith("hex:", StringComparison.OrdinalIgnoreCase))
        {
            value = ParseHex(data[4..]);
            return RegistryValueKind.Binary;
        }

        if (data.StartsWith("dword:", StringComparison.OrdinalIgnoreCase))
        {
            value = unchecked((int)Convert.ToUInt32(data[6..], 16));
            return RegistryValueKind.DWord;
        }

        if (data.StartsWith("qword:", StringComparison.OrdinalIgnoreCase))
        {
            value = unchecked((long)Convert.ToUInt64(data[6..], 16));
            return RegistryValueKind.QWord;
        }

        throw new FormatException($"Cannot read the value data '{data}'.");
    }

    /// <summary>
    /// Parses a comma-separated list of hex bytes.
    /// </summary>
    private static byte[] ParseHex(string payload)
    {
        if (payload.Length == 0)
        {
            return [];
        }

        var parts = payload.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var bytes = new byte[parts.Length];

        for (var index = 0; index < parts.Length; index++)
        {
            if (!byte.TryParse(parts[index], System.Globalization.NumberStyles.HexNumber, null, out bytes[index]))
            {
                throw new FormatException($"'{parts[index]}' is not a valid hex byte.");
            }
        }

        return bytes;
    }

    /// <summary>
    /// Decodes UTF-16 text, dropping the terminator.
    /// </summary>
    /// <remarks>
    /// The Registry Editor terminates the text it writes. The terminator is part of
    /// the stored bytes, not part of the value, so it is dropped here.
    /// </remarks>
    private static string DecodeText(byte[] bytes)
    {
        var text = Encoding.Unicode.GetString(bytes);

        return text.EndsWith('\0') ? text[..^1] : text;
    }

    /// <summary>
    /// Parses the UTF-16 payload of a multi-string.
    /// </summary>
    private static string[] ParseMultiString(byte[] bytes)
    {
        var text = Encoding.Unicode.GetString(bytes);

        // The list is terminated by an empty entry; the split leaves one at the end.
        return text.Split('\0', StringSplitOptions.RemoveEmptyEntries);
    }

    /// <summary>
    /// Removes the quotes from a quoted string and unescapes it.
    /// </summary>
    private static string Unquote(string value)
    {
        var text = value.Trim();

        if (text.Length >= 2 && text[0] == '"' && text[^1] == '"')
        {
            text = text[1..^1];
        }

        return text
            .Replace("\\\"", "\"", StringComparison.Ordinal)
            .Replace("\\\\", "\\", StringComparison.Ordinal);
    }
}
