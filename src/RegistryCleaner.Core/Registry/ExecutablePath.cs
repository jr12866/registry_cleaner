namespace RegistryCleaner.Core.Registry;

/// <summary>
/// Extracts the executable path from a command line, so that it can be probed.
/// </summary>
/// <remarks>
/// <para>
/// Registry values such as <c>UninstallString</c> and <c>Run</c> hold a whole command
/// line, not a path. Probing the raw value would always report the file as missing, so
/// the executable has to be pulled out of it first: quotes stripped, arguments removed.
/// </para>
/// <para>
/// The awkward case is an unquoted path that contains spaces —
/// <c>C:\Program Files\Contoso\unins000.exe /SILENT</c>. Splitting on the first space
/// would yield <c>C:\Program</c>, which does not exist, and every such value would be
/// reported as a broken installation. The path is therefore the shortest prefix of the
/// command line whose last component looks like an executable.
/// </para>
/// </remarks>
public static class ExecutablePath
{
    /// <summary>
    /// The file extensions that mark the end of an executable path.
    /// </summary>
    private static readonly string[] ExecutableExtensions =
    [
        ".exe", ".com", ".bat", ".cmd", ".dll", ".scr", ".msi", ".msc", ".cpl", ".lnk",
    ];

    /// <summary>
    /// Extracts the executable path from a command line.
    /// </summary>
    /// <param name="commandLine">The raw command line.</param>
    /// <param name="isBareName">
    /// Set when the result is a bare file name with no directory part. The shell
    /// resolves those through its search path, so they cannot be probed for existence
    /// and must not be reported as missing.
    /// </param>
    /// <returns>The path, or <see langword="null"/> when no path could be extracted.</returns>
    public static string? Extract(string? commandLine, out bool isBareName)
    {
        isBareName = false;

        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return null;
        }

        var text = commandLine.Trim();

        string path;
        string remainder;

        if (text[0] == '"')
        {
            var close = text.IndexOf('"', 1);
            if (close < 0)
            {
                return null;
            }

            path = text[1..close];
            remainder = text[(close + 1)..].Trim();
        }
        else
        {
            SplitUnquoted(text, out path, out remainder);
        }

        if (path.Length == 0)
        {
            return null;
        }

        // A bare name has no directory part, so there is nothing on disk to probe:
        // the shell resolves it through its own search path.
        //
        // Only the first component of an unquoted command line can be the
        // executable; the rest are arguments. "msiexec /x{…}" names a bare
        // executable, and treating the whole line as a path turns a live
        // registration into a missing file.
        var executable = path.Split([' ', '\t'], 2)[0];

        if (executable.IndexOfAny(['\\', '/']) < 0)
        {
            isBareName = true;
        }

        // rundll32.exe and regsvr32.exe load a library given as their first quoted
        // argument. That library — not the loader — is what goes missing, so it is the
        // thing worth probing.
        var loader = Path.GetFileNameWithoutExtension(path);
        if (string.Equals(loader, "rundll32", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(loader, "regsvr32", StringComparison.OrdinalIgnoreCase))
        {
            var argument = FirstQuotedArgument(remainder);
            if (argument is not null)
            {
                // The library is a real path, so it is not a bare name.
                isBareName = false;
                return argument;
            }
        }

        return path;
    }

    /// <summary>
    /// Returns a value that is a path rather than a command line, with any quoting
    /// removed.
    /// </summary>
    /// <remarks>
    /// An App Paths default value is a path, not a command line: Windows documents it
    /// as the full path of the executable, and installers write it that way — sometimes
    /// with quotes, sometimes without. Parsing it as a command line would truncate an
    /// unquoted path at its first space.
    /// </remarks>
    public static string? AsPath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var text = value.Trim();

        if (text.Length >= 2 && text[0] == '"' && text[^1] == '"')
        {
            text = text[1..^1].Trim();
        }

        return text.Length == 0 ? null : text;
    }

    /// <summary>
    /// Splits an unquoted command line into its executable and its arguments.
    /// </summary>
    private static void SplitUnquoted(string text, out string path, out string remainder)
    {
        path = string.Empty;
        remainder = string.Empty;

        var tokens = text.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0)
        {
            return;
        }

        var accumulated = new List<string>(tokens.Length);

        foreach (var token in tokens)
        {
            accumulated.Add(token);

            var candidate = string.Join(' ', accumulated);
            if (HasExecutableExtension(candidate))
            {
                path = candidate;
                remainder = string.Join(' ', tokens.Skip(accumulated.Count));
                return;
            }
        }

        // No token looked like an executable, so the whole value is treated as the
        // path. Nothing better can be said about an unquoted, extensionless path.
        path = text;
    }

    /// <summary>
    /// Returns whether the path's last component has an executable extension.
    /// </summary>
    private static bool HasExecutableExtension(string candidate)
    {
        var fileName = Path.GetFileName(candidate);

        return ExecutableExtensions.Any(extension =>
            fileName.EndsWith(extension, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Returns the first double-quoted argument of a command line's tail.
    /// </summary>
    private static string? FirstQuotedArgument(string remainder)
    {
        if (remainder.Length == 0)
        {
            return null;
        }

        var open = remainder.IndexOf('"');
        if (open < 0)
        {
            return null;
        }

        var close = remainder.IndexOf('"', open + 1);
        if (close < 0)
        {
            return null;
        }

        var value = remainder[(open + 1)..close];
        return value.Length == 0 ? null : value;
    }
}
