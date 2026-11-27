using System.Text;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-019 — shell navigation residue.
/// </summary>
/// <remarks>
/// <para>
/// Windows keeps a record of everywhere the user has been: the recent-items list, the
/// paths that have been typed into the Run and Open dialogs, and the per-application
/// usage history behind <c>UserAssist</c>. None of it is configuration — it is history.
/// </para>
/// <para>
/// The rule reports the entries that point at files which are no longer there. Removing
/// such an entry only clears the record of a file that is already gone; nothing that is
/// still on disk is affected, and no running software depends on the history.
/// </para>
/// <para>
/// The entries are stored in three shapes, and all three are handled here: a plain path
/// in a string value, a path embedded in a binary MRU blob, and — under <c>UserAssist</c>
/// — a path whose text is ROT13-encoded so that the shell's history cannot be read with
/// an ordinary text editor.
/// </para>
/// </remarks>
public sealed class ShellNavigationResidueRule : IRegistryRule
{
    /// <summary>
    /// The path of the Explorer key, relative to the per-user hive.
    /// </summary>
    private const string ExplorerPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer";

    /// <summary>
    /// The keys that hold the shell's navigation history.
    /// </summary>
    /// <remarks>
    /// The per-user software tree is not redirected, so the 64-bit view is the whole
    /// story here and reading the 32-bit view would report every entry twice.
    /// </remarks>
    private static readonly string[] HistoryKeys =
    [
        ExplorerPath + @"\RunMRU",
        ExplorerPath + @"\TypedPaths",
        ExplorerPath + @"\RecentDocs",
        ExplorerPath + @"\ComDlg32\OpenSavePidlMRU",
    ];

    /// <summary>
    /// The key that holds the per-application usage history.
    /// </summary>
    private const string UserAssistPath = ExplorerPath + @"\UserAssist";

    /// <summary>
    /// How far below the <c>UserAssist</c> key the entries live.
    /// </summary>
    /// <remarks>
    /// The entries are held in <c>UserAssist\{GUID}\Count</c>, so two levels below the
    /// root is enough to reach every one of them.
    /// </remarks>
    private const int UserAssistDepth = 2;

    /// <summary>
    /// The explanation every finding of this rule carries.
    /// </summary>
    private const string ExplanationText =
        "This is the shell's navigation history: the recent-items list, the paths that have " +
        "been typed, and the per-application usage history Windows keeps. Removing an entry " +
        "only clears the record of a file that is already gone — nothing that is still on " +
        "disk is affected, and no application depends on the history.";

    /// <inheritdoc />
    public string Id => "R-019";

    /// <inheritdoc />
    public string Name => "Shell navigation residue";

    /// <inheritdoc />
    public string Description =>
        "An entry in the shell's navigation history — recent items, typed paths, or the " +
        "per-application usage history — that points at a file which no longer exists.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.ShellHistory;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Safe;

    /// <inheritdoc />
    public int ConfidenceBaseline => 95;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var path in HistoryKeys)
        {
            var key = new RegistryLocation(
                RegistryHive.HKEY_CURRENT_USER,
                path,
                null,
                RegistryViewScope.Registry64);

            if (!context.Reader.KeyExists(key))
            {
                continue;
            }

            foreach (var location in HistoryLocations(context, key))
            {
                foreach (var valueName in context.Reader.GetValueNames(location))
                {
                    context.Cancellation.ThrowIfCancellationRequested();

                    var finding = EvaluateHistoryValue(location, valueName, context);

                    if (finding is not null)
                    {
                        yield return finding;
                    }
                }
            }
        }

        var userAssist = new RegistryLocation(
            RegistryHive.HKEY_CURRENT_USER,
            UserAssistPath,
            null,
            RegistryViewScope.Registry64);

        if (!context.Reader.KeyExists(userAssist))
        {
            yield break;
        }

        foreach (var location in EnumerateKeys(context, userAssist, UserAssistDepth))
        {
            foreach (var valueName in context.Reader.GetValueNames(location))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                var finding = EvaluateUserAssistValue(location, valueName, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Returns the keys whose values hold navigation history.
    /// </summary>
    /// <remarks>
    /// The key itself, and its immediate children: <c>RecentDocs</c> keeps one subkey per
    /// file type, and <c>OpenSavePidlMRU</c> keeps one per dialog, so the values are not
    /// always on the key the rule starts from.
    /// </remarks>
    private static IEnumerable<RegistryLocation> HistoryLocations(ScanContext context, RegistryLocation key)
    {
        yield return key;

        foreach (var name in context.Reader.GetSubKeyNames(key))
        {
            yield return key with { KeyPath = $"{key.KeyPath}\\{name}", ValueName = null };
        }
    }

    /// <summary>
    /// Evaluates one value of a navigation-history key.
    /// </summary>
    private Finding? EvaluateHistoryValue(RegistryLocation key, string valueName, ScanContext context)
    {
        var value = context.Reader.GetValue(key.WithValue(valueName));

        if (value is null)
        {
            return null;
        }

        var candidates = value.Value.Kind == RegistryValueKind.Binary
            ? ExtractPathsFromBinary(value.Value.Data)
            : ExtractPathsFromText(value.Value.AsString());

        return BuildFinding(
            key,
            valueName,
            $"The shell history entry '{DescribeValueName(valueName)}'",
            candidates,
            context);
    }

    /// <summary>
    /// Evaluates one <c>UserAssist</c> value.
    /// </summary>
    /// <remarks>
    /// Both the name and the payload of a <c>UserAssist</c> value are ROT13-encoded, so
    /// the application is decoded before the user sees it and the path is decoded before
    /// it is probed.
    /// </remarks>
    private Finding? EvaluateUserAssistValue(RegistryLocation key, string valueName, ScanContext context)
    {
        var value = context.Reader.GetValue(key.WithValue(valueName));

        if (value is null)
        {
            return null;
        }

        var decodedName = Rot13(valueName);
        var label = $"The application history entry '{ShortName(decodedName)}'";

        var candidates = value.Value.Kind == RegistryValueKind.Binary
            ? ExtractPathsFromBinary(value.Value.Data, decode: true)
            : ExtractPathsFromText(Rot13(value.Value.AsString()));

        return BuildFinding(key, valueName, label, candidates, context);
    }

    /// <summary>
    /// Turns the probed candidates into a finding.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A value that holds several paths is reported once, and the missing paths are all
    /// listed in the evidence.
    /// </para>
    /// <para>
    /// A path that could not be reached is not a path that is missing, so it is never
    /// stated as one: the finding drops to the unverifiable cap and says that the path
    /// could not be verified.
    /// </para>
    /// </remarks>
    private Finding? BuildFinding(
        RegistryLocation key,
        string valueName,
        string label,
        IReadOnlyList<string> candidates,
        ScanContext context)
    {
        var missing = new List<string>();
        var unverifiable = new List<string>();

        foreach (var candidate in candidates)
        {
            var outcome = RuleSupport.Probe(context, candidate, key.View);

            if (outcome.Result == FileProbeResult.Exists)
            {
                continue;
            }

            if (outcome.IsUnverifiable)
            {
                unverifiable.Add(candidate);
                continue;
            }

            missing.Add(candidate);
        }

        if (missing.Count == 0 && unverifiable.Count == 0)
        {
            // Nothing was extracted, or everything the entry names is still there.
            return null;
        }

        var confidence = missing.Count > 0 && unverifiable.Count == 0
            ? ConfidenceBaseline
            : ConfidenceScorer.UnverifiableCap;

        var summary = missing.Count > 0
            ? $"{label} points at a file that is gone"
            : $"{label} could not be verified";

        var evidence = missing.Count > 0
            ? $"{label} points at {Quote(missing)}, which does not exist."
            : $"{label} points at {Quote(unverifiable)}, which could not be verified.";

        if (missing.Count > 0 && unverifiable.Count > 0)
        {
            evidence += $" It also names {Quote(unverifiable)}, which could not be verified.";
        }

        return new Finding(
            Id,
            Id,
            key.WithValue(valueName),
            summary,
            ExplanationText,
            evidence,
            InherentRisk,
            confidence,
            Category);
    }

    /// <summary>
    /// Returns the paths a plain text value names.
    /// </summary>
    /// <remarks>
    /// A history entry is a path rather than a command line, but the shared parser is
    /// used anyway: it strips the quotes and the arguments that some entries carry, and
    /// it refuses a bare file name, which the shell resolves through its own search path
    /// and which therefore cannot be probed.
    /// </remarks>
    private static IReadOnlyList<string> ExtractPathsFromText(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return Array.Empty<string>();
        }

        var path = ExecutablePath.Extract(text, out var isBareName);

        if (path is null || isBareName)
        {
            return Array.Empty<string>();
        }

        return new[] { path };
    }

    /// <summary>
    /// Returns the paths a binary MRU blob names.
    /// </summary>
    /// <remarks>
    /// <para>
    /// An MRU blob holds its paths as UTF-16 text, separated by binary headers. The blob
    /// is decoded, the runs of characters that could be part of a path are pulled out of
    /// it, and each run that looks like a path is taken as a candidate.
    /// </para>
    /// <para>
    /// A <c>UserAssist</c> payload is the same shape with the text ROT13-encoded, which
    /// is what <paramref name="decode"/> is for.
    /// </para>
    /// </remarks>
    private static IReadOnlyList<string> ExtractPathsFromBinary(object data, bool decode = false)
    {
        if (data is not byte[] bytes || bytes.Length < 2)
        {
            return Array.Empty<string>();
        }

        var text = Encoding.Unicode.GetString(bytes);

        if (decode)
        {
            text = Rot13(text);
        }

        var candidates = new List<string>();

        foreach (var run in SplitRuns(text))
        {
            foreach (var candidate in SplitAtPathStarts(run))
            {
                var path = ExecutablePath.Extract(candidate, out var isBareName);

                if (path is null || isBareName)
                {
                    continue;
                }

                if (!candidates.Contains(path, StringComparer.OrdinalIgnoreCase))
                {
                    candidates.Add(path);
                }
            }
        }

        return candidates;
    }

    /// <summary>
    /// Splits text into the runs of characters that could be part of a path.
    /// </summary>
    /// <remarks>
    /// The binary headers between the entries of an MRU blob decode to characters that
    /// cannot appear in a path, so they end a run and keep the entries apart.
    /// </remarks>
    private static IEnumerable<string> SplitRuns(string text)
    {
        var run = new StringBuilder();

        foreach (var character in text)
        {
            if (IsPathCharacter(character))
            {
                run.Append(character);
                continue;
            }

            if (run.Length > 0)
            {
                yield return run.ToString();
                run.Clear();
            }
        }

        if (run.Length > 0)
        {
            yield return run.ToString();
        }
    }

    /// <summary>
    /// Returns whether a character could be part of a file-system path.
    /// </summary>
    private static bool IsPathCharacter(char character) =>
        char.IsLetterOrDigit(character) ||
        character is ' ' or '\\' or '/' or ':' or '.' or '-' or '_' or '(' or ')' or
            '+' or ',' or '~' or '%' or '$' or '!' or '@' or '[' or ']' or
            '{' or '}' or '^' or '=' or ';' or '#' or '&' or '\'';

    /// <summary>
    /// Splits a run at the places where a path starts.
    /// </summary>
    /// <remarks>
    /// A path starts at a drive letter — <c>C:\</c> — or, at the very beginning of the
    /// run, at a UNC prefix — <c>\\server\share</c>. A run that holds neither is not a
    /// path and is not probed.
    /// </remarks>
    private static IEnumerable<string> SplitAtPathStarts(string run)
    {
        var starts = new List<int>();

        for (var index = 0; index < run.Length; index++)
        {
            if (IsDriveStart(run, index))
            {
                if (index == 0 || !char.IsLetterOrDigit(run[index - 1]))
                {
                    starts.Add(index);
                }

                continue;
            }

            if (index == 0 && IsUncStart(run, index))
            {
                starts.Add(index);
            }
        }

        if (starts.Count == 0)
        {
            yield break;
        }

        for (var index = 0; index < starts.Count; index++)
        {
            var start = starts[index];
            var end = index + 1 < starts.Count ? starts[index + 1] : run.Length;

            yield return run[start..end].Trim();
        }
    }

    /// <summary>
    /// Returns whether a drive-letter path starts at this position.
    /// </summary>
    private static bool IsDriveStart(string run, int index) =>
        index + 2 < run.Length &&
        char.IsLetter(run[index]) &&
        run[index + 1] == ':' &&
        (run[index + 2] == '\\' || run[index + 2] == '/');

    /// <summary>
    /// Returns whether a UNC path starts at this position.
    /// </summary>
    private static bool IsUncStart(string run, int index) =>
        index + 1 < run.Length &&
        run[index] == '\\' &&
        run[index + 1] == '\\';

    /// <summary>
    /// Applies the ROT13 transformation.
    /// </summary>
    /// <remarks>
    /// Letters are rotated by thirteen places; digits and punctuation are left alone. The
    /// transformation is its own inverse, so the same method decodes what it encodes.
    /// </remarks>
    private static string Rot13(string text)
    {
        var characters = text.ToCharArray();

        for (var index = 0; index < characters.Length; index++)
        {
            var character = characters[index];

            if (character is >= 'A' and <= 'Z')
            {
                characters[index] = (char)('A' + (character - 'A' + 13) % 26);
            }
            else if (character is >= 'a' and <= 'z')
            {
                characters[index] = (char)('a' + (character - 'a' + 13) % 26);
            }
        }

        return new string(characters);
    }

    /// <summary>
    /// Returns the part of a name that identifies the application.
    /// </summary>
    private static string ShortName(string decodedName)
    {
        var separator = decodedName.LastIndexOf('\\');

        return separator >= 0 && separator < decodedName.Length - 1
            ? decodedName[(separator + 1)..]
            : decodedName;
    }

    /// <summary>
    /// Returns the name of a value, for the evidence.
    /// </summary>
    private static string DescribeValueName(string valueName) =>
        valueName.Length == 0 ? "(default value)" : valueName;

    /// <summary>
    /// Renders a list of paths for the evidence string.
    /// </summary>
    private static string Quote(IReadOnlyList<string> paths) =>
        string.Join(", ", paths.Select(path => $"'{path}'"));

    /// <summary>
    /// Enumerates the keys under a root, to a bounded depth.
    /// </summary>
    /// <remarks>
    /// The live reader can walk a subtree in one pass, which is the fast path. The
    /// in-memory reader used by the tests walks the whole subtree, so the depth is
    /// applied here.
    /// </remarks>
    private static IReadOnlyList<RegistryLocation> EnumerateKeys(
        ScanContext context,
        RegistryLocation root,
        int maxDepth)
    {
        if (context.Reader is IRegistryTreeWalker walker)
        {
            return walker.EnumerateSubKeys(root, maxDepth, null);
        }

        var rootDepth = Depth(root.KeyPath);

        return context.Reader
            .EnumerateSubKeys(root)
            .Where(location => Depth(location.KeyPath) - rootDepth <= maxDepth)
            .ToArray();
    }

    /// <summary>
    /// Returns how deep a key path sits.
    /// </summary>
    private static int Depth(string keyPath) =>
        keyPath.Length == 0
            ? 0
            : keyPath.Split('\\', StringSplitOptions.RemoveEmptyEntries).Length;
}
