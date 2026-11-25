using System.Text.RegularExpressions;
using RegistryCleaner.Core.Logging;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Analysis;

/// <summary>
/// Builds a <see cref="ReferenceIndex"/> by walking the class store.
/// </summary>
/// <remarks>
/// <para>
/// The builder looks at two things in every key it visits: whether the key's own name
/// is a GUID (which makes it a <em>definition</em>), and whether any of its values
/// mention a GUID or a ProgID (which makes it a <em>reference</em>).
/// </para>
/// <para>
/// One subtlety is worth stating plainly, because getting it wrong makes every shared
/// COM object look like an orphan: a CLSID key's own <c>ProgID</c> value defines the
/// ProgID-to-CLSID mapping, it does not consume it. Counting that value as a
/// reference would make every CLSID referenced by itself, and the rule would never
/// report anything.
/// </para>
/// </remarks>
public sealed class ReferenceIndexBuilder
{
    /// <summary>
    /// The subtrees of the class store that hold GUID definitions.
    /// </summary>
    private static readonly HashSet<string> DefinitionContainers = new(StringComparer.OrdinalIgnoreCase)
    {
        "CLSID",
        "TypeLib",
        "AppID",
        "Interface",
    };

    /// <summary>
    /// Keys that are junctions rather than real class registrations.
    /// </summary>
    /// <remarks>
    /// <c>Local Settings</c> is a junction that points back at <c>HKCU\Software</c>.
    /// Following it turns the walk into an exponential one, because the shell's
    /// BagMRU tree underneath it contains entries that lead straight back into it.
    /// The content it exposes is reachable through its real location, so the
    /// junction itself is skipped.
    /// </remarks>
    private static readonly HashSet<string> Junctions = new(StringComparer.OrdinalIgnoreCase)
    {
        "Local Settings",
    };

    /// <summary>
    /// Matches a ProgID: dotted identifiers, starting with a letter.
    /// </summary>
    private static readonly Regex ProgIdPattern = new(
        @"^[A-Za-z][A-Za-z0-9_\-]*(\.[A-Za-z0-9_\-]+)+$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private readonly IRegistryReader _reader;
    private readonly IScanLogger _logger;

    /// <summary>
    /// Creates a builder over a reader.
    /// </summary>
    public ReferenceIndexBuilder(IRegistryReader reader, IScanLogger? logger = null)
    {
        _reader = reader;
        _logger = logger ?? NullScanLogger.Instance;
    }

    /// <summary>
    /// The roots the builder walks by default.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The four definition containers are walked on their own so that the depth of the
    /// walk can be limited there: a CLSID's <c>InprocServer32</c> subtree holds file
    /// paths, not references, and walking it costs time for nothing.
    /// </para>
    /// <para>
    /// Both class stores are walked — the 64-bit one and the 32-bit one. The two are
    /// separate stores: a ProgID registered in the 32-bit store is referred to by the
    /// extensions in that same store, and the 64-bit store says nothing about it. An
    /// index that saw only one of them would report live registrations as orphans,
    /// which is the one mistake this index exists to prevent.
    /// </para>
    /// </remarks>
    public static IReadOnlyList<RootSpec> DefaultRoots { get; } =
    [
        new(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "CLSID", null, RegistryViewScope.Registry64), 2),
        new(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "TypeLib", null, RegistryViewScope.Registry64), 2),
        new(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "AppID", null, RegistryViewScope.Registry64), 2),
        new(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "Interface", null, RegistryViewScope.Registry64), 2),
        new(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, string.Empty, null, RegistryViewScope.Registry64), int.MaxValue),
        new(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "CLSID", null, RegistryViewScope.Registry32), 2),
        new(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "TypeLib", null, RegistryViewScope.Registry32), 2),
        new(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "AppID", null, RegistryViewScope.Registry32), 2),
        new(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "Interface", null, RegistryViewScope.Registry32), 2),
        new(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, string.Empty, null, RegistryViewScope.Registry32), int.MaxValue),
    ];

    /// <summary>
    /// Builds the index.
    /// </summary>
    /// <param name="roots">The roots to walk. Defaults to <see cref="DefaultRoots"/>.</param>
    /// <param name="cancellation">Stops the walk when signalled.</param>
    public ReferenceIndex Build(
        IEnumerable<RootSpec>? roots = null,
        CancellationToken cancellation = default)
    {
        var definitions = new Dictionary<string, RegistryLocation>(StringComparer.OrdinalIgnoreCase);
        var guidReferences = new Dictionary<string, List<RegistryLocation>>(StringComparer.OrdinalIgnoreCase);
        var progIdReferences = new Dictionary<string, List<RegistryLocation>>(StringComparer.OrdinalIgnoreCase);
        var clsidByProgId = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var progIdsByClsid = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        foreach (var root in roots ?? DefaultRoots)
        {
            cancellation.ThrowIfCancellationRequested();
            Walk(root, definitions, guidReferences, progIdReferences, clsidByProgId, progIdsByClsid, cancellation);
        }

        _logger.Debug(
            $"Reference index: {definitions.Count} definitions, {guidReferences.Count} referenced GUIDs, " +
            $"{clsidByProgId.Count} ProgID mappings.");

        return new ReferenceIndex(
            guidReferences.ToDictionary(
                pair => pair.Key,
                pair => (IReadOnlyList<RegistryLocation>)pair.Value.ToArray(),
                StringComparer.OrdinalIgnoreCase),
            definitions,
            progIdsByClsid.ToDictionary(
                pair => pair.Key,
                pair => (IReadOnlyList<string>)pair.Value.ToArray(),
                StringComparer.OrdinalIgnoreCase),
            clsidByProgId,
            progIdReferences.ToDictionary(
                pair => pair.Key,
                pair => (IReadOnlyList<RegistryLocation>)pair.Value.ToArray(),
                StringComparer.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Walks one root, recording definitions and references.
    /// </summary>
    private void Walk(
        RootSpec root,
        Dictionary<string, RegistryLocation> definitions,
        Dictionary<string, List<RegistryLocation>> guidReferences,
        Dictionary<string, List<RegistryLocation>> progIdReferences,
        Dictionary<string, string> clsidByProgId,
        Dictionary<string, List<string>> progIdsByClsid,
        CancellationToken cancellation)
    {
        // The definition containers are walked separately, so the catch-all walk of the
        // class store skips them to avoid doing the work twice.
        IEnumerable<string> skipNames = root.Depth == int.MaxValue ? DefinitionContainers : Array.Empty<string>();

        if (_reader is IRegistryTreeWalker walker)
        {
            WalkFast(walker, root, skipNames, definitions, guidReferences, progIdReferences, clsidByProgId, progIdsByClsid, cancellation);
            return;
        }

        WalkSlow(root, skipNames, definitions, guidReferences, progIdReferences, clsidByProgId, progIdsByClsid, cancellation);
    }

    /// <summary>
    /// Walks a root using the reader's own subtree walk.
    /// </summary>
    /// <remarks>
    /// This is the fast path: the reader opens each key relative to its parent and
    /// keeps what it read, so the reference pass costs one registry operation per
    /// key rather than one per path segment.
    /// </remarks>
    private void WalkFast(
        IRegistryTreeWalker walker,
        RootSpec root,
        IEnumerable<string> skipNames,
        Dictionary<string, RegistryLocation> definitions,
        Dictionary<string, List<RegistryLocation>> guidReferences,
        Dictionary<string, List<RegistryLocation>> progIdReferences,
        Dictionary<string, string> clsidByProgId,
        Dictionary<string, List<string>> progIdsByClsid,
        CancellationToken cancellation)
    {
        var skip = new HashSet<string>(skipNames, StringComparer.OrdinalIgnoreCase);

        // The junction is skipped with the containers, at the top level only.
        skip.UnionWith(Junctions);

        Record(root.Location, definitions, guidReferences, progIdReferences, clsidByProgId, progIdsByClsid);

        var locations = walker.EnumerateSubKeys(root.Location, root.Depth, skip);

        foreach (var location in locations)
        {
            cancellation.ThrowIfCancellationRequested();

            Record(location, definitions, guidReferences, progIdReferences, clsidByProgId, progIdsByClsid);
        }
    }

    /// <summary>
    /// Walks a root one key at a time.
    /// </summary>
    /// <remarks>
    /// The fallback for readers that cannot walk a subtree in one pass. The walk is
    /// iterative rather than recursive: the class store contains junctions that can
    /// lead back into themselves, and a recursive walk over one of those exhausts the
    /// stack.
    /// </remarks>
    private void WalkSlow(
        RootSpec root,
        IEnumerable<string> skipNames,
        Dictionary<string, RegistryLocation> definitions,
        Dictionary<string, List<RegistryLocation>> guidReferences,
        Dictionary<string, List<RegistryLocation>> progIdReferences,
        Dictionary<string, string> clsidByProgId,
        Dictionary<string, List<string>> progIdsByClsid,
        CancellationToken cancellation)
    {
        var pending = new Stack<PendingKey>();

        pending.Push(new PendingKey(root.Location, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase)));

        while (pending.Count > 0)
        {
            cancellation.ThrowIfCancellationRequested();

            var current = pending.Pop();

            Record(current.Key, definitions, guidReferences, progIdReferences, clsidByProgId, progIdsByClsid);

            if (current.Depth >= root.Depth)
            {
                continue;
            }

            foreach (var name in _reader.GetSubKeyNames(current.Key))
            {
                // The four definition containers are skipped only at the top level.
                // Deeper down, a key of the same name carries real references: a
                // ProgID's own "CLSID" subkey is what points back at the class, and
                // skipping it would make every class look unreferenced.
                if (current.Depth == 0 && skipNames.Contains(name, StringComparer.OrdinalIgnoreCase))
                {
                    continue;
                }

                // A key whose name repeats one of its own ancestors is a junction
                // loop. Following it would never end.
                if (current.AncestorNames.Contains(name))
                {
                    continue;
                }

                if (current.Depth == 0 && Junctions.Contains(name))
                {
                    continue;
                }

                var childPath = current.Key.KeyPath.Length == 0 ? name : $"{current.Key.KeyPath}\\{name}";
                var child = current.Key with { KeyPath = childPath, ValueName = null };

                var ancestors = new HashSet<string>(current.AncestorNames, StringComparer.OrdinalIgnoreCase)
                {
                    name,
                };

                pending.Push(new PendingKey(child, current.Depth + 1, ancestors));
            }
        }
    }

    /// <summary>
    /// Records the definition and the references of one key.
    /// </summary>
    private void Record(
        RegistryLocation key,
        Dictionary<string, RegistryLocation> definitions,
        Dictionary<string, List<RegistryLocation>> guidReferences,
        Dictionary<string, List<RegistryLocation>> progIdReferences,
        Dictionary<string, string> clsidByProgId,
        Dictionary<string, List<string>> progIdsByClsid)
    {
        RecordDefinition(key, definitions);
        RecordReferences(key, guidReferences, progIdReferences, clsidByProgId, progIdsByClsid);
    }

    /// <summary>
    /// A key waiting to be visited.
    /// </summary>
    /// <param name="Key">The key.</param>
    /// <param name="Depth">How far below the root it sits.</param>
    /// <param name="AncestorNames">The names of its ancestors, used to detect junction loops.</param>
    private readonly record struct PendingKey(RegistryLocation Key, int Depth, HashSet<string> AncestorNames);

    /// <summary>
    /// Records the key as the definition of a GUID, when its name is one.
    /// </summary>
    private static void RecordDefinition(RegistryLocation key, Dictionary<string, RegistryLocation> definitions)
    {
        var name = LastSegment(key.KeyPath);
        if (name.Length == 0 || !IsGuid(name))
        {
            return;
        }

        var parent = ParentSegment(key.KeyPath);
        if (!DefinitionContainers.Contains(parent))
        {
            return;
        }

        var normalized = ReferenceIndex.Normalize(name);
        definitions.TryAdd(normalized, key);
    }

    /// <summary>
    /// Records every GUID and ProgID mentioned by the key's values.
    /// </summary>
    private void RecordReferences(
        RegistryLocation key,
        Dictionary<string, List<RegistryLocation>> guidReferences,
        Dictionary<string, List<RegistryLocation>> progIdReferences,
        Dictionary<string, string> clsidByProgId,
        Dictionary<string, List<string>> progIdsByClsid)
    {
        foreach (var valueName in _reader.GetValueNames(key))
        {
            var value = _reader.GetValue(key.WithValue(valueName));
            if (value is null)
            {
                continue;
            }

            var text = value.Value.Kind == RegistryValueKind.MultiString
                ? string.Join("\n", value.Value.AsMultiString())
                : value.Value.AsString();

            if (text.Length == 0)
            {
                continue;
            }

            // A CLSID key's ProgID value declares the mapping; it does not consume it.
            var isDefinitionSide = IsDefinitionSideKey(key) && IsProgIdValueName(valueName);

            foreach (var token in Tokenize(text))
            {
                if (IsGuid(token))
                {
                    Add(guidReferences, ReferenceIndex.Normalize(token), key.WithValue(valueName));
                    continue;
                }

                if (!ProgIdPattern.IsMatch(token))
                {
                    continue;
                }

                if (!isDefinitionSide)
                {
                    Add(progIdReferences, token, key.WithValue(valueName));
                }

                // Remember the mapping so that a reference to the ProgID can be
                // traced back to the CLSID it names.
                if (IsDefinitionSideKey(key))
                {
                    var clsid = ReferenceIndex.Normalize(LastSegment(key.KeyPath));
                    clsidByProgId[token] = clsid;

                    if (!progIdsByClsid.TryGetValue(clsid, out var list))
                    {
                        list = new List<string>();
                        progIdsByClsid[clsid] = list;
                    }

                    if (!list.Contains(token, StringComparer.OrdinalIgnoreCase))
                    {
                        list.Add(token);
                    }
                }
            }
        }
    }

    private static void Add(Dictionary<string, List<RegistryLocation>> map, string key, RegistryLocation location)
    {
        if (!map.TryGetValue(key, out var list))
        {
            list = new List<RegistryLocation>();
            map[key] = list;
        }

        list.Add(location);
    }

    /// <summary>
    /// Splits value data into candidate tokens.
    /// </summary>
    private static IEnumerable<string> Tokenize(string text) =>
        text.Split([' ', '\t', '\r', '\n', ',', ';', '\0'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static bool IsGuid(string token) => Guid.TryParse(token, out _);

    /// <summary>
    /// Returns whether the key defines a GUID — a <c>CLSID\{…}</c>-style key.
    /// </summary>
    private static bool IsDefinitionSideKey(RegistryLocation key) =>
        IsGuid(LastSegment(key.KeyPath)) &&
        DefinitionContainers.Contains(ParentSegment(key.KeyPath));

    /// <summary>
    /// Returns whether the value name declares a ProgID-to-CLSID mapping.
    /// </summary>
    private static bool IsProgIdValueName(string valueName) =>
        string.Equals(valueName, "ProgID", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(valueName, "VersionIndependentProgID", StringComparison.OrdinalIgnoreCase);

    private static string LastSegment(string path)
    {
        var index = path.LastIndexOf('\\');
        return index < 0 ? path : path[(index + 1)..];
    }

    private static string ParentSegment(string path)
    {
        var index = path.LastIndexOf('\\');
        return index < 0 ? string.Empty : path[..index].Split('\\').Last();
    }

    /// <summary>
    /// A root to walk, and how deep to walk it.
    /// </summary>
    /// <param name="Location">The root key.</param>
    /// <param name="Depth">How many levels below the root to visit.</param>
    public readonly record struct RootSpec(RegistryLocation Location, int Depth);
}
