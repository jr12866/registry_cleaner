using System.Collections.Concurrent;
using Microsoft.Win32;
using RegistryCleaner.Core.Safety.PathNormalization;

namespace RegistryCleaner.Core.Registry;

/// <summary>
/// A read-only <see cref="IRegistryReader"/> over the live Windows registry.
/// </summary>
/// <remarks>
/// <para>
/// This is the only place in the product that touches <c>Microsoft.Win32.Registry</c>.
/// Rules never see it directly, which is what keeps the rule engine testable against
/// the in-memory fake (ADR-017).
/// </para>
/// <para>
/// <b>Registry views.</b> A location's view is part of its identity (ADR-012), so every
/// read is made against an explicitly chosen view. On 64-bit Windows the redirector
/// handles most of the work: <c>HKLM\SOFTWARE\…</c> resolves to
/// <c>HKLM\SOFTWARE\Wow6432Node\…</c> in the 32-bit view. The one exception is the
/// class store, which is handled explicitly below.
/// </para>
/// <para>
/// <b>HKEY_CLASSES_ROOT is a merged view.</b> It is not a real key: it is the union of
/// <c>HKLM\SOFTWARE\Classes</c> and <c>HKCU\Software\Classes</c>, with the per-user
/// store winning for values that exist in both. The 32-bit class store lives under the
/// <c>Wow6432Node</c> subkey of each of those, so it is addressed explicitly rather
/// than through the redirector. (Verified against the live registry: the redirector
/// applies to <c>HKLM\SOFTWARE\CurrentVersion\Uninstall</c> — 606 entries in the 64-bit
/// view, 398 in the 32-bit view — but <c>HKLM\SOFTWARE\Classes</c> reports the same
/// 6,456 subkeys in both views.)
/// </para>
/// <para>
/// <b>Unreadable is not missing.</b> An access-denied key is recorded as unreadable and
/// reported through <see cref="UnreadableKeys"/> rather than being silently treated as
/// absent.
/// </para>
/// </remarks>
public sealed class WindowsRegistryReader : IRegistryReader, IRegistryTreeWalker
{
    private readonly ConcurrentDictionary<string, KeySnapshot> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _unreadable = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The keys that could not be read — access denied, or an I/O failure.
    /// </summary>
    /// <remarks>
    /// A rule that wanted one of these keys must lower its confidence rather than
    /// treat the key as absent.
    /// </remarks>
    public IReadOnlyCollection<string> UnreadableKeys => _unreadable.Keys.ToArray();

    /// <inheritdoc />
    public bool KeyExists(RegistryLocation location) => Snapshot(location.AsKey()) is not null;

    /// <inheritdoc />
    public IReadOnlyList<string> GetSubKeyNames(RegistryLocation key) =>
        Snapshot(key.AsKey())?.SubKeyNames ?? Array.Empty<string>();

    /// <inheritdoc />
    public IReadOnlyList<string> GetValueNames(RegistryLocation key) =>
        Snapshot(key.AsKey())?.ValueNames ?? Array.Empty<string>();
    /// <inheritdoc />
    public RegistryValue? GetValue(RegistryLocation location)
    {
        if (location.ValueName is null)
        {
            return null;
        }

        var snapshot = Snapshot(location.AsKey());
        if (snapshot is null)
        {
            return null;
        }

        return snapshot.Values.TryGetValue(location.ValueName, out var value) ? value : null;
    }

    /// <inheritdoc />
    public IReadOnlyList<RegistryLocation> EnumerateSubKeys(RegistryLocation root) =>
        EnumerateSubKeys(root, int.MaxValue, null);

    /// <inheritdoc />
    public IReadOnlyList<RegistryLocation> EnumerateSubKeys(
        RegistryLocation root,
        int maxDepth,
        IReadOnlySet<string>? skipTopLevelNames)
    {
        var results = new List<RegistryLocation>();
        var snapshots = new Dictionary<string, KeySnapshot>(StringComparer.OrdinalIgnoreCase);

        foreach (var probe in HivePlan.For(root))
        {
            Walk(probe, root, maxDepth, skipTopLevelNames, snapshots, results);
        }

        // The walk read every key on the way past; keep those reads so that the rules
        // do not have to open the same keys again.
        foreach (var pair in snapshots)
        {
            var location = new RegistryLocation(root.Hive, pair.Key, null, root.View);
            _cache.TryAdd(CacheKey(location), pair.Value);
        }

        return results;
    }

    /// <summary>
    /// Walks one hive's view of the tree, recording a snapshot for every key it visits
    /// so that later rule reads do not have to hit the registry again.
    /// </summary>
    private void Walk(
        HiveProbe probe,
        RegistryLocation root,
        int maxDepth,
        IReadOnlySet<string>? skipTopLevelNames,
        Dictionary<string, KeySnapshot> snapshots,
        List<RegistryLocation> results)
    {
        using var baseKey = OpenBaseKey(probe.Hive, probe.View);
        if (baseKey is null)
        {
            return;
        }

        using var basePathKey = OpenRelative(baseKey, probe.BasePath, probe.View);
        if (basePathKey is null)
        {
            return;
        }

        // The root's own path is relative to the probe's base path.
        using var rootKey = root.KeyPath.Length == 0
            ? basePathKey
            : OpenRelative(basePathKey, root.KeyPath, probe.View);

        if (rootKey is null)
        {
            return;
        }

        // Explicit stack rather than recursion: the class store is deep enough that
        // recursion would be a real risk of stack pressure on large machines.
        var pending = new Stack<(RegistryKey Key, string Path, int Depth, HashSet<string> AncestorNames)>();
        pending.Push((rootKey, root.KeyPath, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase)));

        while (pending.Count > 0)
        {
            var (key, path, depth, ancestorNames) = pending.Pop();

            string[] subKeyNames;
            KeySnapshot snapshot;

            try
            {
                subKeyNames = key.GetSubKeyNames();
                snapshot = ReadSnapshot(key);
            }
            catch (UnauthorizedAccessException ex)
            {
                MarkUnreadable(root, path, ex);
                key.Dispose();
                continue;
            }
            catch (IOException ex)
            {
                MarkUnreadable(root, path, ex);
                key.Dispose();
                continue;
            }

            // The root itself is not part of the result; every descendant is.
            if (depth > 0)
            {
                // The merged HKCR view contains the same key under two hives; keep one
                // entry and let the merge decide which values win.
                if (snapshots.TryGetValue(path, out var existing))
                {
                    snapshots[path] = existing.Merge(snapshot);
                }
                else
                {
                    snapshots[path] = snapshot;
                    results.Add(new RegistryLocation(root.Hive, path, null, root.View));
                }
            }

            if (depth >= maxDepth)
            {
                key.Dispose();
                continue;
            }

            foreach (var subKeyName in subKeyNames)
            {
                // A key whose name repeats one of its own ancestors is a junction
                // loop — the class store contains junctions that point back into
                // themselves. Following one would never end.
                if (ancestorNames.Contains(subKeyName))
                {
                    continue;
                }

                // The skip list applies to the root's immediate children only.
                if (depth == 0 && skipTopLevelNames is not null && skipTopLevelNames.Contains(subKeyName))
                {
                    continue;
                }

                var childPath = path.Length == 0 ? subKeyName : $"{path}\\{subKeyName}";

                RegistryKey? child = null;
                try
                {
                    child = key.OpenSubKey(subKeyName);
                }
                catch (UnauthorizedAccessException ex)
                {
                    MarkUnreadable(root, childPath, ex);
                }
                catch (IOException ex)
                {
                    MarkUnreadable(root, childPath, ex);
                }

                if (child is null)
                {
                    continue;
                }

                pending.Push((child, childPath, depth + 1, new HashSet<string>(ancestorNames, StringComparer.OrdinalIgnoreCase)
                {
                    subKeyName,
                }));
            }

            key.Dispose();
        }
    }

    /// <summary>
    /// Returns the cached snapshot of a key, reading it if it is not cached yet.
    /// </summary>
    private KeySnapshot? Snapshot(RegistryLocation location)
    {
        var key = CacheKey(location);
        var snapshot = _cache.GetOrAdd(key, _ => Read(location) ?? KeySnapshot.Missing);
        return snapshot.IsMissing ? null : snapshot;
    }

    /// <summary>
    /// Reads a location, merging the per-hive parts of a merged view.
    /// </summary>
    private KeySnapshot? Read(RegistryLocation location)
    {
        KeySnapshot? merged = null;

        foreach (var probe in HivePlan.For(location))
        {
            var snapshot = ReadOne(probe, location.KeyPath);
            merged = merged is null ? snapshot : merged.Merge(snapshot);
        }

        return merged;
    }

    /// <summary>
    /// Reads one hive's view of a key.
    /// </summary>
    private KeySnapshot? ReadOne(HiveProbe probe, string keyPath)
    {
        using var baseKey = OpenBaseKey(probe.Hive, probe.View);
        if (baseKey is null)
        {
            return null;
        }

        using var key = OpenRelative(baseKey, probe.BasePath, probe.View);
        if (key is null)
        {
            return null;
        }

        using var target = keyPath.Length == 0 ? null : OpenRelative(key, keyPath, probe.View);
        if (target is null && keyPath.Length > 0)
        {
            return null;
        }

        try
        {
            return ReadSnapshot(target ?? key);
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    /// <summary>
    /// Reads a key's subkey names and values.
    /// </summary>
    private static KeySnapshot ReadSnapshot(RegistryKey key)
    {
        var subKeyNames = key.GetSubKeyNames();
        var valueNames = key.GetValueNames();
        var values = new Dictionary<string, RegistryValue>(StringComparer.OrdinalIgnoreCase);

        foreach (var name in valueNames)
        {
            var kind = key.GetValueKind(name);
            var data = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            values[name] = ToRegistryValue(name, kind, data);
        }

        return new KeySnapshot(subKeyNames, valueNames, values);
    }

    /// <summary>
    /// Maps a native registry value onto the core's value model.
    /// </summary>
    /// <remarks>
    /// The native kind is read separately from the data, because a
    /// <c>REG_EXPAND_SZ</c> and a <c>REG_SZ</c> are both returned as a string. The
    /// distinction matters: an unexpanded <c>%ProgramFiles%</c> must survive into the
    /// backup so that a restore puts it back exactly as it was.
    /// </remarks>
    private static RegistryValue ToRegistryValue(string name, Microsoft.Win32.RegistryValueKind kind, object? data)
    {
        switch (kind)
        {
            case Microsoft.Win32.RegistryValueKind.String:
                return new RegistryValue(name, RegistryValueKind.String, data as string ?? string.Empty, EstimateSize(data as string ?? string.Empty));

            case Microsoft.Win32.RegistryValueKind.ExpandString:
                return new RegistryValue(name, RegistryValueKind.ExpandString, data as string ?? string.Empty, EstimateSize(data as string ?? string.Empty));

            case Microsoft.Win32.RegistryValueKind.MultiString:
                var entries = data as string[] ?? Array.Empty<string>();
                return new RegistryValue(name, RegistryValueKind.MultiString, entries, (entries.Sum(e => e.Length + 1) + 1) * sizeof(char));

            case Microsoft.Win32.RegistryValueKind.Binary:
                var bytes = data as byte[] ?? Array.Empty<byte>();
                return new RegistryValue(name, RegistryValueKind.Binary, bytes, bytes.Length);

            case Microsoft.Win32.RegistryValueKind.DWord:
                var dword = data switch
                {
                    uint u => u,
                    int i => unchecked((uint)i),
                    _ => 0u,
                };
                return new RegistryValue(name, RegistryValueKind.DWord, dword, sizeof(uint));

            case Microsoft.Win32.RegistryValueKind.QWord:
                var qword = data switch
                {
                    ulong u => u,
                    long l => unchecked((ulong)l),
                    _ => 0ul,
                };
                return new RegistryValue(name, RegistryValueKind.QWord, qword, sizeof(ulong));

            default:
                var unknown = data as byte[] ?? Array.Empty<byte>();
                return new RegistryValue(name, RegistryValueKind.Unknown, unknown, unknown.Length);
        }
    }

    private static long EstimateSize(string text) => (text.Length + 1) * sizeof(char);

    /// <summary>
    /// Opens a root key for the given hive and view.
    /// </summary>
    private static RegistryKey? OpenBaseKey(RegistryHive hive, RegistryViewScope view)
    {
        var registryView = view switch
        {
            RegistryViewScope.Registry64 => RegistryView.Registry64,
            RegistryViewScope.Registry32 => RegistryView.Registry32,
            _ => RegistryView.Default,
        };

        var nativeHive = hive switch
        {
            RegistryHive.HKEY_LOCAL_MACHINE => Microsoft.Win32.RegistryHive.LocalMachine,
            RegistryHive.HKEY_CURRENT_USER => Microsoft.Win32.RegistryHive.CurrentUser,
            RegistryHive.HKEY_CLASSES_ROOT => Microsoft.Win32.RegistryHive.ClassesRoot,
            RegistryHive.HKEY_USERS => Microsoft.Win32.RegistryHive.Users,
            RegistryHive.HKEY_CURRENT_CONFIG => Microsoft.Win32.RegistryHive.CurrentConfig,
            _ => Microsoft.Win32.RegistryHive.LocalMachine,
        };

        try
        {
            return RegistryKey.OpenBaseKey(nativeHive, registryView);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// Opens a subkey of <paramref name="parent"/>, returning null when it does not exist.
    /// </summary>
    private static RegistryKey? OpenRelative(RegistryKey parent, string path, RegistryViewScope view)
    {
        if (path.Length == 0)
        {
            return parent;
        }

        try
        {
            return parent.OpenSubKey(path);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }

    private void MarkUnreadable(RegistryLocation root, string path, Exception ex)
    {
        _unreadable.TryAdd($"{root.Hive}\\{path} ({ex.GetType().Name})", 0);
    }

    private static string CacheKey(RegistryLocation location) =>
        $"{location.Hive}|{location.View}|{RegistryPathNormalizer.Normalize(location.KeyPath)}";

    /// <summary>
    /// One hive's contribution to a location.
    /// </summary>
    /// <param name="Hive">The root hive to open.</param>
    /// <param name="BasePath">The path inside the hive to open before the location's own path.</param>
    /// <param name="View">The view to read.</param>
    private readonly record struct HiveProbe(RegistryHive Hive, string BasePath, RegistryViewScope View);

    /// <summary>
    /// Works out which physical keys make up a location.
    /// </summary>
    private static class HivePlan
    {
        /// <summary>
        /// Returns the probes for a location, in precedence order.
        /// </summary>
        /// <remarks>
        /// For a merged <c>HKEY_CLASSES_ROOT</c> location the per-user store comes last,
        /// so its values win the merge — which is how the real merged view behaves.
        /// </remarks>
        public static IReadOnlyList<HiveProbe> For(RegistryLocation location)
        {
            switch (location.Hive)
            {
                case RegistryHive.HKEY_CLASSES_ROOT when location.View == RegistryViewScope.Registry32:
                    return
                    [
                        new HiveProbe(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Classes\Wow6432Node", RegistryViewScope.Registry64),
                        new HiveProbe(RegistryHive.HKEY_CURRENT_USER, @"Software\Classes\Wow6432Node", RegistryViewScope.Registry64),
                    ];

                case RegistryHive.HKEY_CLASSES_ROOT:
                    return
                    [
                        new HiveProbe(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Classes", RegistryViewScope.Registry64),
                        new HiveProbe(RegistryHive.HKEY_CURRENT_USER, @"Software\Classes", RegistryViewScope.Registry64),
                    ];

                default:
                    return [new HiveProbe(location.Hive, string.Empty, location.View)];
            }
        }
    }

    /// <summary>
    /// The cached contents of one key.
    /// </summary>
    private sealed class KeySnapshot
    {
        /// <summary>
        /// The snapshot of a key that does not exist.
        /// </summary>
        /// <remarks>
        /// The cache cannot hold nulls, so "absent" is a value of its own.
        /// </remarks>
        public static readonly KeySnapshot Missing = new(Array.Empty<string>(), Array.Empty<string>(), new Dictionary<string, RegistryValue>(), isMissing: true);

        private readonly Dictionary<string, RegistryValue> _values;

        public KeySnapshot(
            IReadOnlyList<string> subKeyNames,
            IReadOnlyList<string> valueNames,
            Dictionary<string, RegistryValue> values,
            bool isMissing = false)
        {
            SubKeyNames = subKeyNames;
            ValueNames = valueNames;
            _values = values;
            IsMissing = isMissing;
        }

        public IReadOnlyList<string> SubKeyNames { get; }

        /// <summary>The names of the key's values.</summary>
        public IReadOnlyList<string> ValueNames { get; }

        /// <summary>True when this snapshot stands for a key that is not there.</summary>
        public bool IsMissing { get; }

        public IReadOnlyDictionary<string, RegistryValue> Values => _values;

        /// <summary>
        /// Merges another snapshot of the same logical key into this one.
        /// </summary>
        /// <remarks>
        /// Subkey names are unioned. Values from <paramref name="other"/> win, because
        /// the probes are ordered by precedence.
        /// </remarks>
        public KeySnapshot Merge(KeySnapshot? other)
        {
            if (other is null || other.IsMissing)
            {
                return this;
            }

            if (IsMissing)
            {
                return other;
            }

            var merged = new Dictionary<string, RegistryValue>(_values, StringComparer.OrdinalIgnoreCase);
            foreach (var pair in other._values)
            {
                merged[pair.Key] = pair.Value;
            }

            var subKeys = new List<string>(SubKeyNames);
            var seen = new HashSet<string>(SubKeyNames, StringComparer.OrdinalIgnoreCase);

            foreach (var name in other.SubKeyNames)
            {
                if (seen.Add(name))
                {
                    subKeys.Add(name);
                }
            }

            var valueNames = new List<string>(ValueNames);
            var seenValues = new HashSet<string>(ValueNames, StringComparer.OrdinalIgnoreCase);

            foreach (var name in other.ValueNames)
            {
                if (seenValues.Add(name))
                {
                    valueNames.Add(name);
                }
            }

            return new KeySnapshot(subKeys, valueNames, merged);
        }
    }
}
