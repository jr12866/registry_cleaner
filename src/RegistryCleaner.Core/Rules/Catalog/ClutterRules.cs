using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// The bounded survey that the two clutter rules share.
/// </summary>
/// <remarks>
/// <para>
/// Finding where the registry's bulk lives, and finding the keys that hold nothing at
/// all, both mean walking a part of the registry. Neither may mean walking all of it:
/// the class store alone holds tens of thousands of keys, and a survey that takes
/// minutes is a survey nobody runs.
/// </para>
/// <para>
/// The scope is therefore a fixed set of roots with a depth limit, and both rules use
/// the same one so that the two reports describe the same part of the registry.
/// </para>
/// </remarks>
internal static class ClutterSurvey
{
    /// <summary>
    /// The roots the survey walks, and how deep it goes under each.
    /// </summary>
    /// <remarks>
    /// The class store is read in both views: the 32-bit store is a separate store, and
    /// a value in it is as much bulk as a value in the 64-bit one.
    /// </remarks>
    public static IReadOnlyList<ClutterRoot> Roots { get; } =
    [
        new(RegistryHive.HKEY_CLASSES_ROOT, string.Empty, RegistryViewScope.Registry64, 4),
        new(RegistryHive.HKEY_CLASSES_ROOT, string.Empty, RegistryViewScope.Registry32, 4),
        new(RegistryHive.HKEY_LOCAL_MACHINE, "SOFTWARE", RegistryViewScope.Registry64, 4),
        new(RegistryHive.HKEY_CURRENT_USER, "Software", RegistryViewScope.Registry64, 4),
        new(RegistryHive.HKEY_LOCAL_MACHINE, @"SYSTEM\CurrentControlSet\Control", RegistryViewScope.Registry64, 3),
    ];

    /// <summary>
    /// Enumerates the keys under one root of the survey, to the root's depth limit.
    /// </summary>
    /// <remarks>
    /// The live reader can walk a subtree in one pass, which is the fast path. The
    /// in-memory reader used by the tests walks the whole subtree, so the depth is
    /// applied here.
    /// </remarks>
    public static IReadOnlyList<RegistryLocation> EnumerateKeys(ScanContext context, ClutterRoot root)
    {
        var location = new RegistryLocation(root.Hive, root.Path, null, root.View);

        if (context.Reader is IRegistryTreeWalker walker)
        {
            return walker.EnumerateSubKeys(location, root.Depth, null);
        }

        var rootDepth = Depth(root.Path);

        return context.Reader
            .EnumerateSubKeys(location)
            .Where(key => Depth(key.KeyPath) - rootDepth <= root.Depth)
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

/// <summary>
/// One root of the clutter survey.
/// </summary>
/// <param name="Hive">The hive the root lives in.</param>
/// <param name="Path">The path of the root, relative to the hive.</param>
/// <param name="View">The registry view the root is read from.</param>
/// <param name="Depth">How many levels below the root the survey visits.</param>
internal readonly record struct ClutterRoot(
    RegistryHive Hive,
    string Path,
    RegistryViewScope View,
    int Depth);

/// <summary>
/// R-021 — a large registry value.
/// </summary>
/// <remarks>
/// <para>
/// This rule reports where the registry's bulk lives. It is a report and nothing else:
/// a large value is nearly always a legitimate cache or application state that the
/// owning application maintains itself, and the space it takes is trivial next to the
/// risk of breaking the application that wrote it.
/// </para>
/// <para>
/// The survey is bounded — the class store in both views, the machine-wide and
/// per-user software trees, and the control set — so the rule costs seconds rather
/// than minutes, and so that it says plainly which part of the registry it looked at.
/// </para>
/// </remarks>
public sealed class LargeRegistryValueRule : IRegistryRule
{
    /// <summary>
    /// The size a value has to exceed before it is reported: 512 KB.
    /// </summary>
    public const long ThresholdBytes = 512 * 1024;

    /// <inheritdoc />
    public string Id => "R-021";

    /// <inheritdoc />
    public string Name => "Large registry value";

    /// <inheritdoc />
    public string Description =>
        "A registry value holding more than 512 KB. The survey is bounded: the class " +
        "store in the 64-bit and the 32-bit view, HKLM\\SOFTWARE and HKCU\\Software to " +
        "four levels below the root, and HKLM\\SYSTEM\\CurrentControlSet\\Control to " +
        "three levels. It is a survey of where registry bulk usually lives, not an " +
        "exhaustive sweep of the whole registry.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.Clutter;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Critical;

    /// <inheritdoc />
    public int ConfidenceBaseline => 100;

    /// <inheritdoc />
    /// <remarks>
    /// <para>
    /// The rule is opt-in. The survey costs about half a minute on a reference machine —
    /// it walks a large part of the registry to look at values the tool will not offer
    /// to remove, because the tier is critical and the findings are informational.
    /// </para>
    /// <para>
    /// Asking for it by name (<c>rc scan --rule R-021</c>) is the opt-in, and that is
    /// the only way to pay for it.
    /// </para>
    /// </remarks>
    public bool IsEnabledByDefault => false;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var root in ClutterSurvey.Roots)
        {
            foreach (var key in ClutterSurvey.EnumerateKeys(context, root))
            {
                foreach (var valueName in context.Reader.GetValueNames(key))
                {
                    context.Cancellation.ThrowIfCancellationRequested();

                    var value = context.Reader.GetValue(key.WithValue(valueName));

                    if (value is null || value.Value.ByteSize <= ThresholdBytes)
                    {
                        continue;
                    }

                    yield return BuildFinding(key, valueName, value.Value.ByteSize);
                }
            }
        }
    }

    /// <summary>
    /// Builds the finding for one oversized value.
    /// </summary>
    private Finding BuildFinding(RegistryLocation key, string valueName, long byteSize)
    {
        var size = $"{byteSize / 1024d:0.#} KB";
        var name = valueName.Length == 0 ? "(default value)" : valueName;

        return new Finding(
            Id,
            Id,
            key.WithValue(valueName),
            $"Large registry value '{name}' ({size})",
            "This is informational only. A large registry value is usually a legitimate " +
            "cache or application state that the owning application manages itself, and " +
            "deleting it can break the application that wrote it. The tool reports where " +
            "registry bulk lives; it does not offer to remove it.",
            $"The value '{name}' under {key.Hive}\\{key.KeyPath} holds {size} of data, " +
            "which is more than the 512 KB threshold.",
            InherentRisk,
            ConfidenceBaseline,
            Category,
            EstimatedBytes: byteSize);
    }
}

/// <summary>
/// R-022 — an empty key.
/// </summary>
/// <remarks>
/// <para>
/// An empty key holds nothing, so removing it costs nothing that anyone can measure.
/// But the noise-to-value ratio of a sweep for empty keys is poor, and some
/// applications use an empty key as a marker — the presence of the key is the
/// information, and removing it confuses the application that left it there.
/// </para>
/// <para>
/// The rule is therefore opt-in: it never takes part in a normal scan, and the user has
/// to ask for it by name.
/// </para>
/// </remarks>
public sealed class EmptyKeyRule : IRegistryRule
{
    /// <inheritdoc />
    public string Id => "R-022";

    /// <inheritdoc />
    public string Name => "Empty key";

    /// <inheritdoc />
    public string Description =>
        "A key with no values and no subkeys, found in a bounded survey of the registry: " +
        "the class store in both views, HKLM\\SOFTWARE and HKCU\\Software to four levels " +
        "below the root, and HKLM\\SYSTEM\\CurrentControlSet\\Control to three levels. " +
        "The rule is opt-in — it never takes part in a normal scan, because some " +
        "applications use empty keys as markers.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.Clutter;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Safe;

    /// <inheritdoc />
    public int ConfidenceBaseline => 90;

    /// <summary>
    /// Whether the rule takes part in a normal scan.
    /// </summary>
    /// <remarks>
    /// It does not. The noise-to-value ratio is poor, and some applications use empty
    /// keys as markers, so the rule only runs when the user asks for it by name.
    /// </remarks>
    public bool IsEnabledByDefault => false;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var root in ClutterSurvey.Roots)
        {
            foreach (var key in ClutterSurvey.EnumerateKeys(context, root))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                if (context.Reader.GetValueNames(key).Count > 0 ||
                    context.Reader.GetSubKeyNames(key).Count > 0)
                {
                    continue;
                }

                yield return new Finding(
                    Id,
                    Id,
                    key,
                    $"Empty registry key '{key.KeyPath}'",
                    "Deleting an empty key is harmless in itself — there is nothing in it " +
                    "to lose. But some applications use empty keys as markers, so this " +
                    "rule is opt-in: it never runs unless you ask for it by name.",
                    $"The key {key.Hive}\\{key.KeyPath} has no values and no subkeys.",
                    InherentRisk,
                    ConfidenceBaseline,
                    Category);
            }
        }
    }
}

/// <summary>
/// R-023 — pending file operations.
/// </summary>
/// <remarks>
/// <para>
/// Windows queues the file renames and deletes that an installer asked for, and
/// performs them at the next boot. The queue is left behind in the registry, and it is
/// left behind whether or not the installer finished.
/// </para>
/// <para>
/// This rule reports the queue and how many operations it holds. It never offers to
/// remove it: discarding the queue throws away work that Windows has not done yet, which
/// can leave half-installed files and orphaned directories behind. The queue is also the
/// signal that a reboot is pending, which the tool's own safety guard uses to refuse an
/// apply.
/// </para>
/// <para>
/// The value is on the tool's protected-path list, so the guard raises it to the
/// critical tier as well; the second variant is protected by the rule's own tier. Either
/// way the finding is informational.
/// </para>
/// </remarks>
public sealed class PendingFileOperationsRule : IRegistryRule
{
    /// <summary>
    /// The key that holds the queue.
    /// </summary>
    private const string SessionManagerPath =
        @"SYSTEM\CurrentControlSet\Control\Session Manager";

    /// <summary>
    /// The values that hold a queue of pending operations.
    /// </summary>
    /// <remarks>
    /// The second variant is the one Windows writes for operations that need a
    /// reboot-time session manager rather than the boot-time one.
    /// </remarks>
    private static readonly string[] QueueValues =
    [
        "PendingFileRenameOperations",
        "PendingFileRenameOperations2",
    ];

    /// <inheritdoc />
    public string Id => "R-023";

    /// <inheritdoc />
    public string Name => "Pending file operations";

    /// <inheritdoc />
    public string Description =>
        "A queue of file rename and delete operations that Windows will perform at the " +
        "next boot, typically left behind by an installer. It is reported for awareness " +
        "only: the queue is on the tool's protected-path list, so it cannot be selected " +
        "for removal.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.SystemResidue;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Critical;

    /// <inheritdoc />
    public int ConfidenceBaseline => 100;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        var key = new RegistryLocation(
            RegistryHive.HKEY_LOCAL_MACHINE,
            SessionManagerPath,
            null,
            RegistryViewScope.Registry64);

        if (!context.Reader.KeyExists(key))
        {
            yield break;
        }

        foreach (var valueName in QueueValues)
        {
            context.Cancellation.ThrowIfCancellationRequested();

            var value = context.Reader.GetValue(key.WithValue(valueName));

            if (value is null)
            {
                continue;
            }

            var operations = CountOperations(value.Value);

            yield return new Finding(
                Id,
                Id,
                key.WithValue(valueName),
                $"{operations} pending file {(operations == 1 ? "operation" : "operations")} are queued",
                "These are file rename and delete operations that Windows will perform at " +
                "the next boot, typically left behind by an installer. The tool reports " +
                "them for awareness only: discarding the queue can leave half-installed " +
                "files and orphaned directories behind, and a pending queue also means a " +
                "reboot is pending.",
                $"The value '{valueName}' under " +
                $"{RegistryHive.HKEY_LOCAL_MACHINE}\\{SessionManagerPath} queues " +
                $"{operations} pending file {(operations == 1 ? "operation" : "operations")}.",
                InherentRisk,
                ConfidenceBaseline,
                Category);
        }
    }

    /// <summary>
    /// Counts the operations in a queue.
    /// </summary>
    /// <remarks>
    /// The queue holds a source path and a destination path for every operation, so
    /// two entries make one operation. The destination of a deletion is empty, and an
    /// operation that has been queued but not yet paired is counted on its own.
    /// </remarks>
    private static int CountOperations(RegistryValue value)
    {
        var entries = value.Kind == RegistryValueKind.MultiString
            ? value.AsMultiString()
            : value.AsString()
                .Split('\0', StringSplitOptions.RemoveEmptyEntries);

        return (entries.Count + 1) / 2;
    }
}
