using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-013 — a stale StartupApproved entry.
/// </summary>
/// <remarks>
/// <para>
/// Windows records the user's decision about every startup entry — enabled or
/// disabled — under the entry's own name, in the <c>StartupApproved</c> key. The
/// record is administrative metadata: it says whether the entry should run, and
/// nothing more.
/// </para>
/// <para>
/// When the entry itself is deleted — usually because the program was uninstalled —
/// the record stays behind. It is pure residue: it approves an entry that does not
/// exist, and it will never be read again.
/// </para>
/// <para>
/// The rule therefore checks each approval record against the startup entry it
/// names. The mapping is the shape Windows actually uses, which was confirmed
/// against the live registry rather than assumed:
///
/// <list type="bullet">
///   <item><description>
///     <c>StartupApproved\Run</c> approves the Run key of the same hive and view.
///   </description></item>
///   <item><description>
///     <c>StartupApproved\Run32</c> approves the Run key of the same hive in the
///     other view — for the machine-wide tree, the <c>Wow6432Node</c> copy, which is
///     a different set of entries.
///   </description></item>
///   <item><description>
///     <c>StartupApproved\StartupFolder</c> approves a file in the Startup folder.
///   </description></item>
/// </list>
///
/// <para>
/// An unknown category is left alone: there is no evidence to state about it.
/// </para>
/// </remarks>
public sealed class StaleStartupApprovedRule : IRegistryRule
{
    /// <summary>
    /// The path of the approval keys, relative to the hive.
    /// </summary>
    private const string ApprovalPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

    /// <summary>
    /// The approval trees that are read.
    /// </summary>
    /// <remarks>
    /// The per-user tree is read in the 64-bit view only: the per-user software key
    /// is not redirected, so the 32-bit view is the same key and would report the
    /// same records twice. The machine-wide tree is a real key in the 64-bit view.
    /// </remarks>
    private static readonly (RegistryHive Hive, RegistryViewScope View)[] ApprovalTrees =
    [
        (RegistryHive.HKEY_CURRENT_USER, RegistryViewScope.Registry64),
        (RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry64),
    ];

    private readonly IReadOnlyList<string> _startupFolders;

    /// <summary>
    /// Creates the rule.
    /// </summary>
    /// <param name="startupFolders">
    /// The folders the Startup approvals refer to. Defaults to the per-user and
    /// the machine-wide Startup folders.
    /// </param>
    public StaleStartupApprovedRule(IEnumerable<string>? startupFolders = null)
    {
        _startupFolders = (startupFolders ?? DefaultStartupFolders()).ToArray();
    }

    /// <inheritdoc />
    public string Id => "R-013";

    /// <inheritdoc />
    public string Name => "Stale StartupApproved entry";

    /// <inheritdoc />
    public string Description =>
        "A startup approval record for an entry that no longer exists.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.Startup;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Low;

    /// <inheritdoc />
    public int ConfidenceBaseline => 90;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var (hive, view) in ApprovalTrees)
        {
            var root = new RegistryLocation(hive, ApprovalPath, null, view);

            if (!context.Reader.KeyExists(root))
            {
                continue;
            }

            foreach (var category in context.Reader.GetSubKeyNames(root))
            {
                var key = root with { KeyPath = $"{ApprovalPath}\\{category}" };

                foreach (var valueName in context.Reader.GetValueNames(key))
                {
                    context.Cancellation.ThrowIfCancellationRequested();

                    var finding = Evaluate(key, category, valueName, hive, view, context);

                    if (finding is not null)
                    {
                        yield return finding;
                    }
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one approval record.
    /// </summary>
    private Finding? Evaluate(
        RegistryLocation key,
        string category,
        string valueName,
        RegistryHive hive,
        RegistryViewScope view,
        ScanContext context)
    {
        if (string.Equals(category, "Run", StringComparison.OrdinalIgnoreCase))
        {
            return EvaluateRun(key, valueName, hive, view, context);
        }

        if (string.Equals(category, "Run32", StringComparison.OrdinalIgnoreCase))
        {
            return EvaluateRun(key, valueName, hive, OtherView(view), context);
        }

        if (string.Equals(category, "StartupFolder", StringComparison.OrdinalIgnoreCase))
        {
            return EvaluateStartupFolder(key, valueName, context);
        }

        // An unknown category: there is nothing to check it against, and a finding
        // without evidence may not be produced (ADR-015).
        return null;
    }

    /// <summary>
    /// Evaluates an approval record for a Run key entry.
    /// </summary>
    private Finding? EvaluateRun(
        RegistryLocation key,
        string valueName,
        RegistryHive hive,
        RegistryViewScope view,
        ScanContext context)
    {
        if (StartupEntries.HasEntry(context, hive, view, valueName))
        {
            // The entry it approves is still there.
            return null;
        }

        return new Finding(
            Id,
            Id,
            key.WithValue(valueName),
            $"Startup approval for '{valueName}' has no startup entry",
            "Windows keeps a record of whether each startup entry is enabled, under the name of the " +
            "entry itself. The entry is gone, so the record approves nothing. It is residue from a " +
            "program that was uninstalled.",
            $"The startup approval record '{valueName}' has no matching value in " +
            $"{hive}\\{StartupEntries.RunPath} [{view}]; the startup entry it approves no longer exists.",
            InherentRisk,
            ConfidenceBaseline,
            Category);
    }

    /// <summary>
    /// Evaluates an approval record for a Startup folder file.
    /// </summary>
    private Finding? EvaluateStartupFolder(RegistryLocation key, string valueName, ScanContext context)
    {
        if (_startupFolders.Count == 0)
        {
            // No folder to check against: no evidence.
            return null;
        }

        foreach (var folder in _startupFolders)
        {
            var candidate = Combine(folder, valueName);

            if (candidate is null)
            {
                continue;
            }

            var outcome = RuleSupport.Probe(context, candidate);

            if (outcome.Result == FileProbeResult.Exists)
            {
                // The file it approves is still there.
                return null;
            }
        }

        return new Finding(
            Id,
            Id,
            key.WithValue(valueName),
            $"Startup approval for '{valueName}' has no file",
            "Windows keeps a record of whether each Startup folder item is enabled, under the name of " +
            "the item itself. The item is gone, so the record approves nothing. It is residue from a " +
            "program that was uninstalled.",
            $"The startup approval record '{valueName}' has no matching file in the Startup folder " +
            $"({string.Join(", ", _startupFolders)}).",
            InherentRisk,
            ConfidenceBaseline,
            Category);
    }

    /// <summary>
    /// Joins a folder and a file name, or returns null when the name cannot be one.
    /// </summary>
    private static string? Combine(string folder, string name)
    {
        try
        {
            if (Path.IsPathRooted(name))
            {
                // A record may name the item by its full path.
                return name;
            }

            return Path.Combine(folder, name);
        }
        catch (ArgumentException)
        {
            // A name that cannot be a path at all.
            return null;
        }
    }

    /// <summary>
    /// Returns the other registry view.
    /// </summary>
    private static RegistryViewScope OtherView(RegistryViewScope view) => view switch
    {
        RegistryViewScope.Registry64 => RegistryViewScope.Registry32,
        RegistryViewScope.Registry32 => RegistryViewScope.Registry64,
        _ => RegistryViewScope.Default,
    };

    /// <summary>
    /// The Startup folders: the per-user one and the machine-wide one.
    /// </summary>
    private static IEnumerable<string> DefaultStartupFolders()
    {
        var folders = new List<string>();

        foreach (var special in new[]
                 {
                     Environment.SpecialFolder.Startup,
                     Environment.SpecialFolder.CommonStartup,
                 })
        {
            var path = Environment.GetFolderPath(special);

            if (path.Length > 0 && !folders.Contains(path, StringComparer.OrdinalIgnoreCase))
            {
                folders.Add(path);
            }
        }

        return folders;
    }
}
