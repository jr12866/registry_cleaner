using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-020 — a stale policy startup entry.
/// </summary>
/// <remarks>
/// <para>
/// The Group Policy subtree holds startup entries that an administrator pushes to the
/// machines of an organisation. The detection is the same as R-012's: the command line
/// is parsed, the executable is extracted, and the executable is probed.
/// </para>
/// <para>
/// What differs is what a missing target means. A policy entry usually points at a
/// domain share, and a share that is not mounted looks exactly like a program that has
/// been uninstalled. A network path is therefore never reported as missing: it is
/// capped at the unverifiable confidence and reported as a path that could not be
/// verified.
/// </para>
/// <para>
/// The Group Policy subtree is on the tool's protected-path list
/// (<c>docs/SAFETY.md</c> §4.1), so the central guard raises every finding of this rule
/// to the critical tier and makes it non-selectable. The rule therefore reports these
/// entries for awareness only: a Group Policy administrator manages them.
/// </para>
/// </remarks>
public sealed class StalePolicyStartupRule : IRegistryRule
{
    /// <summary>
    /// The path of the policy startup key, relative to the hive.
    /// </summary>
    /// <remarks>
    /// The path is built on <see cref="StartupEntries.CurrentVersionPath"/>, which is
    /// where every other startup entry lives, so the two rules cannot drift apart.
    /// </remarks>
    private const string PolicyRunPath = StartupEntries.CurrentVersionPath + @"\Policies\Explorer\Run";

    /// <summary>
    /// The hives the policy startup key is read from.
    /// </summary>
    /// <remarks>
    /// The per-user software tree is not redirected, so the 64-bit view is the whole
    /// story for both hives.
    /// </remarks>
    private static readonly (RegistryHive Hive, RegistryViewScope View)[] Targets =
    [
        (RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry64),
        (RegistryHive.HKEY_CURRENT_USER, RegistryViewScope.Registry64),
    ];

    /// <summary>
    /// The explanation every finding of this rule carries.
    /// </summary>
    private const string ExplanationText =
        "This is a Group Policy startup entry. Group Policy entries are written by an " +
        "administrator and managed centrally, not by this tool: the Group Policy subtree " +
        "is on the tool's protected-path list, so this finding is raised to the critical " +
        "tier and cannot be selected for removal. It is reported for awareness only — a " +
        "Group Policy administrator manages it.";

    /// <inheritdoc />
    public string Id => "R-020";

    /// <inheritdoc />
    public string Name => "Stale policy startup entry";

    /// <inheritdoc />
    public string Description =>
        "A Group Policy startup entry runs a program that is not present. Policy entries " +
        "are set by an administrator and usually point at a domain share, so a network " +
        "target is reported as unverifiable rather than as missing. The Group Policy " +
        "subtree is on the tool's protected-path list, which raises every finding under " +
        "it to the critical tier: these entries are reported for awareness only and " +
        "cannot be selected for removal.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.Startup;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.High;

    /// <inheritdoc />
    public int ConfidenceBaseline => 75;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var (hive, view) in Targets)
        {
            var key = new RegistryLocation(hive, PolicyRunPath, null, view);

            if (!context.Reader.KeyExists(key))
            {
                continue;
            }

            foreach (var valueName in context.Reader.GetValueNames(key))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                var finding = Evaluate(key, valueName, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one policy startup entry.
    /// </summary>
    private Finding? Evaluate(RegistryLocation key, string valueName, ScanContext context)
    {
        var commandLine = RuleSupport.GetText(context, key, valueName);

        if (commandLine is null)
        {
            return null;
        }

        var target = ExecutablePath.Extract(commandLine, out var isBareName);

        if (target is null || isBareName)
        {
            // A bare name is resolved through the system's own search path, so there
            // is nothing on disk that can be missing.
            return null;
        }

        var outcome = RuleSupport.Probe(context, target, key.View);

        if (outcome.Result == FileProbeResult.Exists)
        {
            return null;
        }

        // A network path that is not mounted, and a drive that is not present, both
        // look exactly like a program that is gone. Neither may be stated as missing.
        if (outcome.IsUnverifiable || IsNetworkOrUnmounted(target))
        {
            return new Finding(
                Id,
                Id,
                key.WithValue(valueName),
                $"Policy startup entry '{valueName}' could not be verified",
                ExplanationText,
                $"Policy startup entry '{valueName}' runs '{target}', which could not be " +
                "verified. A network path that cannot be reached is not proof that the " +
                "program is gone.",
                InherentRisk,
                ConfidenceScorer.UnverifiableCap,
                Category);
        }

        return new Finding(
            Id,
            Id,
            key.WithValue(valueName),
            $"Policy startup entry '{valueName}' runs a program that is gone",
            ExplanationText,
            $"Policy startup entry '{valueName}' runs '{target}', which does not exist.",
            InherentRisk,
            ConfidenceBaseline,
            Category);
    }

    /// <summary>
    /// Returns whether a path is on a network share, or on a drive that is not present.
    /// </summary>
    /// <remarks>
    /// A UNC path is a network path by definition. A drive letter is asked about
    /// directly: a mapped network drive is a network path, and a drive that is not
    /// present at all — an unplugged removable disk, say — is just as unable to answer
    /// the question.
    /// </remarks>
    private static bool IsNetworkOrUnmounted(string path)
    {
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return true;
        }

        if (path.Length < 2 || path[1] != ':')
        {
            return false;
        }

        try
        {
            var root = Path.GetPathRoot(path);

            if (string.IsNullOrEmpty(root))
            {
                return false;
            }

            return new DriveInfo(root).DriveType == DriveType.Network;
        }
        catch (ArgumentException)
        {
            // The drive letter is not a drive at all.
            return true;
        }
        catch (IOException)
        {
            // The drive is there but cannot be read, so it cannot answer.
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
    }
}
