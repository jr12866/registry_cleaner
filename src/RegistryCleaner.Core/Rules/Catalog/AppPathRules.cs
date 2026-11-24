using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-004 — a broken App Paths entry.
/// </summary>
/// <remarks>
/// <para>
/// An App Paths entry lets Windows find an application by name. It is used by
/// <c>Start → Run</c>, by the file-open dialog, and by <c>ShellExecute</c>.
/// </para>
/// <para>
/// The rule distinguishes two failures. When the entry points at the wrong place but
/// the program is installed elsewhere, the entry's value is the thing that is wrong.
/// When the program is gone entirely, the whole key is residue. The rule reports the
/// narrower target in the first case, because deleting the key would remove a
/// registration that still works.
/// </para>
/// </remarks>
public sealed class BrokenAppPathRule : IRegistryRule
{
    private static readonly (RegistryHive Hive, RegistryViewScope View)[] Targets =
    [
        (RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry64),
        (RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry32),
        (RegistryHive.HKEY_CURRENT_USER, RegistryViewScope.Registry64),
    ];

    /// <inheritdoc />
    public string Id => "R-004";

    /// <inheritdoc />
    public string Name => "Broken App Paths entry";

    /// <inheritdoc />
    public string Description =>
        "An App Paths entry points at an executable that is no longer where it says it is.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.StaleApplicationRegistration;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Low;

    /// <inheritdoc />
    public int ConfidenceBaseline => 95;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var (hive, view) in Targets)
        {
            var root = new RegistryLocation(
                hive,
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
                null,
                view);

            if (!context.Reader.KeyExists(root))
            {
                continue;
            }

            foreach (var name in context.Reader.GetSubKeyNames(root))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                var key = new RegistryLocation(
                    hive,
                    $@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{name}",
                    null,
                    view);

                var finding = Evaluate(key, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one App Paths entry.
    /// </summary>
    private Finding? Evaluate(RegistryLocation key, ScanContext context)
    {
        // The default value holds the executable path.
        var defaultValue = context.Reader.GetValue(key.WithValue(string.Empty));
        if (defaultValue is null)
        {
            // No path to check: no evidence, so no finding.
            return null;
        }

        var raw = defaultValue.Value.AsString();

        // An App Paths default value is a path, not a command line.
        var target = ExecutablePath.AsPath(raw);

        if (target is null)
        {
            return null;
        }

        var fileName = Path.GetFileName(target);
        if (fileName.Length == 0 || fileName.IndexOfAny(['\\', '/']) >= 0)
        {
            // Not a file name, so there is nothing to probe.
            return null;
        }

        var outcome = RuleSupport.Probe(context, target, key.View);

        if (outcome.Result == FileProbeResult.Exists)
        {
            return null;
        }

        // An entry that points into Windows itself is a component of the operating
        // system, not residue from an application that was uninstalled.
        if (RuleSupport.IsInBoxComponent(context, target, key.View))
        {
            return null;
        }

        var searchPath = RuleSupport.GetText(context, key, "Path");

        if (outcome.IsUnverifiable)
        {
            // The path could not be reached. Say so, and say it weakly.
            return new Finding(
                Id,
                Id,
                key,
                $"App Paths entry for '{key.KeyPath.Split('\\').Last()}' could not be verified",
                "This App Paths entry points at a file that could not be checked. The file may be " +
                "on a network share or removable drive that is not currently connected, so this is " +
                "reported without confidence.",
                $"App Paths entry for '{key.KeyPath.Split('\\').Last()}' points to '{target}', which could not be verified.",
                InherentRisk,
                ConfidenceScorer.UnverifiableCap,
                Category);
        }

        // The file is not where the entry says. If the entry also lists a search
        // directory and the program is in there, only the value is wrong.
        if (searchPath is not null)
        {
            var candidate = Path.Combine(searchPath, fileName);
            var searchOutcome = RuleSupport.Probe(context, candidate, key.View);

            if (searchOutcome.Result == FileProbeResult.Exists)
            {
                return new Finding(
                    Id,
                    Id,
                    key.WithValue(string.Empty),
                    $"App Paths entry for '{key.KeyPath.Split('\\').Last()}' points at the wrong file",
                    "This App Paths entry names a file that is not there, but the program itself is " +
                    "installed under the entry's search path. The value is wrong; the registration " +
                    "is still useful.",
                    $"App Paths entry for '{key.KeyPath.Split('\\').Last()}' points to '{target}', which does not exist, " +
                    $"while '{candidate}' does exist.",
                    InherentRisk,
                    ConfidenceBaseline,
                    Category);
            }
        }

        return new Finding(
            Id,
            Id,
            key,
            $"App Paths entry for '{key.KeyPath.Split('\\').Last()}' points at a missing file",
            "This App Paths entry points at an executable that is no longer installed. Windows keeps " +
            "the entry, and anything that looks the program up by name fails.",
            $"App Paths entry for '{key.KeyPath.Split('\\').Last()}' points to '{target}', which does not exist.",
            InherentRisk,
            ConfidenceBaseline,
            Category);
    }
}
