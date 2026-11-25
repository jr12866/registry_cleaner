using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-012 — a stale startup entry.
/// </summary>
/// <remarks>
/// <para>
/// A startup entry is a command line that Windows runs at every logon. When the
/// program behind it is uninstalled, the entry is usually left behind, and the user
/// is met with an error dialog on every single logon.
/// </para>
/// <para>
/// The rule parses the command line properly: quotes are stripped, arguments are
/// removed, and an unquoted path with spaces is taken as a whole rather than being
/// cut at the first space. A path on a network share is reported with reduced
/// confidence, because a share that is not mounted looks exactly like a program that
/// is not installed.
/// </para>
/// </remarks>
public sealed class StaleStartupEntryRule : IRegistryRule
{
    /// <summary>
    /// The keys that hold startup entries.
    /// </summary>
    /// <remarks>
    /// The 32-bit view of <c>HKLM\SOFTWARE\…</c> is the <c>Wow6432Node</c> copy, so
    /// scanning both views covers the 32-bit startup keys without naming them
    /// twice. The per-user key is not redirected, so it is read once.
    /// </remarks>
    private static readonly (RegistryHive Hive, RegistryViewScope View)[] Targets =
    [
        (RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry64),
        (RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry32),
        (RegistryHive.HKEY_CURRENT_USER, RegistryViewScope.Registry64),
    ];

    /// <summary>
    /// The keys under <c>CurrentVersion</c> that hold startup entries.
    /// </summary>
    private static readonly string[] StartupKeys =
    [
        "Run",
        "RunOnce",
        "RunOnceEx",
    ];

    /// <inheritdoc />
    public string Id => "R-012";

    /// <inheritdoc />
    public string Name => "Stale startup entry";

    /// <inheritdoc />
    public string Description =>
        "A startup entry runs a program that is no longer installed.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.Startup;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Low;

    /// <inheritdoc />
    public int ConfidenceBaseline => 95;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var (hive, view) in Targets)
        {
            foreach (var startupKey in StartupKeys)
            {
                context.Cancellation.ThrowIfCancellationRequested();

                var key = new RegistryLocation(
                    hive,
                    $@"SOFTWARE\Microsoft\Windows\CurrentVersion\{startupKey}",
                    null,
                    view);

                if (!context.Reader.KeyExists(key))
                {
                    continue;
                }

                foreach (var valueName in context.Reader.GetValueNames(key))
                {
                    context.Cancellation.ThrowIfCancellationRequested();

                    var finding = Evaluate(key, valueName, view, context);

                    if (finding is not null)
                    {
                        yield return finding;
                    }
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one startup entry.
    /// </summary>
    private Finding? Evaluate(RegistryLocation key, string valueName, RegistryViewScope view, ScanContext context)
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

        // A program that ships with Windows is not residue from an uninstall.
        if (RuleSupport.IsInBoxComponent(context, target, view))
        {
            return null;
        }

        var outcome = RuleSupport.Probe(context, target, view);

        if (outcome.Result == FileProbeResult.Exists)
        {
            return null;
        }

        if (outcome.IsUnverifiable)
        {
            // The path could not be reached: a share that is not mounted, or a drive
            // that is not present. That is a question, not a fact.
            return new Finding(
                Id,
                Id,
                key.WithValue(valueName),
                $"Startup entry '{valueName}' could not be verified",
                "This startup entry runs a program that could not be checked. The program may be on " +
                "a network share or a drive that is not currently connected, so this is reported " +
                "without confidence.",
                $"Startup entry '{valueName}' runs '{target}', which could not be verified.",
                InherentRisk,
                ConfidenceScorer.UnverifiableCap,
                Category);
        }

        return new Finding(
            Id,
            Id,
            key.WithValue(valueName),
            $"Startup entry '{valueName}' runs a program that is gone",
            "This startup entry runs a program that is no longer installed. Windows runs it at every " +
            "logon and reports an error when it fails, and it is the residue of a program that was " +
            "uninstalled.",
            $"Startup entry '{valueName}' runs '{target}', which does not exist.",
            InherentRisk,
            ConfidenceBaseline,
            Category);
    }
}
