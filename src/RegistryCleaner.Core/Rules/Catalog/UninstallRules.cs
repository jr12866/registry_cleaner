using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// The shared logic of the stale-uninstall-record rules.
/// </summary>
/// <remarks>
/// <para>
/// An uninstall record is metadata about a program. When the program is gone, the
/// record lingers in Apps &amp; Features and is the single most complained-about
/// category of registry junk.
/// </para>
/// <para>
/// The rule is deliberately conservative. It skips system components, skips sub-features
/// of a product that is still installed, and declines to report anything for which it
/// cannot produce concrete evidence (ADR-015).
/// </para>
/// </remarks>
public abstract class UninstallRuleBase : IRegistryRule
{
    /// <summary>
    /// The path, relative to the hive, that holds uninstall records.
    /// </summary>
    protected const string UninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    /// <summary>
    /// Creates the rule.
    /// </summary>
    protected UninstallRuleBase(
        string id,
        string name,
        string description,
        IReadOnlyList<(RegistryHive Hive, RegistryViewScope View)> targets)
    {
        Id = id;
        Name = name;
        Description = description;
        Targets = targets;
    }

    /// <inheritdoc />
    public string Id { get; }

    /// <inheritdoc />
    public string Name { get; }

    /// <inheritdoc />
    public string Description { get; }

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.StaleApplicationRegistration;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Low;

    /// <inheritdoc />
    public int ConfidenceBaseline => 95;

    /// <summary>The hives and views this rule reads.</summary>
    protected IReadOnlyList<(RegistryHive Hive, RegistryViewScope View)> Targets { get; }

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var (hive, view) in Targets)
        {
            foreach (var finding in ScanTarget(hive, view, context))
            {
                yield return finding;
            }
        }
    }

    /// <summary>
    /// Scans one hive in one view.
    /// </summary>
    private IEnumerable<Finding> ScanTarget(RegistryHive hive, RegistryViewScope view, ScanContext context)
    {
        var root = new RegistryLocation(hive, UninstallPath, null, view);

        if (!context.Reader.KeyExists(root))
        {
            yield break;
        }

        var names = context.Reader.GetSubKeyNames(root);

        foreach (var name in names)
        {
            context.Cancellation.ThrowIfCancellationRequested();

            var key = new RegistryLocation(hive, $"{UninstallPath}\\{name}", null, view);
            var finding = Evaluate(key, hive, view, names, context);

            if (finding is not null)
            {
                yield return finding;
            }
        }
    }

    /// <summary>
    /// Evaluates one uninstall record.
    /// </summary>
    private Finding? Evaluate(
        RegistryLocation key,
        RegistryHive hive,
        RegistryViewScope view,
        IReadOnlyList<string> siblings,
        ScanContext context)
    {
        // SystemComponent = 1 marks a component of the OS or of another product.
        if (RuleSupport.GetInt(context, key, "SystemComponent") == 1)
        {
            return null;
        }

        // A sub-feature of another product is only interesting when the parent is
        // stale too.
        var parentKeyName = RuleSupport.GetText(context, key, "ParentKeyName");
        if (parentKeyName is not null && !ParentIsStale(key, hive, view, parentKeyName, siblings, context))
        {
            return null;
        }

        var displayName = RuleSupport.GetText(context, key, "DisplayName");

        var installLocation = RuleSupport.GetText(context, key, "InstallLocation");
        var uninstallString = RuleSupport.GetText(context, key, "UninstallString");

        var uninstallTarget = ExecutablePath.Extract(uninstallString, out var isBareName);
        if (isBareName)
        {
            // A bare name is resolved by the shell's search path, so there is nothing
            // on disk to probe.
            uninstallTarget = null;
        }

        var candidates = new List<(string Label, string Path)>();

        if (installLocation is not null)
        {
            candidates.Add(("InstallLocation", installLocation));
        }

        if (uninstallTarget is not null)
        {
            candidates.Add(("uninstall string target", uninstallTarget));
        }

        if (candidates.Count == 0)
        {
            // Nothing to check: no evidence, so no finding (ADR-015).
            return null;
        }

        var missing = new List<string>();
        var unverifiable = new List<string>();
        var present = 0;

        foreach (var (label, path) in candidates)
        {
            var outcome = RuleSupport.Probe(context, path, view);

            switch (outcome.Result)
            {
                case FileProbeResult.Missing:
                    missing.Add($"{label} '{path}' does not exist");
                    break;

                case FileProbeResult.Unverifiable:
                    unverifiable.Add($"{label} '{path}' could not be verified");
                    break;

                default:
                    present++;
                    break;
            }
        }

        if (missing.Count == 0 && unverifiable.Count == 0)
        {
            // The program is still on disk.
            return null;
        }

        // An application registered with the Windows Installer may only need a repair.
        // Its installer record is the proof, so it is not reported as stale.
        if (RuleSupport.GetInt(context, key, "WindowsInstaller") == 1 && HasInstallerRecord(key, context))
        {
            return null;
        }

        var confidence = ComputeConfidence(candidates.Count, missing.Count, present, unverifiable.Count);

        // A record with no DisplayName is malformed rather than stale, and it may be
        // referenced by an installer. It is reported, but not confidently.
        if (displayName is null)
        {
            confidence = ConfidenceScorer.Cap(confidence, 60);
        }

        var facts = missing.Concat(unverifiable).ToList();
        var evidence = string.Join("; ", facts) + ".";
        var summary = displayName is null
            ? "Uninstall record with no display name points at a missing program"
            : $"'{displayName}' is still listed in Apps & Features";

        var explanation = displayName is null
            ? "This uninstall record has no DisplayName and points at files that are no longer " +
              "there. It is reported for awareness only: a record without a name may still be " +
              "referenced by an installer, so the key itself must not be deleted blindly."
            : "This application is still listed in Apps & Features, but the files it points at are " +
              "gone. Removing the record only tidies the list; it cannot affect a running program.";

        return new Finding(
            Id,
            Id,
            key,
            summary,
            explanation,
            evidence,
            InherentRisk,
            confidence,
            Category,
            displayName);
    }

    /// <summary>
    /// Works out how confident the rule is.
    /// </summary>
    /// <remarks>
    /// Both the install directory and the uninstaller being absent is a verified
    /// absence: confidence 95. Anything less than that is weaker, because the program
    /// may simply have moved.
    /// </remarks>
    private static int ComputeConfidence(int candidateCount, int missingCount, int presentCount, int unverifiableCount)
    {
        var confidence = candidateCount == 2 && missingCount == 2 && presentCount == 0
            ? 95
            : 65;

        if (unverifiableCount > 0)
        {
            confidence = ConfidenceScorer.Cap(confidence, ConfidenceScorer.UnverifiableCap);
        }

        return confidence;
    }

    /// <summary>
    /// Returns whether the parent of a sub-feature is itself stale.
    /// </summary>
    private bool ParentIsStale(
        RegistryLocation key,
        RegistryHive hive,
        RegistryViewScope view,
        string parentKeyName,
        IReadOnlyList<string> siblings,
        ScanContext context)
    {
        var parentName = siblings.FirstOrDefault(name =>
            string.Equals(name.Trim('{', '}'), parentKeyName.Trim('{', '}'), StringComparison.OrdinalIgnoreCase));

        if (parentName is null)
        {
            // The parent record is gone. The sub-feature is then residue too, but
            // without the parent there is nothing to compare against, so the finding
            // is made at the lower confidence.
            return true;
        }

        var parentKey = new RegistryLocation(hive, $"{UninstallPath}\\{parentName}", null, view);

        var parentPaths = new List<string>();
        var parentInstall = RuleSupport.GetText(context, parentKey, "InstallLocation");
        if (parentInstall is not null)
        {
            parentPaths.Add(parentInstall);
        }

        var parentUninstall = RuleSupport.GetText(context, parentKey, "UninstallString");
        var parentTarget = ExecutablePath.Extract(parentUninstall, out var parentIsBare);
        if (!parentIsBare && parentTarget is not null)
        {
            parentPaths.Add(parentTarget);
        }

        if (parentPaths.Count == 0)
        {
            return false;
        }

        return parentPaths.All(path => RuleSupport.Probe(context, path, view).IsMissing);
    }

    /// <summary>
    /// Returns whether the Windows Installer holds a record for this product.
    /// </summary>
    /// <remarks>
    /// The installer stores a product under a squished form of its product code, and
    /// per-user installs live under the user data tree keyed by SID. Both are checked.
    /// </remarks>
    private bool HasInstallerRecord(RegistryLocation key, ScanContext context)
    {
        var keyName = key.KeyPath.Split('\\').Last();
        if (!InstallerProductCode.TrySquish(keyName, out var squished))
        {
            return false;
        }

        var productRoots = new[]
        {
            new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, $@"SOFTWARE\Classes\Installer\Products\{squished}", null, RegistryViewScope.Registry64),
            new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, $@"SOFTWARE\Classes\Installer\Products\{squished}", null, RegistryViewScope.Registry32),
            new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, $@"Software\Classes\Installer\Products\{squished}", null, RegistryViewScope.Registry64),
        };

        foreach (var productRoot in productRoots)
        {
            if (context.Reader.KeyExists(productRoot))
            {
                return true;
            }
        }

        // Per-user installs are recorded under the user data tree, one product folder
        // per SID.
        var userData = new RegistryLocation(
            RegistryHive.HKEY_LOCAL_MACHINE,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData",
            null,
            RegistryViewScope.Registry64);

        foreach (var sid in context.Reader.GetSubKeyNames(userData))
        {
            var product = new RegistryLocation(
                RegistryHive.HKEY_LOCAL_MACHINE,
                $@"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\{sid}\Products\{squished}",
                null,
                RegistryViewScope.Registry64);

            if (context.Reader.KeyExists(product))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>
/// R-001 — a stale uninstall record in the 64-bit view of the machine-wide hive.
/// </summary>
public sealed class StaleUninstallRecord64Rule : UninstallRuleBase
{
    /// <summary>Creates the rule.</summary>
    public StaleUninstallRecord64Rule()
        : base(
            "R-001",
            "Stale uninstall record (64-bit)",
            "A machine-wide uninstall record whose install directory and uninstaller are both gone.",
            [(RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry64)])
    {
    }
}

/// <summary>
/// R-002 — a stale uninstall record in the 32-bit view of the machine-wide hive.
/// </summary>
public sealed class StaleUninstallRecord32Rule : UninstallRuleBase
{
    /// <summary>Creates the rule.</summary>
    public StaleUninstallRecord32Rule()
        : base(
            "R-002",
            "Stale uninstall record (32-bit)",
            "A machine-wide uninstall record registered by a 32-bit application, whose files are gone.",
            [(RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry32)])
    {
    }
}

/// <summary>
/// R-003 — a stale uninstall record for the current user.
/// </summary>
public sealed class StaleUninstallRecordPerUserRule : UninstallRuleBase
{
    /// <summary>Creates the rule.</summary>
    public StaleUninstallRecordPerUserRule()
        : base(
            "R-003",
            "Stale uninstall record (per-user)",
            "A per-user uninstall record whose install directory and uninstaller are both gone.",
            [
                (RegistryHive.HKEY_CURRENT_USER, RegistryViewScope.Registry64),
                (RegistryHive.HKEY_CURRENT_USER, RegistryViewScope.Registry32),
            ])
    {
    }
}
