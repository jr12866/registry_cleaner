using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-005 — an orphaned CLSID registration.
/// </summary>
/// <remarks>
/// <para>
/// A COM class registration is orphaned when the implementation behind it is gone and
/// nothing uses it.
/// </para>
/// <para>
/// Both halves of that sentence have to be proven. The implementation is resolved by
/// walking the registration chain (<c>InprocServer32</c>, <c>LocalServer32</c>,
/// <c>TreatAs</c>, <c>ProgID</c>), and the "nothing uses it" half comes from the
/// reference index, which has seen every key in the scanned hives (ADR-009). Without
/// the index this rule could not exist: a COM object is very often shared between
/// applications, and a rule that forgot that would break software.
/// </para>
/// <para>
/// The rule also refuses to touch in-box components. A COM server whose file lives
/// under the Windows directory belongs to Windows itself
/// (<c>docs/SAFETY.md</c> §4.3).
/// </para>
/// </remarks>
public sealed class OrphanedClsidRule : IRegistryRule
{
    private static readonly RegistryViewScope[] Views = [RegistryViewScope.Registry64, RegistryViewScope.Registry32];

    /// <inheritdoc />
    public string Id => "R-005";

    /// <inheritdoc />
    public string Name => "Orphaned CLSID registration";

    /// <inheritdoc />
    public string Description =>
        "A COM class registration whose server file is gone and which nothing else references.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.ComRegistration;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Moderate;

    /// <inheritdoc />
    public int ConfidenceBaseline => 85;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var view in Views)
        {
            var root = new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "CLSID", null, view);

            if (!context.Reader.KeyExists(root))
            {
                continue;
            }

            foreach (var name in context.Reader.GetSubKeyNames(root))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                if (!Guid.TryParse(name, out _))
                {
                    // Not a class registration.
                    continue;
                }

                var key = new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, $"CLSID\\{name}", null, view);
                var finding = Evaluate(key, name, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one CLSID registration.
    /// </summary>
    private Finding? Evaluate(RegistryLocation key, string clsidName, ScanContext context)
    {
        var server = ComServerResolver.Resolve(context, key);

        if (server is null)
        {
            // No server could be resolved. A registration with nothing in it at all is
            // residue; one that holds other registration data may be a managed class
            // that has no server of its own, and is left alone.
            if (!IsEmpty(key, context))
            {
                return null;
            }

            if (context.References.IsReferenced(clsidName))
            {
                return null;
            }

            return new Finding(
                Id,
                Id,
                key,
                $"CLSID {clsidName} has no server and no references",
                "This COM class registration is empty: it names no server file, and nothing in the " +
                "scanned hives refers to it. It is the residue of a class that was uninstalled.",
                $"CLSID {clsidName} has no InprocServer32, LocalServer32, TreatAs or ProgID, and no key " +
                "in HKCR, HKLM\\SOFTWARE\\Classes or HKCU\\Software\\Classes references this GUID.",
                InherentRisk,
                70,
                Category);
        }

        // An in-box component is never reported.
        if (RuleSupport.IsInBoxComponent(context, server.Path, key.View))
        {
            return null;
        }

        var outcome = RuleSupport.Probe(context, server.Path, key.View);

        if (outcome.Result == FileProbeResult.Exists)
        {
            return null;
        }

        if (outcome.IsUnverifiable)
        {
            return new Finding(
                Id,
                Id,
                key,
                $"CLSID {clsidName} server could not be verified",
                "This COM class registration points at a server file that could not be checked. The " +
                "file may be on a network share or removable drive that is not currently connected, " +
                "so this is reported without confidence.",
                $"CLSID {clsidName} has {server.Kind} '{server.Path}', which could not be verified.",
                InherentRisk,
                ConfidenceScorer.UnverifiableCap,
                Category);
        }

        // The server is gone. Now the harder question: does anything still use it?
        if (context.References.IsReferenced(clsidName))
        {
            return null;
        }

        return new Finding(
            Id,
            Id,
            key,
            $"CLSID {clsidName} has no remaining references",
            "This COM class registration points at a server file that is no longer installed, and " +
            "nothing in the scanned hives refers to it. It is the residue of a program that was " +
            "uninstalled.",
            $"CLSID {clsidName} has {server.Kind} '{server.Path}' which does not exist, and no key in " +
            "HKCR, HKLM\\SOFTWARE\\Classes or HKCU\\Software\\Classes references this GUID.",
            InherentRisk,
            ConfidenceBaseline,
            Category);
    }

    /// <summary>
    /// Returns whether the registration holds nothing at all.
    /// </summary>
    private static bool IsEmpty(RegistryLocation key, ScanContext context) =>
        context.Reader.GetValueNames(key).Count == 0 &&
        context.Reader.GetSubKeyNames(key).Count == 0;
}
