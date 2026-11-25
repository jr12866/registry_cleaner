using System.Text.RegularExpressions;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-006 — an orphaned ProgID.
/// </summary>
/// <remarks>
/// <para>
/// A ProgID is the friendly name of a COM class: <c>Contoso.Widget.Document</c> is
/// what an application calls, and it is the registry that turns that name into a
/// class. When the program behind it is uninstalled, the ProgID is often left behind
/// too.
/// </para>
/// <para>
/// The rule needs two things to be true before it reports anything, and it refuses to
/// report without both:
///
/// <list type="number">
///   <item><description>
///     The class behind the ProgID is gone. Either the class is not registered at all,
///     or its server file is no longer on disk. A ProgID whose class still works is
///     a live registration, however unused it looks in the registry: an application
///     may call <c>CreateObject("Contoso.Widget.Document")</c> without ever writing
///     the name into the registry.
///   </description></item>
///   <item><description>
///     Nothing refers to the ProgID. Not an extension's default value, not an
///     <c>OpenWithProgids</c> list, not an application entry, not a live class that
///     declares the name as its own.
///   </description></item>
/// </list>
///
/// <para>
/// Both halves are checkable, so the finding can always state both. The first half is
/// a file-system fact; the second comes from the reference index, which has seen every
/// key in the class store (ADR-009).
/// </para>
/// </remarks>
public sealed class OrphanedProgIdRule : IRegistryRule
{
    private static readonly RegistryViewScope[] Views = [RegistryViewScope.Registry64, RegistryViewScope.Registry32];

    /// <summary>
    /// Matches a ProgID: dotted identifiers, starting with a letter.
    /// </summary>
    /// <remarks>
    /// The same shape the reference index uses, so that the two agree on what a
    /// ProgID is. The pattern alone is not enough to identify one — the class store
    /// holds other dotted top-level keys — so a candidate must also resolve to a
    /// class before it is considered at all.
    /// </remarks>
    private static readonly Regex ProgIdPattern = new(
        @"^[A-Za-z][A-Za-z0-9_\-]*(\.[A-Za-z0-9_\-]+)+$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>
    /// The subkeys that make a ProgID a partner of another program.
    /// </summary>
    /// <remarks>
    /// A ProgID that names an application in <c>SupportedSoftware</c> or
    /// <c>Application</c> is claimed by that application, and the rule leaves it
    /// alone.
    /// </remarks>
    private static readonly string[] PartnerSubKeys = ["SupportedSoftware", "Application"];

    /// <inheritdoc />
    public string Id => "R-006";

    /// <inheritdoc />
    public string Name => "Orphaned ProgID";

    /// <inheritdoc />
    public string Description =>
        "A ProgID whose class is gone and which nothing in the class store refers to.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.ComRegistration;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Moderate;

    /// <inheritdoc />
    public int ConfidenceBaseline => 80;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var view in Views)
        {
            var root = new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, string.Empty, null, view);

            if (!context.Reader.KeyExists(root))
            {
                continue;
            }

            var names = context.Reader.GetSubKeyNames(root);
            var versions = CollectVersionedNames(names, view, context);

            foreach (var name in names)
            {
                context.Cancellation.ThrowIfCancellationRequested();

                if (!ProgIdPattern.IsMatch(name))
                {
                    continue;
                }

                if (versions.Contains(name))
                {
                    // A versioned ProgID — "Contoso.Widget.Document.1" — is the
                    // implementation behind an alias, not an alias itself. Reporting
                    // both would report the same residue twice.
                    continue;
                }

                var key = new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, name, null, view);
                var finding = Evaluate(key, name, view, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Collects the names that another ProgID points at as its current version.
    /// </summary>
    private static HashSet<string> CollectVersionedNames(
        IReadOnlyList<string> names,
        RegistryViewScope view,
        ScanContext context)
    {
        var versions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var name in names)
        {
            var key = new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, name, null, view);
            var current = RuleSupport.GetText(context, key, "CurVer");

            if (!string.IsNullOrWhiteSpace(current))
            {
                versions.Add(current.Trim());
            }
        }

        return versions;
    }

    /// <summary>
    /// Evaluates one ProgID.
    /// </summary>
    private Finding? Evaluate(RegistryLocation key, string progId, RegistryViewScope view, ScanContext context)
    {
        var clsid = ResolveTargetClass(context, key, view);

        if (clsid is null)
        {
            // Not a ProgID registration — a dotted key that names no class. There is
            // nothing to check, so there is nothing to report.
            return null;
        }

        var target = clsid.Value;

        if (IsClaimedByAnotherProgram(context, key, progId, view))
        {
            return null;
        }

        var state = ComClassInspector.State(context, target);

        if (state.IsAlive)
        {
            // The class works, or cannot be judged. Either way the ProgID is a live
            // registration: an application may call it by name without ever writing
            // the name into the registry.
            return null;
        }

        if (state.IsGone)
        {
            return new Finding(
                Id,
                Id,
                key,
                $"ProgID '{progId}' points at a class that is not registered",
                "This ProgID names a COM class that is not registered in the class store, and " +
                "nothing refers to the ProgID. Applications that ask for it by name get nothing " +
                "back. It is the residue of a program that was uninstalled.",
                $"ProgID '{progId}' points at CLSID {target:B}, which is not registered in HKCR, " +
                "HKLM\\SOFTWARE\\Classes or HKCU\\Software\\Classes, and no key in the class store " +
                "references this ProgID.",
                InherentRisk,
                ConfidenceBaseline,
                Category);
        }

        var server = state.Server!;

        return new Finding(
            Id,
            Id,
            key,
            $"ProgID '{progId}' points at a class whose server is gone",
            "This ProgID names a COM class whose implementation file is no longer installed, and " +
            "nothing refers to the ProgID. The name resolves to a class that cannot be loaded, " +
            "so it is the residue of a program that was uninstalled.",
            $"ProgID '{progId}' points at CLSID {target:B}, whose {server.Kind} '{server.Path}' does " +
            "not exist, and no key in the class store references this ProgID.",
            InherentRisk,
            ConfidenceBaseline,
            Category);
    }

    /// <summary>
    /// Resolves the class a ProgID names.
    /// </summary>
    /// <remarks>
    /// Two shapes exist. The common one is a <c>CLSID</c> subkey whose default value
    /// is the class. The versioned one points at its current version through
    /// <c>CurVer</c>, and the class is named by that version's own <c>CLSID</c> subkey.
    /// </remarks>
    private static Guid? ResolveTargetClass(ScanContext context, RegistryLocation key, RegistryViewScope view)
    {
        var direct = ReadClassId(context, $"{key.KeyPath}\\CLSID", view);

        if (direct is not null)
        {
            return direct;
        }

        var current = RuleSupport.GetText(context, key, "CurVer");

        if (string.IsNullOrWhiteSpace(current))
        {
            return null;
        }

        return ReadClassId(context, $"{current.Trim()}\\CLSID", view);
    }

    /// <summary>
    /// Reads the class a <c>CLSID</c> subkey names.
    /// </summary>
    private static Guid? ReadClassId(ScanContext context, string keyPath, RegistryViewScope view)
    {
        var value = context.Reader.GetValue(
            new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, keyPath, string.Empty, view));

        if (value is null)
        {
            return null;
        }

        return RuleSupport.TryGetGuid(value.Value.AsString(), out var clsid) ? clsid : null;
    }

    /// <summary>
    /// Returns whether the ProgID is claimed by something that is still there.
    /// </summary>
    /// <remarks>
    /// Four things can keep a ProgID alive: an extension that names it, an
    /// application entry that names it, a class that declares the name as its own,
    /// and a persistent handler or partner application recorded under the ProgID
    /// itself.
    /// </remarks>
    private static bool IsClaimedByAnotherProgram(
        ScanContext context,
        RegistryLocation key,
        string progId,
        RegistryViewScope view)
    {
        // An extension's default value, an OpenWithProgids list, an application
        // entry: anything that mentions the ProgID by name.
        if (context.References.GetProgIdReferences(progId).Count > 0)
        {
            return true;
        }

        // A class that declares this ProgID as its own name. Only a class that is
        // still alive counts: a class whose server file is gone is itself residue,
        // and it must not vouch for the ProgID that points at it.
        var declaring = context.References.GetClsidForProgId(progId);

        if (declaring is not null &&
            Guid.TryParse(declaring, out var declaringGuid) &&
            ComClassInspector.Inspect(context, declaringGuid, view).Liveness == ComClassLiveness.Alive)
        {
            return true;
        }

        // A persistent add handler that is still registered.
        var handler = RuleSupport.GetText(context, key, "PersistentAddHandlerRegistered");

        if (handler is not null &&
            RuleSupport.TryGetGuid(handler, out var handlerGuid) &&
            ComClassInspector.Inspect(context, handlerGuid, view).Liveness == ComClassLiveness.Alive)
        {
            return true;
        }

        // A partner application recorded under the ProgID.
        foreach (var partner in PartnerSubKeys)
        {
            if (context.Reader.GetSubKeyNames(key).Contains(partner, StringComparer.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
