using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-008 — an orphaned AppID grouping.
/// </summary>
/// <remarks>
/// <para>
/// An AppID is a grouping. It names a set of COM classes that have to be registered
/// and unregistered together, and it is what DCOM launch permissions and service
/// registrations point at.
/// </para>
/// <para>
/// The shape of the grouping is not what the documentation suggests. On a live
/// machine the classes do not live under the AppID key at all: they are the class
/// registrations whose own <c>AppID</c> value names the grouping. The AppID key
/// itself holds the DCOM configuration — the permissions, the identity the classes
/// run as, the surrogate that hosts them — and nothing else. The rule therefore
/// finds the members through the reference index, which has seen every class
/// registration in the class store.
/// </para>
/// <para>
/// The rule reports a grouping when nothing is left in it: no class names it any
/// more, or the only classes that named it are gone, and it names no service that
/// still exists, no local server, and no other grouping. Permission data on its own
/// is not a reason to keep a grouping whose classes are gone — that data configures
/// classes that no longer exist, and it is exactly what an uninstall leaves behind.
/// </para>
/// <para>
/// The tier is high, and deliberately so. An AppID is referenced by service
/// registration and by DCOM launch permissions, and removing a live one breaks
/// service startup in a way that surfaces as a hung service rather than as an error
/// message (<c>docs/RULES.md</c>, R-008).
/// </para>
/// <para>
/// <b>Scope.</b> Only groupings whose name is a GUID are examined. An AppID may also
/// be named after an executable — <c>Acrobat.exe</c>, <c>audiodg.exe</c> — which is
/// the DCOM local-server form. Those names are bare file names that the system
/// resolves through its own search path, so there is nothing on disk that can be
/// probed, and several of them belong to Windows itself. They are left alone.
/// </para>
/// </remarks>
public sealed class OrphanedAppIdRule : IRegistryRule
{
    private static readonly RegistryViewScope[] Views = [RegistryViewScope.Registry64, RegistryViewScope.Registry32];

    /// <summary>
    /// The values that name a service the grouping depends on.
    /// </summary>
    /// <remarks>
    /// <c>Service</c> and <c>ServiceParameters</c> name the service the classes run
    /// as; <c>LocalService</c> and <c>LocalSystem</c> name it too, in the form DCOM
    /// uses. A grouping whose service is still installed is in use.
    /// </remarks>
    private static readonly string[] ServiceValues =
    [
        "Service",
        "ServiceParameters",
        "LocalService",
        "LocalSystem",
    ];

    /// <summary>
    /// The key that holds the class registrations of the class store.
    /// </summary>
    private const string ClsidContainer = "CLSID";

    /// <inheritdoc />
    public string Id => "R-008";

    /// <inheritdoc />
    public string Name => "Orphaned AppID grouping";

    /// <inheritdoc />
    public string Description =>
        "An AppID grouping whose classes are gone and which nothing depends on.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.ComRegistration;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.High;

    /// <inheritdoc />
    public int ConfidenceBaseline => 75;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var view in Views)
        {
            var root = new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "AppID", null, view);

            if (!context.Reader.KeyExists(root))
            {
                continue;
            }

            foreach (var name in context.Reader.GetSubKeyNames(root))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                if (!RuleSupport.IsGuidName(name))
                {
                    // A grouping named after an executable: the DCOM local-server
                    // form, which this rule does not judge.
                    continue;
                }

                var key = new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, $"AppID\\{name}", null, view);
                var finding = Evaluate(key, name, view, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one AppID grouping.
    /// </summary>
    private Finding? Evaluate(RegistryLocation key, string appIdName, RegistryViewScope view, ScanContext context)
    {
        var references = context.References.GetReferences(appIdName);

        // The classes that name this grouping.
        var members = references
            .Select(Reference => GetClassId(Reference))
            .Where(clsid => clsid is not null)
            .Select(clsid => clsid!.Value)
            .Distinct()
            .ToArray();

        foreach (var member in members)
        {
            if (!IsDeadClass(context, member))
            {
                // The grouping still holds a class that works — or one that cannot be
                // judged — so it is in use.
                return null;
            }
        }

        // Anything else that names the grouping keeps it alive.
        foreach (var reference in references)
        {
            if (GetClassId(reference) is null)
            {
                return null;
            }
        }

        if (NamesLocalServer(context, key))
        {
            return null;
        }

        if (IsAliasOfAnotherGrouping(context, key))
        {
            return null;
        }

        if (NamesLiveService(context, key))
        {
            return null;
        }

        var memberText = members.Length == 0
            ? "no class registration names this AppID"
            : $"the only classes that named it ({string.Join(", ", members.Select(member => member.ToString("B").ToUpperInvariant()))}) are no longer registered";

        return new Finding(
            Id,
            Id,
            key,
            $"AppID {appIdName} groups nothing that is still there",
            "This AppID grouping holds no registered class, names no service that still exists, and " +
            "points at no local server. It is the residue of a program that was uninstalled.",
            $"AppID {appIdName}: {memberText}, no key in the class store references this AppID, and it " +
            "names no service that still exists.",
            InherentRisk,
            ConfidenceBaseline,
            Category);
    }

    /// <summary>
    /// Returns the class a reference to a grouping comes from.
    /// </summary>
    /// <remarks>
    /// A reference from a class registration lives under <c>CLSID\{GUID}</c>; a
    /// reference from anywhere else is not about a member class.
    /// </remarks>
    private static Guid? GetClassId(RegistryLocation location)
    {
        var segments = location.KeyPath.Split('\\');

        if (segments.Length < 2 ||
            !string.Equals(segments[0], ClsidContainer, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return RuleSupport.TryGetGuid(segments[1], out var clsid) ? clsid : null;
    }

    /// <summary>
    /// Returns whether a class is dead.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A class registration that exists is not the same as a class that works. The
    /// class is dead when the file that implements it is gone — and only then: a
    /// class with no server of its own may be a managed class, and a class whose
    /// server cannot be reached may be on a drive that is not plugged in.
    /// </para>
    /// <para>
    /// Both class stores are checked, because the grouping and its classes live in
    /// the same store, and the reference index is keyed by GUID rather than by view.
    /// A class that is not registered in a store says nothing about that store, so
    /// only the stores it is registered in can keep the grouping alive.
    /// </para>
    /// </remarks>
    private static bool IsDeadClass(ScanContext context, Guid clsid)
    {
        var state = ComClassInspector.State(context, clsid);

        // A class that works — or that cannot be judged — keeps the grouping alive.
        // A class that is gone, or whose implementation file is gone, does not.
        return !state.IsAlive;
    }

    /// <summary>
    /// Returns whether the grouping names a local server.
    /// </summary>
    /// <remarks>
    /// The default value of an AppID key holds the name of the server that hosts its
    /// classes. It is a bare name that the system resolves through its own search
    /// path, so it cannot be probed — but its presence means the grouping is not
    /// empty.
    /// </remarks>
    private static bool NamesLocalServer(ScanContext context, RegistryLocation key)
    {
        var server = RuleSupport.GetText(context, key, string.Empty);
        return server is not null;
    }

    /// <summary>
    /// Returns whether the grouping is an alias for another grouping.
    /// </summary>
    private static bool IsAliasOfAnotherGrouping(ScanContext context, RegistryLocation key)
    {
        var alias = RuleSupport.GetText(context, key, "AppID");
        return alias is not null && RuleSupport.TryGetGuid(alias, out _);
    }

    /// <summary>
    /// Returns whether the grouping names a service that still exists.
    /// </summary>
    private static bool NamesLiveService(ScanContext context, RegistryLocation key)
    {
        foreach (var valueName in ServiceValues)
        {
            var service = RuleSupport.GetText(context, key, valueName);

            if (string.IsNullOrWhiteSpace(service))
            {
                continue;
            }

            if (ServiceExists(context, service.Trim()))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns whether a service is registered.
    /// </summary>
    private static bool ServiceExists(ScanContext context, string name)
    {
        foreach (var view in new[] { RegistryViewScope.Registry64, RegistryViewScope.Registry32 })
        {
            var serviceKey = new RegistryLocation(
                RegistryHive.HKEY_LOCAL_MACHINE,
                $@"SYSTEM\CurrentControlSet\Services\{name}",
                null,
                view);

            if (context.Reader.KeyExists(serviceKey))
            {
                return true;
            }
        }

        return false;
    }
}
