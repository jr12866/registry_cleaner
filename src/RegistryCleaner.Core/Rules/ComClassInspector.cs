using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules;

/// <summary>
/// What a check found about the implementation behind a COM class registration.
/// </summary>
public enum ComClassLiveness
{
    /// <summary>The class has a server file, and the file is there.</summary>
    Alive,

    /// <summary>The class has a server file, and the file is gone.</summary>
    Missing,

    /// <summary>
    /// The class has a server file, but the file could not be checked — a network share
    /// that is not mounted, removable media that is not inserted.
    /// </summary>
    Unverifiable,

    /// <summary>
    /// No server could be resolved at all. Nothing can be said about such a class:
    /// a managed class has no server file of its own, and treating it as broken is
    /// how a cleaner produces a false positive.
    /// </summary>
    Unknown,
}

/// <summary>
/// The result of checking whether a COM class is still implemented.
/// </summary>
/// <param name="Liveness">What the check found.</param>
/// <param name="Server">The server, when one was resolved.</param>
/// <param name="Registered">Whether the class registration itself exists.</param>
public sealed record ComClassCheck(ComClassLiveness Liveness, ComServerReference? Server, bool Registered)
{
    /// <summary>True when the class's server file is proven to be gone.</summary>
    public bool IsMissing => Liveness == ComClassLiveness.Missing;

    /// <summary>True when the class's server file could not be checked.</summary>
    public bool IsUnverifiable => Liveness == ComClassLiveness.Unverifiable;

    /// <summary>
    /// True when the class is not registered at all — there is no class registration
    /// for it in the class store.
    /// </summary>
    public bool IsUnregistered => !Registered;
}

/// <summary>
/// Checks whether a COM class registration is still backed by a file.
/// </summary>
/// <remarks>
/// <para>
/// Every rule that reasons about a COM class needs the same answer to the same
/// question: is the implementation behind this class still on disk? The class is
/// resolved through <see cref="ComServerResolver"/> — the same chain Windows uses —
/// and the resulting file is probed through the shared file-system probe.
/// </para>
/// <para>
/// The three answers that are not "alive" are kept apart on purpose. A class whose
/// server file is missing is residue. A class whose server file cannot be reached
/// is a question, not an answer, and is reported without confidence. A class with no
/// server at all cannot be judged either way and is left alone.
/// </para>
/// </remarks>
public static class ComClassInspector
{
    /// <summary>
    /// Inspects a COM class in the given registry view.
    /// </summary>
    /// <param name="context">The scan context.</param>
    /// <param name="clsid">The class to inspect.</param>
    /// <param name="view">The registry view to read the class from.</param>
    public static ComClassCheck Inspect(ScanContext context, Guid clsid, RegistryViewScope view)
    {
        var key = new RegistryLocation(
            RegistryHive.HKEY_CLASSES_ROOT,
            $@"CLSID\{clsid:B}",
            null,
            view);

        var registered = context.Reader.KeyExists(key);
        var server = ComServerResolver.Resolve(context, key);

        if (server is null)
        {
            return new ComClassCheck(ComClassLiveness.Unknown, null, registered);
        }

        // An in-box component belongs to Windows itself, and is never reported by any
        // rule (docs/SAFETY.md §4.3).
        if (RuleSupport.IsInBoxComponent(context, server.Path, view))
        {
            return new ComClassCheck(ComClassLiveness.Alive, server, registered);
        }

        var outcome = RuleSupport.Probe(context, server.Path, view);

        var liveness = outcome.Result switch
        {
            FileProbeResult.Exists => ComClassLiveness.Alive,
            FileProbeResult.Unverifiable => ComClassLiveness.Unverifiable,
            _ => ComClassLiveness.Missing,
        };

        return new ComClassCheck(liveness, server, registered);
    }

    /// <summary>
    /// Returns whether a class registration exists in the given view.
    /// </summary>
    /// <remarks>
    /// The reference index cannot answer this: it treats
    /// <c>HKCR\AppID\{…}\CLSID\{…}</c> as a definition, because the key name is a
    /// GUID under a known container — but a class that only survives in an AppID
    /// group is not registered at all.
    /// </remarks>
    public static bool IsRegistered(ScanContext context, Guid clsid, RegistryViewScope view) =>
        context.Reader.KeyExists(new RegistryLocation(
            RegistryHive.HKEY_CLASSES_ROOT,
            $@"CLSID\{clsid:B}",
            null,
            view));

    /// <summary>
    /// Works out whether a class is still there, looking at both class stores.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A COM class lives in one store or the other, and a registration in one of
    /// them does not mean the class is missing. A 32-bit component registers its
    /// class in the 32-bit store while its ProgID may sit in the shared 64-bit one;
    /// reporting that ProgID as an orphan would call a component that is installed
    /// and working residue.
    /// </para>
    /// <para>
    /// So the class is looked for in both stores. It is only gone when it is
    /// registered in neither, and only dead when the file that implements it is
    /// missing in every store it is registered in.
    /// </para>
    /// </remarks>
    /// <param name="context">The scan context.</param>
    /// <param name="clsid">The class to look for.</param>
    public static ComClassState State(ScanContext context, Guid clsid)
    {
        ComServerReference? deadServer = null;

        foreach (var view in new[] { RegistryViewScope.Registry64, RegistryViewScope.Registry32 })
        {
            var check = Inspect(context, clsid, view);

            if (!check.Registered)
            {
                // The class is not in this store. That says nothing about it.
                continue;
            }

            if (check.Liveness != ComClassLiveness.Missing)
            {
                // The class works, or cannot be judged — either way it is not residue.
                return new ComClassState(ComClassStatus.Alive, check.Server);
            }

            deadServer = check.Server;
        }

        return deadServer is null
            ? new ComClassState(ComClassStatus.Gone, null)
            : new ComClassState(ComClassStatus.Dead, deadServer);
    }
}

/// <summary>
/// Whether a class is still there, looked at across both class stores.
/// </summary>
public enum ComClassStatus
{
    /// <summary>The class is not registered in either store.</summary>
    Gone,

    /// <summary>The class is registered, but its implementation file is gone.</summary>
    Dead,

    /// <summary>The class is registered and works — or cannot be judged.</summary>
    Alive,
}

/// <summary>
/// The state of a COM class across both class stores.
/// </summary>
/// <param name="Status">What the check found.</param>
/// <param name="Server">The server, when one was resolved.</param>
public sealed record ComClassState(ComClassStatus Status, ComServerReference? Server)
{
    /// <summary>True when the class is not registered at all.</summary>
    public bool IsGone => Status == ComClassStatus.Gone;

    /// <summary>True when the class is registered but its file is gone.</summary>
    public bool IsDead => Status == ComClassStatus.Dead;

    /// <summary>True when the class works, or cannot be judged.</summary>
    public bool IsAlive => Status == ComClassStatus.Alive;
}
