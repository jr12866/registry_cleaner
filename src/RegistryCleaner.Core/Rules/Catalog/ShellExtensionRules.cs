using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// A registration that points at a COM class.
/// </summary>
/// <param name="Hive">The hive the registration lives in.</param>
/// <param name="Path">The path of the key that holds the registrations.</param>
/// <param name="View">The registry view to read.</param>
public readonly record struct HandlerRoot(RegistryHive Hive, string Path, RegistryViewScope View);

/// <summary>
/// The shared shape of the rules that look for a registration pointing at a COM class
/// whose implementation is gone.
/// </summary>
/// <remarks>
/// <para>
/// Three rules have this shape: the browser helper object (R-009), the shell extension
/// handler (R-010), and the context menu handler (R-011). They differ in where they
/// look and in what they say about what they found, and they agree completely on the
/// part that matters — how a broken handler is recognised.
/// </para>
/// <para>
/// A handler is broken when the class it points at cannot be loaded: either the class
/// is not registered at all, or its server file is gone. A class whose server file
/// cannot be <em>checked</em> is not broken — it is a question, and is reported without
/// confidence rather than as a fact.
/// </para>
/// </remarks>
public abstract class ComHandlerRuleBase : IRegistryRule
{
    /// <inheritdoc />
    public string Id => RuleId;

    /// <summary>The stable rule ID.</summary>
    protected abstract string RuleId { get; }

    /// <inheritdoc />
    public abstract string Name { get; }

    /// <inheritdoc />
    public abstract string Description { get; }

    /// <inheritdoc />
    public abstract FindingCategory Category { get; }

    /// <inheritdoc />
    public abstract RiskTier InherentRisk { get; }

    /// <inheritdoc />
    public abstract int ConfidenceBaseline { get; }

    /// <summary>The registration roots this rule reads.</summary>
    protected abstract IReadOnlyList<HandlerRoot> Roots { get; }

    /// <summary>
    /// The confidence used when the class is not registered at all, rather than
    /// registered with a server file that is gone.
    /// </summary>
    /// <remarks>
    /// "The class is not there" is a weaker claim than "the file that implements the
    /// class is not there", so it earns a lower score.
    /// </remarks>
    protected virtual int UnregisteredConfidence => 70;

    /// <summary>
    /// The subject of a finding, as it reads in a sentence — for example
    /// <c>Shell extension handler</c>.
    /// </summary>
    protected abstract string Subject { get; }

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var root in Roots)
        {
            foreach (var (handler, name) in CollectHandlers(context, root))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                var finding = Evaluate(handler, name, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Collects the registrations under one root.
    /// </summary>
    /// <remarks>
    /// The default is that the registrations are the root's immediate children. A rule
    /// whose registrations sit deeper overrides this.
    /// </remarks>
    protected virtual IEnumerable<(RegistryLocation Location, string Name)> CollectHandlers(
        ScanContext context,
        HandlerRoot root)
    {
        var location = new RegistryLocation(root.Hive, root.Path, null, root.View);

        if (!context.Reader.KeyExists(location))
        {
            yield break;
        }

        foreach (var name in context.Reader.GetSubKeyNames(location))
        {
            yield return (location with { KeyPath = $"{root.Path}\\{name}" }, name);
        }
    }

    /// <summary>
    /// Evaluates one registration.
    /// </summary>
    private Finding? Evaluate(RegistryLocation handler, string handlerName, ScanContext context)
    {
        var clsid = ResolveClassId(handler, handlerName, context);

        if (clsid is null)
        {
            // No class named: there is nothing to check.
            return null;
        }

        var state = ComClassInspector.State(context, clsid.Value);

        if (state.IsAlive)
        {
            // The class loads, cannot be checked, or has no server of its own.
            return null;
        }

        // Nothing else may still be using the class. The registration under
        // examination is excluded: a handler that points at a class is itself a
        // reference to it, and must not vouch for it.
        if (RuleSupport.IsReferencedOutside(context, clsid.Value.ToString("B"), handler.KeyPath))
        {
            return null;
        }

        if (state.IsGone)
        {
            return new Finding(
                Id,
                Id,
                handler,
                $"{Subject} '{handlerName}' points at a class that is not registered",
                $"This {Subject.ToLowerInvariant()} points at a COM class that is not registered in the " +
                "class store, and nothing else refers to that class. It cannot be loaded, and it is the " +
                "residue of a program that was uninstalled.",
                $"{Subject} '{handlerName}' resolves to CLSID {clsid.Value:B}, which is not registered in HKCR, " +
                "HKLM\\SOFTWARE\\Classes or HKCU\\Software\\Classes, and no key in the class store " +
                "references that class.",
                InherentRisk,
                UnregisteredConfidence,
                Category);
        }

        var server = state.Server!;

        return new Finding(
            Id,
            Id,
            handler,
            $"{Subject} '{handlerName}' points at a class whose server is gone",
            $"This {Subject.ToLowerInvariant()} points at a COM class whose implementation file is no " +
            "longer installed, and nothing else refers to that class. Explorer loads it every time a " +
            "folder is opened, and it fails silently each time. It is the residue of a program that " +
            "was uninstalled.",
            $"{Subject} '{handlerName}' resolves to CLSID {clsid.Value:B}, whose {server.Kind} '{server.Path}' " +
            "does not exist, and no key in the class store references that class.",
            InherentRisk,
            ConfidenceBaseline,
            Category);
    }

    /// <summary>
    /// Reads the class a handler points at.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The usual shape is a registration whose default value names the class. But the
    /// shape varies: a registration that is shared between several hosts is named
    /// after its own class, and its default value holds a description instead — the
    /// taskbar's pin-to-taskbar handler is registered under its own class ID with the
    /// value "Taskband Pin".
    /// </para>
    /// <para>
    /// So the default value is read first, and the name of the registration is the
    /// fallback. A name that is not a class ID is not a handler at all.
    /// </para>
    /// </remarks>
    protected virtual Guid? ResolveClassId(RegistryLocation handler, string handlerName, ScanContext context)
    {
        var value = context.Reader.GetValue(handler.WithValue(string.Empty));

        if (value is not null &&
            RuleSupport.TryGetGuid(value.Value.AsString(), out var fromValue))
        {
            return fromValue;
        }

        return RuleSupport.TryGetGuid(handlerName, out var named) ? named : null;
    }
}

/// <summary>
/// R-009 — a broken Browser Helper Object.
/// </summary>
/// <remarks>
/// <para>
/// A BHO is a legacy mechanism that lets a program add itself to a browser. Each
/// browser helper object is registered under a GUID, and the registration points at
/// the COM class that implements it.
/// </para>
/// <para>
/// A BHO whose class is gone contributes nothing but clutter: the browser tries to
/// load it, fails, and moves on. The tier is low because the underlying browser is
/// unaffected by removing a registration whose implementation is already missing.
/// </para>
/// </remarks>
public sealed class BrokenBrowserHelperObjectRule : ComHandlerRuleBase
{
    /// <inheritdoc />
    protected override string RuleId => "R-009";

    /// <inheritdoc />
    public override string Name => "Broken Browser Helper Object";

    /// <inheritdoc />
    public override string Description =>
        "A browser helper object whose COM class is no longer installed.";

    /// <inheritdoc />
    public override FindingCategory Category => FindingCategory.ShellIntegration;

    /// <inheritdoc />
    public override RiskTier InherentRisk => RiskTier.Low;

    /// <inheritdoc />
    public override int ConfidenceBaseline => 90;

    /// <inheritdoc />
    protected override string Subject => "Browser Helper Object";

    /// <inheritdoc />
    protected override IReadOnlyList<HandlerRoot> Roots { get; } =
    [
        new(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", RegistryViewScope.Registry64),
        new(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", RegistryViewScope.Registry32),
        new(RegistryHive.HKEY_CURRENT_USER, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", RegistryViewScope.Registry64),
    ];

    /// <inheritdoc />
    protected override int UnregisteredConfidence => 75;

    /// <summary>
    /// Reads the class a BHO points at.
    /// </summary>
    /// <remarks>
    /// A browser helper object is registered under the GUID of its own class, so the
    /// key name is the class. A registration may also name the class explicitly, in
    /// its default value or in a <c>Clsid</c> value, and the <c>Loader</c> value names
    /// it when the registration is unusual.
    /// </remarks>
    protected override Guid? ResolveClassId(RegistryLocation handler, string handlerName, ScanContext context)
    {
        var defaultValue = context.Reader.GetValue(handler.WithValue(string.Empty));

        if (defaultValue is not null &&
            RuleSupport.TryGetGuid(defaultValue.Value.AsString(), out var fromDefault))
        {
            return fromDefault;
        }

        foreach (var valueName in new[] { "Clsid", "Loader" })
        {
            var text = RuleSupport.GetText(context, handler, valueName);

            if (text is not null && RuleSupport.TryGetGuid(text, out var clsid))
            {
                return clsid;
            }
        }

        return RuleSupport.TryGetGuid(handlerName, out var named) ? named : null;
    }
}

/// <summary>
/// R-010 — a broken shell extension handler.
/// </summary>
/// <remarks>
/// <para>
/// Shell extensions are what make a folder view do something extra: a preview
/// handler, a thumbnail handler, a property sheet. Explorer enumerates them every
/// time a folder is opened, and a broken one usually fails silently.
/// </para>
/// <para>
/// The registrations sit two levels down: <c>shellex</c> holds a category —
/// <c>ContextMenuHandlers</c>, <c>PropertySheetHandlers</c>, <c>CopyHookHandlers</c> —
/// and the category holds the handlers. The context menu handlers are reported by
/// R-011, which reads them directly, so that one broken handler is reported once
/// rather than twice.
/// </para>
/// </remarks>
public sealed class BrokenShellExtensionRule : ComHandlerRuleBase
{
    /// <summary>
    /// The classes whose shell extensions are inspected.
    /// </summary>
    private static readonly string[] ExtensionHosts =
    [
        "*",
        "Directory",
        "Folder",
        "Drive",
        "AllFilesystemObjects",
    ];

    /// <summary>
    /// The category that R-011 reports.
    /// </summary>
    private const string ContextMenuCategory = "ContextMenuHandlers";

    /// <inheritdoc />
    protected override string RuleId => "R-010";

    /// <inheritdoc />
    public override string Name => "Broken shell extension handler";

    /// <inheritdoc />
    public override string Description =>
        "A shell extension handler whose COM class is no longer installed.";

    /// <inheritdoc />
    public override FindingCategory Category => FindingCategory.ShellIntegration;

    /// <inheritdoc />
    public override RiskTier InherentRisk => RiskTier.Moderate;

    /// <inheritdoc />
    public override int ConfidenceBaseline => 85;

    /// <inheritdoc />
    protected override string Subject => "Shell extension handler";

    /// <inheritdoc />
    protected override IReadOnlyList<HandlerRoot> Roots { get; } = BuildRoots();

    /// <summary>
    /// Collects the handlers: the ones under each category, and the ones that sit
    /// directly under <c>shellex</c>.
    /// </summary>
    /// <inheritdoc />
    protected override IEnumerable<(RegistryLocation Location, string Name)> CollectHandlers(
        ScanContext context,
        HandlerRoot root)
    {
        var location = new RegistryLocation(root.Hive, root.Path, null, root.View);

        if (!context.Reader.KeyExists(location))
        {
            yield break;
        }

        foreach (var name in context.Reader.GetSubKeyNames(location))
        {
            if (string.Equals(name, ContextMenuCategory, StringComparison.OrdinalIgnoreCase))
            {
                // R-011 reports the context menu handlers.
                continue;
            }

            if (RuleSupport.IsGuidName(name))
            {
                // A handler that sits directly under "shellex", named after its class.
                yield return (location with { KeyPath = $"{root.Path}\\{name}" }, name);
                continue;
            }

            var category = location with { KeyPath = $"{root.Path}\\{name}" };

            foreach (var handlerName in context.Reader.GetSubKeyNames(category))
            {
                yield return (
                    category with { KeyPath = $"{root.Path}\\{name}\\{handlerName}" },
                    handlerName);
            }
        }
    }

    /// <summary>
    /// Builds the roots: every extension host, in both class stores.
    /// </summary>
    private static IReadOnlyList<HandlerRoot> BuildRoots()
    {
        var roots = new List<HandlerRoot>();

        foreach (var host in ExtensionHosts)
        {
            foreach (var view in new[] { RegistryViewScope.Registry64, RegistryViewScope.Registry32 })
            {
                roots.Add(new HandlerRoot(RegistryHive.HKEY_CLASSES_ROOT, $@"{host}\shellex", view));
            }
        }

        return roots;
    }
}

/// <summary>
/// R-011 — a broken context menu handler.
/// </summary>
/// <remarks>
/// <para>
/// A context menu handler is the entry that appears in the right-click menu of a
/// file or a folder background. It is a shell extension like any other, but it is
/// worth its own rule: a missing context menu handler is a very common cause of
/// "right-click is slow", which makes it one of the more useful findings a cleaner
/// can offer.
/// </para>
/// </remarks>
public sealed class BrokenContextMenuHandlerRule : ComHandlerRuleBase
{
    /// <inheritdoc />
    protected override string RuleId => "R-011";

    /// <inheritdoc />
    public override string Name => "Broken context menu handler";

    /// <inheritdoc />
    public override string Description =>
        "A context menu handler whose COM class is no longer installed.";

    /// <inheritdoc />
    public override FindingCategory Category => FindingCategory.ShellIntegration;

    /// <inheritdoc />
    public override RiskTier InherentRisk => RiskTier.Moderate;

    /// <inheritdoc />
    public override int ConfidenceBaseline => 85;

    /// <inheritdoc />
    protected override string Subject => "Context menu handler";

    /// <inheritdoc />
    protected override IReadOnlyList<HandlerRoot> Roots { get; } =
    [
        new(RegistryHive.HKEY_CLASSES_ROOT, @"*\shellex\ContextMenuHandlers", RegistryViewScope.Registry64),
        new(RegistryHive.HKEY_CLASSES_ROOT, @"*\shellex\ContextMenuHandlers", RegistryViewScope.Registry32),
        new(RegistryHive.HKEY_CLASSES_ROOT, @"Directory\Background\shellex\ContextMenuHandlers", RegistryViewScope.Registry64),
        new(RegistryHive.HKEY_CLASSES_ROOT, @"Directory\Background\shellex\ContextMenuHandlers", RegistryViewScope.Registry32),
    ];
}
