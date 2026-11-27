using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-014 — an orphaned Windows Installer product record.
/// </summary>
/// <remarks>
/// <para>
/// The Windows Installer keeps a record of every product it has installed: the package
/// it cached, the features that were selected, the components it placed. The record
/// outlives the program in two ways. A program whose files were removed by hand leaves
/// its record behind, and so does a cleanup that emptied the installer cache without
/// removing the records that point into it.
/// </para>
/// <para>
/// Two facts have to hold before a product record may be called residue, and the rule
/// requires both. The first is that the product's cached package is gone — proven
/// gone, not merely unreachable. The second is that the product registers itself
/// nowhere: there is no uninstall record for its product code in any of the uninstall
/// trees, so nothing claims the product is installed.
/// </para>
/// <para>
/// The second condition is what keeps the rule honest. A missing cached package on
/// its own is not an orphan: a product whose package was cleaned out of
/// <c>C:\Windows\Installer</c> is still installed, still listed in Apps &amp; Features,
/// and still needs its record to be repaired or uninstalled. Removing that record
/// would break the product's own maintenance path. The specification for this rule
/// asks for exactly this cross-check — "both must be dead" — and the uninstall trees
/// are where a product's liveness can actually be observed.
/// </para>
/// <para>
/// The shapes the rule reads were confirmed against the live registry rather than
/// taken from the documentation. The install database is not redirected, so it is read
/// in the 64-bit view only; the class store's product registration is shared between
/// the views and is named in the evidence rather than scanned, because it describes
/// the same product as the record being reported. See <c>docs/RULES.md</c>.
/// </para>
/// </remarks>
public sealed class OrphanedInstallerProductRule : IRegistryRule
{
    /// <inheritdoc />
    public string Id => "R-014";

    /// <inheritdoc />
    public string Name => "Orphaned Installer product record";

    /// <inheritdoc />
    public string Description =>
        "A Windows Installer product record whose cached package is gone and which is registered nowhere.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.InstallerDatabase;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Moderate;

    /// <inheritdoc />
    public int ConfidenceBaseline => 85;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        // The registered products are collected once: the answer is the same for every
        // record, and asking the registry eight hundred times for it would cost more
        // than the rule saves.
        var registered = InstallerProducts.RegisteredProductCodes(context);

        var userData = new RegistryLocation(
            RegistryHive.HKEY_LOCAL_MACHINE,
            InstallerProducts.UserDataPath,
            null,
            RegistryViewScope.Registry64);

        if (!context.Reader.KeyExists(userData))
        {
            yield break;
        }

        foreach (var sid in context.Reader.GetSubKeyNames(userData))
        {
            var products = userData with { KeyPath = $"{InstallerProducts.UserDataPath}\\{sid}\\Products" };

            foreach (var squished in context.Reader.GetSubKeyNames(products))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                var key = products with { KeyPath = $"{products.KeyPath}\\{squished}" };
                var finding = Evaluate(key, squished, registered, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one product record.
    /// </summary>
    private Finding? Evaluate(
        RegistryLocation key,
        string squished,
        IReadOnlySet<Guid> registered,
        ScanContext context)
    {
        if (!InstallerProducts.TryGetProductCode(squished, out var productCode))
        {
            // The key name is not a product code, so there is nothing to check the
            // record against, and no evidence to state (ADR-015).
            return null;
        }

        if (registered.Contains(productCode))
        {
            // The product registers itself: it is installed, and it appears in Apps &
            // Features. Its cached package may be gone, but the record is not residue.
            return null;
        }

        var installProperties = key with { KeyPath = $"{key.KeyPath}\\InstallProperties" };

        var package = RuleSupport.GetText(context, installProperties, "LocalPackage");
        if (package is null)
        {
            // No package is named, so there is nothing to probe and nothing to prove.
            return null;
        }

        var outcome = RuleSupport.Probe(context, package, RegistryViewScope.Registry64);

        if (!outcome.IsMissing)
        {
            // The package is still there, or it could not be reached. A package that
            // could not be reached may sit on a share that is not mounted, and that is
            // not evidence of anything (ADR-015).
            return null;
        }

        var displayName = RuleSupport.GetText(context, installProperties, "DisplayName");
        var registration = InstallerProducts.HasProductRegistration(context, squished)
            ? $@"HKLM\{InstallerProducts.ProductRegistrationPath}\{squished}"
            : null;

        var summary = displayName is null
            ? $"Orphaned Installer product record for {productCode:B}"
            : $"Orphaned Installer product record for '{displayName}'";

        var evidence =
            $"Product {productCode:B} has no cached package: '{package}' does not exist, and no uninstall " +
            "record for this product code exists under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\" +
            "Uninstall (64-bit), HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall (32-bit), " +
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall (64-bit) or " +
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall (32-bit). " +
            $"The installer still holds the product record at {key.KeyPath}" +
            (registration is null ? "." : $", and the product registration at {registration}.");

        var explanation =
            "The Windows Installer keeps a record of every product it installs: the package it cached, " +
            "the features that were selected, the components it placed. The cached package of this " +
            "product is gone, and nothing registers the product any more, so the record describes an " +
            "install that no longer exists. It is residue of a program that was uninstalled — or of a " +
            "cleanup that emptied the installer cache without removing the records that point into it.";

        return new Finding(
            Id,
            Id,
            key,
            summary,
            explanation,
            evidence,
            InherentRisk,
            ConfidenceBaseline,
            Category,
            displayName);
    }
}

/// <summary>
/// R-015 — an orphaned Windows Installer component record.
/// </summary>
/// <remarks>
/// <para>
/// The Windows Installer keeps a record of every component it has placed on the
/// machine, in the class store under <c>Installer\Components</c>. The key name carries
/// the packed code of the product the component belongs to, and the packed code of the
/// component itself.
/// </para>
/// <para>
/// A component record is residue when two things hold. The product it belongs to is
/// no longer registered with the installer — there is no product record for its code
/// in either of the product trees — and no remaining feature names it. Either half
/// on its own is not enough: a component whose product is still registered belongs to
/// an install that is still there, and a component that a feature still names is part
/// of an install that is still being described.
/// </para>
/// <para>
/// The rule declines to guess. A key name that cannot be read as a packed code is
/// skipped rather than interpreted (ADR-015), and a cross-check that could not be
/// completed — because a tree could not be read — lowers the confidence rather than
/// the finding.
/// </para>
/// </remarks>
public sealed class OrphanedInstallerComponentRule : IRegistryRule
{
    /// <summary>The component tree, relative to the class store root.</summary>
    private const string ComponentsPath = @"Installer\Components";

    /// <summary>The feature tree, relative to the class store root.</summary>
    private const string FeaturesPath = @"Installer\Features";

    /// <summary>The machine-wide product registration tree, relative to the machine-wide hive.</summary>
    private const string MachineProductPath = @"SOFTWARE\Classes\Installer\Products";

    /// <summary>The per-user product registration tree, relative to the per-user hive.</summary>
    private const string PerUserProductPath = @"Software\Classes\Installer\Products";

    /// <summary>The install database, relative to the machine-wide hive.</summary>
    private const string UserDataPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData";

    /// <summary>The number of hex characters in half of a packed code.</summary>
    private const int HalfLength = 16;

    /// <summary>The number of hex characters in a whole packed code.</summary>
    private const int FullLength = 32;

    /// <summary>The confidence used when one of the cross-checks could not be completed.</summary>
    private const int PartialConfidence = 60;

    /// <inheritdoc />
    public string Id => "R-015";

    /// <inheritdoc />
    public string Name => "Orphaned Installer component record";

    /// <inheritdoc />
    public string Description =>
        "A Windows Installer component record whose product is gone and which no feature references.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.InstallerDatabase;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.High;

    /// <inheritdoc />
    public int ConfidenceBaseline => 70;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        var components = new RegistryLocation(
            RegistryHive.HKEY_CLASSES_ROOT,
            ComponentsPath,
            null,
            RegistryViewScope.Registry64);

        if (!context.Reader.KeyExists(components))
        {
            yield break;
        }

        var state = new InstallerState(ReadProductTrees(context), ReadFeatureTree(context));

        foreach (var name in context.Reader.GetSubKeyNames(components))
        {
            context.Cancellation.ThrowIfCancellationRequested();

            if (!TryReadCodes(name, out var productCode, out var componentCode))
            {
                // The key name is not a packed code, so there is nothing to check the
                // record against and no evidence to state (ADR-015).
                continue;
            }

            if (IsProductRegistered(productCode, state.ProductTrees))
            {
                // The product is still registered with the installer, so the component
                // belongs to an install that is still there.
                continue;
            }

            if (IsReferenced(componentCode, state.Features))
            {
                // A remaining feature still names this component.
                continue;
            }

            var key = components with { KeyPath = $"{ComponentsPath}\\{name}" };
            yield return Evaluate(key, name, productCode, componentCode, state);
        }
    }

    /// <summary>
    /// Builds the finding for one orphaned component record.
    /// </summary>
    /// <param name="key">The component record itself.</param>
    /// <param name="name">The key name the record is stored under.</param>
    /// <param name="productCode">The packed product code the record carries.</param>
    /// <param name="componentCode">The packed component code the record carries.</param>
    /// <param name="state">What the rule learned about the installer database.</param>
    private Finding Evaluate(
        RegistryLocation key,
        string name,
        string productCode,
        string componentCode,
        InstallerState state)
    {
        var product = DescribeProductCode(productCode);

        var unread = state.ProductTrees
            .Where(tree => !tree.Read)
            .Select(tree => tree.Path)
            .ToList();

        if (!state.Features.Read)
        {
            unread.Add(@"HKCR\Installer\Features");
        }

        var confidence = unread.Count == 0
            ? ConfidenceBaseline
            : ConfidenceScorer.Cap(ConfidenceBaseline, PartialConfidence);

        var trees = string.Join(", ", state.ProductTrees.Select(tree => tree.Path));

        var evidence = new List<string>
        {
            $"Installer component record HKCR\\{ComponentsPath}\\{name} belongs to product code " +
            $"{product} and component code {componentCode}.",

            $"No product record for this product code exists under {trees}, and no feature under " +
            "HKCR\\Installer\\Features references this component.",
        };

        if (unread.Count > 0)
        {
            evidence.Add(
                $"The following could not be read: {string.Join(", ", unread)} - the cross-check " +
                "could not be completed there.");
        }

        var summary = $"Orphaned Installer component record for product code {product}";

        var explanation =
            "The Windows Installer keeps a record of every component it places on the machine. " +
            "This record belongs to a product that is no longer registered with the installer, " +
            "and no feature of any remaining install names it any more, so it is residue of an " +
            "install that is gone. Removing the record tidies the installer database; it cannot " +
            "affect a program that is still installed.";

        return new Finding(
            Id,
            Id,
            key,
            summary,
            explanation,
            string.Join(" ", evidence),
            InherentRisk,
            confidence,
            Category);
    }

    /// <summary>
    /// Reads the packed product code and the packed component code out of a key name.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The name is hex characters, optionally followed by a revision suffix. The longer
    /// shape carries the whole packed product code and then the packed component code;
    /// the shorter shape carries the leading half of the packed product code and then
    /// the packed component code.
    /// </para>
    /// <para>
    /// A name that is not hex, or that is too short to hold both codes, is not a
    /// component record as far as this rule is concerned.
    /// </para>
    /// </remarks>
    /// <param name="name">The key name.</param>
    /// <param name="productCode">The packed product code.</param>
    /// <param name="componentCode">The packed component code.</param>
    /// <returns>Whether the name could be read as a component record.</returns>
    private static bool TryReadCodes(string name, out string productCode, out string componentCode)
    {
        productCode = string.Empty;
        componentCode = string.Empty;

        var trimmed = name.Trim();
        if (trimmed.Length == 0)
        {
            return false;
        }

        var hexLength = 0;
        while (hexLength < trimmed.Length && IsHexDigit(trimmed[hexLength]))
        {
            hexLength++;
        }

        if (hexLength < FullLength)
        {
            return false;
        }

        var code = trimmed[..hexLength];

        if (code.Length >= FullLength * 2)
        {
            productCode = code[..FullLength];
            componentCode = code[FullLength..(FullLength * 2)];
        }
        else
        {
            productCode = code[..HalfLength];
            componentCode = code[HalfLength..FullLength];
        }

        return true;
    }

    /// <summary>
    /// Names the product code a component record belongs to.
    /// </summary>
    /// <remarks>
    /// A component record carries only the leading part of its product's packed code,
    /// so the whole code cannot always be recovered. What is known is enough to name
    /// the product; the part that is not known is shown as an ellipsis rather than
    /// guessed at.
    /// </remarks>
    /// <param name="productCode">The packed product code the record carries.</param>
    private static string DescribeProductCode(string productCode)
    {
        var padded = productCode.Length >= FullLength
            ? productCode
            : productCode.PadRight(FullLength, '0');

        try
        {
            var guid = InstallerProductCode.Unsquish(padded);
            var bytes = guid.ToByteArray();

            if (productCode.Length >= FullLength)
            {
                return guid.ToString("B").ToUpperInvariant();
            }

            // Only the first two groups of the code are known.
            var data1 = $"{bytes[3]:X2}{bytes[2]:X2}{bytes[1]:X2}{bytes[0]:X2}";
            var data2 = $"{bytes[5]:X2}{bytes[4]:X2}";

            return $"{{{data1}-{data2}-...}}";
        }
        catch (FormatException)
        {
            // Not hex after all, so the name was not a packed code.
            return productCode;
        }
    }

    /// <summary>
    /// Returns whether the character is a hex digit.
    /// </summary>
    /// <param name="value">The character.</param>
    private static bool IsHexDigit(char value) =>
        (value is >= '0' and <= '9') || (value is >= 'a' and <= 'f') || (value is >= 'A' and <= 'F');

    /// <summary>
    /// Reads the product trees a component record is cross-checked against.
    /// </summary>
    /// <remarks>
    /// The class store holds the product registration, and the install database under
    /// the user data tree holds the installed product. A per-user product registration
    /// is read as well: a product installed for the current user is still installed.
    /// </remarks>
    /// <param name="context">The scan context.</param>
    private static IReadOnlyList<ProductTree> ReadProductTrees(ScanContext context)
    {
        var trees = new List<ProductTree>();

        var machine = new RegistryLocation(
            RegistryHive.HKEY_LOCAL_MACHINE,
            MachineProductPath,
            null,
            RegistryViewScope.Registry64);

        trees.Add(new ProductTree(
            $@"HKLM\{MachineProductPath}",
            context.Reader.KeyExists(machine),
            context.Reader.GetSubKeyNames(machine)));

        var perUser = new RegistryLocation(
            RegistryHive.HKEY_CURRENT_USER,
            PerUserProductPath,
            null,
            RegistryViewScope.Registry64);

        trees.Add(new ProductTree(
            $@"HKCU\{PerUserProductPath}",
            context.Reader.KeyExists(perUser),
            context.Reader.GetSubKeyNames(perUser)));

        var userData = new RegistryLocation(
            RegistryHive.HKEY_LOCAL_MACHINE,
            UserDataPath,
            null,
            RegistryViewScope.Registry64);

        var installed = new List<string>();

        foreach (var sid in context.Reader.GetSubKeyNames(userData))
        {
            var products = userData with { KeyPath = $"{UserDataPath}\\{sid}\\Products" };
            installed.AddRange(context.Reader.GetSubKeyNames(products));
        }

        trees.Add(new ProductTree(
            $@"HKLM\{UserDataPath}\<SID>\Products",
            context.Reader.KeyExists(userData),
            installed));

        return trees;
    }

    /// <summary>
    /// Reads the feature tree, which names the components that are still in use.
    /// </summary>
    /// <param name="context">The scan context.</param>
    private static FeatureTree ReadFeatureTree(ScanContext context)
    {
        var features = new RegistryLocation(
            RegistryHive.HKEY_CLASSES_ROOT,
            FeaturesPath,
            null,
            RegistryViewScope.Registry64);

        return new FeatureTree(
            context.Reader.KeyExists(features),
            context.Reader.GetSubKeyNames(features));
    }

    /// <summary>
    /// Returns whether the product the component belongs to is still registered.
    /// </summary>
    /// <param name="productCode">The packed product code the record carries.</param>
    /// <param name="trees">The product trees.</param>
    private static bool IsProductRegistered(string productCode, IReadOnlyList<ProductTree> trees) =>
        trees
            .SelectMany(tree => tree.Names)
            .Any(name => name.StartsWith(productCode, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Returns whether a remaining feature still names this component.
    /// </summary>
    /// <param name="componentCode">The packed component code the record carries.</param>
    /// <param name="features">The feature tree.</param>
    private static bool IsReferenced(string componentCode, FeatureTree features) =>
        features.Names.Any(name => name.Contains(componentCode, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The state of the installer database, gathered once for the whole scan.
    /// </summary>
    /// <param name="ProductTrees">The product trees, and what each of them holds.</param>
    /// <param name="Features">The feature tree.</param>
    private sealed record InstallerState(
        IReadOnlyList<ProductTree> ProductTrees,
        FeatureTree Features);

    /// <summary>
    /// One product tree, and what it holds.
    /// </summary>
    /// <param name="Path">Where the tree lives, for the evidence string.</param>
    /// <param name="Read">Whether the tree could be read.</param>
    /// <param name="Names">The product records the tree holds.</param>
    private sealed record ProductTree(string Path, bool Read, IReadOnlyList<string> Names);

    /// <summary>
    /// The feature tree, and what it holds.
    /// </summary>
    /// <param name="Read">Whether the tree could be read.</param>
    /// <param name="Names">The feature keys the tree holds.</param>
    private sealed record FeatureTree(bool Read, IReadOnlyList<string> Names);
}
