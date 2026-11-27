using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules;

/// <summary>
/// Where the Windows Installer keeps its product records, and how to ask whether a
/// product is still registered anywhere.
/// </summary>
/// <remarks>
/// <para>
/// The installer writes about a product in two places. The <em>install database</em>
/// lives under <c>HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData</c>,
/// one folder per SID, and holds the product's cached package, its features and its
/// components. The <em>product registration</em> lives in the class store, under
/// <c>HKCR\Installer\Products</c>, and says which product a program is.
/// </para>
/// <para>
/// The shapes here were read from the live registry rather than taken from the
/// documentation, and they are not what the documentation says:
/// </para>
/// <list type="bullet">
///   <item><description>
///     The cached package is named by <c>InstallProperties\LocalPackage</c> — a value
///     inside the product's own key — and never by the class store's record. The
///     class store holds no path at all.
///   </description></item>
///   <item><description>
///     The install database is <em>not</em> redirected: it exists in the 64-bit view
///     and is absent from the 32-bit one. Reading it in both views would report every
///     product twice.
///   </description></item>
///   <item><description>
///     The class store's product registration <em>is</em> shared between the views:
///     the 788 records on the reference machine are the same 788 in both, and no
///     product code appears in more than one SID's database.
///   </description></item>
/// </list>
/// <para>
/// A product is registered as installed by an uninstall record whose key name is its
/// product code. That is the only place the two halves of the installer database meet
/// the rest of the system, so it is what "is this product still installed?" has to be
/// answered from.
/// </para>
/// </remarks>
public static class InstallerProducts
{
    /// <summary>
    /// The install database, relative to the machine-wide hive.
    /// </summary>
    public const string UserDataPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData";

    /// <summary>
    /// The product registration tree, relative to the machine-wide hive.
    /// </summary>
    /// <remarks>
    /// The class store's own path would be <c>HKCR\Installer\Products</c>. The
    /// machine-wide half of it is named here, because the rule reads the machine-wide
    /// hive and the per-user half does not hold product registrations at all.
    /// </remarks>
    public const string ProductRegistrationPath = @"SOFTWARE\Classes\Installer\Products";

    /// <summary>
    /// The uninstall trees, relative to the hive.
    /// </summary>
    private const string UninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    /// <summary>
    /// The trees in which an installed product registers itself.
    /// </summary>
    /// <remarks>
    /// The machine-wide tree is redirected, so the 32-bit view holds a different set of
    /// records. The per-user tree is read in both views for the same reason. Every
    /// product on the reference machine registers itself in one of them — all 800 of
    /// them, in fact — so a product that registers in none of them is not installed.
    /// </remarks>
    private static readonly (RegistryHive Hive, RegistryViewScope View)[] UninstallTrees =
    [
        (RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry64),
        (RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry32),
        (RegistryHive.HKEY_CURRENT_USER, RegistryViewScope.Registry64),
        (RegistryHive.HKEY_CURRENT_USER, RegistryViewScope.Registry32),
    ];

    /// <summary>
    /// Decodes an installer key name into the product code it stands for.
    /// </summary>
    /// <param name="squished">The key name, as the installer wrote it.</param>
    /// <param name="productCode">The product code.</param>
    /// <returns>Whether the name is a product code at all.</returns>
    /// <remarks>
    /// The installer packs a product code into a key name by swapping the two hex
    /// digits of every byte. A name that is not packed that way is not a product
    /// record, and there is nothing to check it against.
    /// </remarks>
    public static bool TryGetProductCode(string squished, out Guid productCode)
    {
        productCode = Guid.Empty;

        if (string.IsNullOrWhiteSpace(squished) || squished.Trim().Length != 32)
        {
            return false;
        }

        try
        {
            productCode = InstallerProductCode.Unsquish(squished.Trim());
            return true;
        }
        catch (FormatException)
        {
            // Not hex, so not a product code.
            return false;
        }
    }

    /// <summary>
    /// Collects the product codes that are registered as installed.
    /// </summary>
    /// <param name="context">The scan context.</param>
    /// <returns>
    /// The product codes that have an uninstall record, in any of the uninstall trees.
    /// </returns>
    /// <remarks>
    /// <para>
    /// An uninstall record for an installer-managed product is keyed by its product
    /// code, and the features of a product get records of their own under the same
    /// code — <c>{X}</c>, <c>{X}_is1</c>, <c>{X}.KB1234567</c>. Those records are what
    /// make a product appear in Apps &amp; Features, and their absence is what "the
    /// product is not installed any more" means.
    /// </para>
    /// <para>
    /// Only the braced form counts, with one exception. An uninstall key that is a
    /// bare GUID — no braces — was not written by the installer: on the reference
    /// machine those belong to Electron applications and to the application
    /// compatibility shim database. They are not product registrations. A bare GUID
    /// that comes with <c>WindowsInstaller = 1</c> is a different matter — that value
    /// says the entry belongs to the Windows Installer, and it counts.
    /// </para>
    /// </remarks>
    public static IReadOnlySet<Guid> RegisteredProductCodes(ScanContext context)
    {
        var codes = new HashSet<Guid>();

        foreach (var (hive, view) in UninstallTrees)
        {
            var root = new RegistryLocation(hive, UninstallPath, null, view);

            foreach (var name in context.Reader.GetSubKeyNames(root))
            {
                if (TryGetBracedProductCode(name, out var code))
                {
                    codes.Add(code);
                    continue;
                }

                if (RuleSupport.TryGetGuid(name, out code) && IsInstallerManaged(context, root, name))
                {
                    codes.Add(code);
                }
            }
        }

        return codes;
    }

    /// <summary>
    /// Returns whether an uninstall entry says it belongs to the Windows Installer.
    /// </summary>
    private static bool IsInstallerManaged(ScanContext context, RegistryLocation root, string name)
    {
        var key = root with { KeyPath = $"{root.KeyPath}\\{name}" };

        return RuleSupport.GetInt(context, key, "WindowsInstaller") == 1;
    }

    /// <summary>
    /// Reads the product code out of an uninstall key name.
    /// </summary>
    /// <param name="name">The key name.</param>
    /// <param name="productCode">The product code, when the name has one.</param>
    /// <returns>
    /// Whether the name begins with a braced product code.
    /// </returns>
    /// <remarks>
    /// The braces are what makes this the installer's form. A bare GUID is not.
    /// </remarks>
    public static bool TryGetBracedProductCode(string name, out Guid productCode)
    {
        productCode = Guid.Empty;

        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        var trimmed = name.Trim();

        if (!trimmed.StartsWith('{'))
        {
            return false;
        }

        var close = trimmed.IndexOf('}');
        if (close <= 0)
        {
            return false;
        }

        return Guid.TryParse(trimmed[..(close + 1)], out productCode);
    }

    /// <summary>
    /// Returns whether a product registration exists in the class store.
    /// </summary>
    /// <param name="context">The scan context.</param>
    /// <param name="squished">The packed product code.</param>
    /// <remarks>
    /// The class store's product tree is shared between the two views, so it is read
    /// once, in the 64-bit view.
    /// </remarks>
    public static bool HasProductRegistration(ScanContext context, string squished) =>
        context.Reader.KeyExists(new RegistryLocation(
            RegistryHive.HKEY_LOCAL_MACHINE,
            $"{ProductRegistrationPath}\\{squished}",
            null,
            RegistryViewScope.Registry64));
}
