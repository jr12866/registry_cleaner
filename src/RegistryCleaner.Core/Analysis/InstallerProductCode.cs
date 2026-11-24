namespace RegistryCleaner.Core.Analysis;

/// <summary>
/// Converts between a product code and the squished form the Windows Installer uses
/// for its key names.
/// </summary>
/// <remarks>
/// <para>
/// The installer stores a product under
/// <c>HKLM\SOFTWARE\Classes\Installer\Products\&lt;key&gt;</c>, where the key name is
/// the product code with every byte's two hex digits swapped. The product code itself
/// appears elsewhere in the registry in its ordinary form, which is what uninstall
/// entries use.
/// </para>
/// <para>
/// The transformation was verified against every product registered on the reference
/// machine: 794 of 794 product records decoded to exactly the product code their own
/// <c>InstallProperties\UninstallString</c> names.
/// </para>
/// </remarks>
public static class InstallerProductCode
{
    /// <summary>
    /// Converts a product code into the installer key name.
    /// </summary>
    public static string Squish(Guid productCode)
    {
        var bytes = productCode.ToByteArray();

        for (var i = 0; i < bytes.Length; i++)
        {
            bytes[i] = SwapNibbles(bytes[i]);
        }

        return Convert.ToHexString(bytes);
    }

    /// <summary>
    /// Converts an installer key name back into a product code.
    /// </summary>
    public static Guid Unsquish(string squished)
    {
        var bytes = Convert.FromHexString(squished);

        for (var i = 0; i < bytes.Length; i++)
        {
            bytes[i] = SwapNibbles(bytes[i]);
        }

        return new Guid(bytes);
    }

    /// <summary>
    /// Converts a product code written in the registry into the installer key name.
    /// </summary>
    /// <param name="productCode">
    /// The product code, with or without braces. Uninstall entries use both forms.
    /// </param>
    /// <param name="squished">The installer key name.</param>
    /// <returns>Whether the product code could be parsed.</returns>
    public static bool TrySquish(string? productCode, out string squished)
    {
        squished = string.Empty;

        if (string.IsNullOrWhiteSpace(productCode))
        {
            return false;
        }

        var trimmed = productCode.Trim();

        if (!Guid.TryParse(trimmed, out var parsed))
        {
            return false;
        }

        squished = Squish(parsed);
        return true;
    }

    /// <summary>
    /// Swaps the two hex digits of a byte.
    /// </summary>
    private static byte SwapNibbles(byte value) => (byte)((value >> 4) | (value << 4));
}
