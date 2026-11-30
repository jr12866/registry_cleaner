namespace RegistryCleaner.Core.Registry;

/// <summary>
/// One hive's contribution to a location.
/// </summary>
/// <param name="Hive">The root hive to open.</param>
/// <param name="BasePath">The path inside the hive to open before the location's own path.</param>
/// <param name="View">The view to read or write in.</param>
internal readonly record struct RegistryHiveProbe(RegistryHive Hive, string BasePath, RegistryViewScope View);

/// <summary>
/// Works out which physical keys make up a logical location.
/// </summary>
/// <remarks>
/// <para>
/// Both the reader and the writer use this, and they have to agree. A removal that
/// resolved to a different store than the one the scan read would act on a key the user
/// never saw — which is the exact failure the view rule exists to prevent (ADR-012).
/// </para>
/// <para>
/// The interesting case is <c>HKEY_CLASSES_ROOT</c>, which is not a real key: it is the
/// union of <c>HKLM\SOFTWARE\Classes</c> and <c>HKCU\Software\Classes</c>, with the
/// per-user store winning for values that exist in both. The 32-bit class store lives
/// under the <c>Wow6432Node</c> subkey of each of those, so it is addressed explicitly
/// rather than through the redirector.
/// </para>
/// </remarks>
internal static class RegistryHivePlan
{
    /// <summary>
    /// Returns the probes for a location, in precedence order.
    /// </summary>
    /// <remarks>
    /// For a merged <c>HKEY_CLASSES_ROOT</c> location the per-user store comes last, so
    /// its values win the merge — which is how the real merged view behaves.
    /// </remarks>
    public static IReadOnlyList<RegistryHiveProbe> For(RegistryLocation location)
    {
        switch (location.Hive)
        {
            case RegistryHive.HKEY_CLASSES_ROOT when location.View == RegistryViewScope.Registry32:
                return
                [
                    new RegistryHiveProbe(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Classes\Wow6432Node", RegistryViewScope.Registry64),
                    new RegistryHiveProbe(RegistryHive.HKEY_CURRENT_USER, @"Software\Classes\Wow6432Node", RegistryViewScope.Registry64),
                ];

            case RegistryHive.HKEY_CLASSES_ROOT:
                return
                [
                    new RegistryHiveProbe(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Classes", RegistryViewScope.Registry64),
                    new RegistryHiveProbe(RegistryHive.HKEY_CURRENT_USER, @"Software\Classes", RegistryViewScope.Registry64),
                ];

            default:
                return [new RegistryHiveProbe(location.Hive, string.Empty, location.View)];
        }
    }

    /// <summary>
    /// The full path of a location inside one probe's hive.
    /// </summary>
    public static string FullPath(RegistryHiveProbe probe, string keyPath)
    {
        if (probe.BasePath.Length == 0)
        {
            return keyPath;
        }

        return keyPath.Length == 0
            ? probe.BasePath
            : $"{probe.BasePath}\\{keyPath}";
    }
}
