namespace RegistryCleaner.Core.Registry;

/// <summary>
/// One physical store of a logical key: where it is, and what it holds there.
/// </summary>
/// <param name="Hive">The hive the key physically lives in.</param>
/// <param name="KeyPath">The path inside that hive, including any base path.</param>
/// <param name="View">The registry view the key was read in.</param>
/// <param name="Values">The values this store holds, on its own.</param>
internal sealed record PhysicalStore(
    RegistryHive Hive,
    string KeyPath,
    RegistryViewScope View,
    IReadOnlyList<RegistryValue> Values);

/// <summary>
/// Works out which physical keys a logical key occupies.
/// </summary>
/// <remarks>
/// <para>
/// Most logical keys are one physical key. A key under <c>HKEY_CLASSES_ROOT</c> is
/// not: that hive is a merged view over <c>HKLM\SOFTWARE\Classes</c> and
/// <c>HKCU\Software\Classes</c>, and the same logical key can be in either, or in
/// both.
/// </para>
/// <para>
/// <b>This is the question the reader cannot answer on its own.</b> The reader merges
/// the two class stores into one view, because that is what the machine shows; the
/// merged view cannot say which store a key came from, or what the other one held.
/// A backup that does not record that cannot put the key back where it was.
/// </para>
/// </remarks>
internal static class RegistryStores
{
    /// <summary>
    /// The physical stores a logical key occupies, with what each one holds.
    /// </summary>
    /// <param name="location">The logical key.</param>
    /// <param name="reader">The read-only registry access.</param>
    /// <remarks>
    /// A store that does not hold the key is not a store of it, and is left out. The
    /// list is empty when no store holds the key — which happens for a key that was
    /// removed between the moment it was read and the moment it was asked about.
    /// </remarks>
    public static IReadOnlyList<PhysicalStore> For(RegistryLocation location, IRegistryReader reader)
    {
        var stores = new List<PhysicalStore>();

        foreach (var probe in RegistryHivePlan.For(location))
        {
            var path = RegistryHivePlan.FullPath(probe, location.KeyPath);
            var physical = new RegistryLocation(probe.Hive, path, null, probe.View);

            // Asking about a physical hive is not a merged question: the merge only
            // happens for the logical HKEY_CLASSES_ROOT.
            if (!reader.KeyExists(physical))
            {
                continue;
            }

            stores.Add(new PhysicalStore(probe.Hive, path, probe.View, ValuesOf(reader, physical)));
        }

        return stores;
    }

    /// <summary>
    /// Reads the values one store holds.
    /// </summary>
    private static IReadOnlyList<RegistryValue> ValuesOf(IRegistryReader reader, RegistryLocation key)
    {
        var values = new List<RegistryValue>();

        foreach (var name in reader.GetValueNames(key))
        {
            var value = reader.GetValue(key.WithValue(name));

            if (value is not null)
            {
                values.Add(value.Value);
            }
        }

        return values;
    }
}
