namespace RegistryCleaner.Core.Registry;

/// <summary>
/// One physical place in the registry: a hive, a path inside it, and a view.
/// </summary>
/// <remarks>
/// <para>
/// A target is physical, where a <see cref="RegistryLocation"/> is logical. The logical
/// <c>HKEY_CLASSES_ROOT</c> is a merged view over two real places — the machine's class
/// store and the user's — and a write has to name one of them.
/// </para>
/// <para>
/// This is the same distinction the reader makes: it reads both class stores and merges
/// them, and the writer must resolve to the same places or a removal would act on a
/// different key than the one that was reviewed.
/// </para>
/// </remarks>
/// <param name="Hive">The hive to open.</param>
/// <param name="KeyPath">The path inside the hive.</param>
/// <param name="View">The view to open it in.</param>
public readonly record struct RegistryTarget(RegistryHive Hive, string KeyPath, RegistryViewScope View)
{
    /// <summary>
    /// A rendering suitable for a message or a log line.
    /// </summary>
    public string DisplayPath
    {
        get
        {
            var path = $"{Hive}\\{KeyPath}";

            return View == RegistryViewScope.Default
                ? path
                : $"{path} [{View}]";
        }
    }
}
