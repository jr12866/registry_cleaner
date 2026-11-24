namespace RegistryCleaner.Core.Registry;

/// <summary>
/// A reader that can walk a whole subtree in one pass.
/// </summary>
/// <remarks>
/// <para>
/// The interface exists for speed, not for capability. <see cref="IRegistryReader"/>
/// can already enumerate subkeys, but it can only do so one key at a time, which
/// means every key is opened by its full path — and the class store has tens of
/// thousands of them.
/// </para>
/// <para>
/// A reader that implements this can open each key relative to its parent, which is
/// one registry operation instead of one per path segment, and can keep the values it
/// read so that the rules do not have to read them again.
/// </para>
/// </remarks>
public interface IRegistryTreeWalker
{
    /// <summary>
    /// Walks the subtree under <paramref name="root"/>.
    /// </summary>
    /// <param name="root">The root key.</param>
    /// <param name="maxDepth">
    /// How many levels below the root to visit. The root itself is depth zero.
    /// </param>
    /// <param name="skipTopLevelNames">
    /// Names to skip among the root's immediate children.
    /// </param>
    /// <returns>Every descendant that was visited, excluding the root.</returns>
    IReadOnlyList<RegistryLocation> EnumerateSubKeys(
        RegistryLocation root,
        int maxDepth,
        IReadOnlySet<string>? skipTopLevelNames);
}
