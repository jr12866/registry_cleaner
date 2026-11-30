namespace RegistryCleaner.Core.Registry;

/// <summary>
/// The physical operations a write needs: open a key, read a name, change a value,
/// remove a key.
/// </summary>
/// <remarks>
/// <para>
/// This is the seam between the tool's policy and the Windows API. Everything above it
/// — which store a location lives in, which rights an operation needs, what a refusal
/// means — is testable without a registry, and everything below it is a thin adapter
/// over <c>Microsoft.Win32.Registry</c> that has very little to decide.
/// </para>
/// <para>
/// Every method takes the access it needs as an argument rather than choosing it. The
/// caller is the one that knows which rights the operation deserves, and the rule that
/// a removal never asks for more than it uses is only testable if the rights are
/// visible from the outside.
/// </para>
/// <para>
/// Every method addresses one exact, fully-qualified key. There is no wildcard, no
/// pattern, and no "everything below here" that is not asked for by name.
/// </para>
/// </remarks>
public interface IRegistryKeyOperations
{
    /// <summary>
    /// Returns whether the key exists.
    /// </summary>
    /// <param name="target">The key to look for.</param>
    /// <param name="access">The access to open it with.</param>
    bool KeyExists(RegistryTarget target, RegistryAccess access);

    /// <summary>
    /// Returns the names of the key's immediate subkeys. Empty if the key is not there.
    /// </summary>
    /// <param name="target">The key to read.</param>
    /// <param name="access">The access to open it with.</param>
    IReadOnlyList<string> GetSubKeyNames(RegistryTarget target, RegistryAccess access);

    /// <summary>
    /// Returns the names of the key's values. The empty string is the default value.
    /// Empty if the key is not there.
    /// </summary>
    /// <param name="target">The key to read.</param>
    /// <param name="access">The access to open it with.</param>
    IReadOnlyList<string> GetValueNames(RegistryTarget target, RegistryAccess access);

    /// <summary>
    /// Deletes one value.
    /// </summary>
    /// <param name="target">The key holding the value.</param>
    /// <param name="valueName">The value to delete. The empty string is the default value.</param>
    /// <param name="access">The access to open the key with.</param>
    void DeleteValue(RegistryTarget target, string valueName, RegistryAccess access);

    /// <summary>
    /// Deletes a key.
    /// </summary>
    /// <param name="target">The key to delete.</param>
    /// <param name="recursive">
    /// Whether to delete everything beneath the key as well. A key that still has
    /// subkeys cannot be deleted without this, which is the point: removing a tree is
    /// a different, bigger act than removing a key, and it is asked for by name.
    /// </param>
    /// <param name="access">The access to open the key's parent with.</param>
    void DeleteKey(RegistryTarget target, bool recursive, RegistryAccess access);

    /// <summary>
    /// Creates a key, and any parent it is missing.
    /// </summary>
    /// <param name="target">The key to create.</param>
    /// <param name="access">The access to open the parents with.</param>
    void CreateKey(RegistryTarget target, RegistryAccess access);

    /// <summary>
    /// Writes a value with its exact type.
    /// </summary>
    /// <param name="target">The key to write into.</param>
    /// <param name="value">The value to write.</param>
    /// <param name="access">The access to open the key with.</param>
    void SetValue(RegistryTarget target, RegistryValue value, RegistryAccess access);
}
