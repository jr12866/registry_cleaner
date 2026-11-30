namespace RegistryCleaner.Core.Registry;

/// <summary>
/// The access a registry operation asks for.
/// </summary>
/// <remarks>
/// <para>
/// The writer asks for the least access each operation needs, and never for
/// <c>KEY_ALL_ACCESS</c>. The vocabulary here is the tool's own rather than Win32's, so
/// that the rule can be stated — and tested — without naming a Win32 constant.
/// </para>
/// <para>
/// The rights are part of the operation rather than of the writer, because the writer
/// is the thing that decides them: it opens the key it is about to change with the
/// rights that change needs, and nothing else.
/// </para>
/// </remarks>
[Flags]
public enum RegistryAccess
{
    /// <summary>No access at all.</summary>
    None = 0,

    /// <summary>The right to read a key's value names and subkey names.</summary>
    Read = 1 << 0,

    /// <summary>The right to change a key's values.</summary>
    SetValue = 1 << 1,

    /// <summary>The right to delete a key.</summary>
    Delete = 1 << 2,

    /// <summary>The right to create a subkey.</summary>
    CreateSubKey = 1 << 3,
}
