using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// One key in a <c>.reg</c> file, and the values it holds.
/// </summary>
/// <param name="KeyPath">
/// The full registry path, including the hive: <c>HKEY_LOCAL_MACHINE\SOFTWARE\…</c>.
/// </param>
/// <param name="Values">The values the key holds.</param>
public sealed record RegFileKey(string KeyPath, IReadOnlyList<RegFileValue> Values);

/// <summary>
/// One value in a <c>.reg</c> file.
/// </summary>
/// <param name="Name">
/// The value name. The empty string is the key's default value.
/// </param>
/// <param name="Kind">The value's type.</param>
/// <param name="Data">
/// The payload: a <see cref="string"/> for a string or an expand-string, a
/// <see cref="string"/>[] for a multi-string, a <see cref="byte"/>[] for binary data,
/// and a number for an integer.
/// </param>
public sealed record RegFileValue(string Name, RegistryValueKind Kind, object? Data)
{
    /// <summary>
    /// The value's text, for the kinds that carry text.
    /// </summary>
    public string AsText() => Data as string ?? string.Empty;

    /// <summary>
    /// The value's bytes, for a binary value.
    /// </summary>
    public byte[] AsBytes() => Data as byte[] ?? [];

    /// <summary>
    /// The value's number, for an integer.
    /// </summary>
    public long AsNumber() => Data switch
    {
        uint unsigned => unsigned,
        int signed => signed,
        ulong wide => unchecked((long)wide),
        long number => number,
        _ => 0,
    };

    /// <summary>
    /// The value's entries, for a multi-string.
    /// </summary>
    public IReadOnlyList<string> AsMultiString() => Data as string[] ?? [];
}
