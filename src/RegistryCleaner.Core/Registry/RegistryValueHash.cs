using System.Security.Cryptography;
using System.Text;

namespace RegistryCleaner.Core.Registry;

/// <summary>
/// Hashes a registry value's contents.
/// </summary>
/// <remarks>
/// <para>
/// The plan and the backup both record a hash of a value so that a change can be
/// noticed without keeping the contents themselves. For that to work, they have to
/// hash the same bytes: a plan written by one part of the tool and checked by
/// another must agree on what "the same value" means. So the mapping from a value
/// to its bytes lives here, and nowhere else.
/// </para>
/// <para>
/// An integer is hashed as its own bytes, not as its text. A number written as
/// text and read back as a number would hash differently, and the difference would
/// look like a change that never happened.
/// </para>
/// </remarks>
public static class RegistryValueHash
{
    /// <summary>
    /// The hash of a value's contents, in lower-case hex.
    /// </summary>
    /// <param name="value">The value to hash.</param>
    /// <returns>
    /// The hash, or null when the value holds nothing to hash — an empty string, or
    /// a value whose name is on the sensitive list.
    /// </returns>
    public static string? Compute(RegistryValue value) => Compute(
        value.Kind,
        value.AsString(),
        value.AsMultiString(),
        value.Data as byte[],
        value.Data is uint unsigned
            ? unsigned
            : value.Data is int signed
                ? signed
                : value.Data is ulong wide
                    ? unchecked((long)wide)
                    : value.Data is long number
                        ? number
                        : null);

    /// <summary>
    /// The hash of a value's contents, in lower-case hex.
    /// </summary>
    /// <param name="kind">The value's type.</param>
    /// <param name="text">The text, for a string or an expand-string.</param>
    /// <param name="entries">The entries, for a multi-string.</param>
    /// <param name="binary">The data, for a binary value.</param>
    /// <param name="number">The value, for an integer.</param>
    /// <returns>
    /// The hash, or null when the value holds nothing to hash.
    /// </returns>
    public static string? Compute(
        RegistryValueKind kind,
        string? text,
        IReadOnlyList<string>? entries,
        byte[]? binary,
        long? number)
    {
        var bytes = BytesOf(kind, text, entries, binary, number);

        if (bytes.Length == 0)
        {
            return null;
        }

        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    /// <summary>
    /// The bytes a value's contents are hashed as.
    /// </summary>
    private static byte[] BytesOf(
        RegistryValueKind kind,
        string? text,
        IReadOnlyList<string>? entries,
        byte[]? binary,
        long? number) => kind switch
        {
            RegistryValueKind.String or RegistryValueKind.ExpandString =>
                Encoding.UTF8.GetBytes(text ?? string.Empty),

            RegistryValueKind.MultiString =>
                Encoding.UTF8.GetBytes(string.Join("\0", entries ?? [])),

            RegistryValueKind.Binary => binary ?? [],

            RegistryValueKind.DWord => BitConverter.GetBytes(unchecked((uint)(number ?? 0))),

            RegistryValueKind.QWord => BitConverter.GetBytes(number ?? 0),

            _ => [],
        };
}
