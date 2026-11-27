using System.Text.Json;
using System.Text.Json.Serialization;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// Reads and writes the backup manifest.
/// </summary>
/// <remarks>
/// The manifest is JSON so that it can be read by a person, a script, and the tool
/// itself. Value types are written with the names the registry uses — <c>REG_SZ</c>,
/// not <c>1</c> — because a manifest that says <c>REG_EXPAND_SZ</c> can be checked
/// against the Registry Editor's own vocabulary, and one that says <c>2</c> cannot.
/// </remarks>
public static class BackupManifestSerializer
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new RegistryValueKindConverter() },
    };

    /// <summary>
    /// Renders a manifest as JSON.
    /// </summary>
    public static string ToJson(BackupManifest manifest) => JsonSerializer.Serialize(manifest, Options);

    /// <summary>
    /// Reads a manifest from JSON.
    /// </summary>
    public static BackupManifest FromJson(string json) =>
        JsonSerializer.Deserialize<BackupManifest>(json, Options)
        ?? throw new FormatException("The manifest is empty.");

    /// <summary>
    /// Writes a manifest to a file.
    /// </summary>
    public static void Write(BackupManifest manifest, string path)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));

        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        File.WriteAllText(path, ToJson(manifest));
    }

    /// <summary>
    /// Reads a manifest from a file.
    /// </summary>
    public static BackupManifest Read(string path) => FromJson(File.ReadAllText(path));
}

/// <summary>
/// Writes a registry value type as the name the registry uses.
/// </summary>
public sealed class RegistryValueKindConverter : JsonConverter<RegistryValueKind>
{
    /// <inheritdoc />
    public override RegistryValueKind Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var text = reader.GetString() ?? string.Empty;

        return text.ToUpperInvariant() switch
        {
            "REG_SZ" => RegistryValueKind.String,
            "REG_EXPAND_SZ" => RegistryValueKind.ExpandString,
            "REG_MULTI_SZ" => RegistryValueKind.MultiString,
            "REG_BINARY" => RegistryValueKind.Binary,
            "REG_DWORD" => RegistryValueKind.DWord,
            "REG_QWORD" => RegistryValueKind.QWord,
            "REG_NONE" => RegistryValueKind.Unknown,
            _ => RegistryValueKind.Unknown,
        };
    }

    /// <inheritdoc />
    public override void Write(Utf8JsonWriter writer, RegistryValueKind value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value switch
        {
            RegistryValueKind.String => "REG_SZ",
            RegistryValueKind.ExpandString => "REG_EXPAND_SZ",
            RegistryValueKind.MultiString => "REG_MULTI_SZ",
            RegistryValueKind.Binary => "REG_BINARY",
            RegistryValueKind.DWord => "REG_DWORD",
            RegistryValueKind.QWord => "REG_QWORD",
            _ => "REG_NONE",
        });
    }
}
