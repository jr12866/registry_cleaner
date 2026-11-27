using System.Text.Json;
using System.Text.Json.Serialization;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// Reads a plan file back.
/// </summary>
/// <remarks>
/// <para>
/// A plan is written once and then read back by the backup writer and, later, by the
/// apply engine. Reading it is therefore a safety-critical operation: a plan that
/// cannot be read must fail loudly rather than be half-understood.
/// </para>
/// <para>
/// The plan names its enums — the hive, the view, the risk tier — the way the
/// Registry Editor would name them, and this reader accepts them back by name. A
/// plan that said <c>0</c> where it meant <c>HKEY_LOCAL_MACHINE</c> could be read by
/// the wrong code and would be meaningless to a person.
/// </para>
/// </remarks>
public static class PlanReader
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    /// <summary>
    /// Reads a plan from a file.
    /// </summary>
    /// <exception cref="FormatException">The plan is not readable.</exception>
    public static PlanDocument Read(string path) => FromJson(File.ReadAllText(path));

    /// <summary>
    /// Reads a plan from JSON.
    /// </summary>
    /// <exception cref="FormatException">The plan is not readable.</exception>
    public static PlanDocument FromJson(string json)
    {
        PlanDocument? plan;

        try
        {
            plan = JsonSerializer.Deserialize<PlanDocument>(json, Options);
        }
        catch (JsonException ex)
        {
            throw new FormatException($"The plan file could not be read: {ex.Message}", ex);
        }

        if (plan is null)
        {
            throw new FormatException("The plan file is empty.");
        }

        return plan;
    }
}
