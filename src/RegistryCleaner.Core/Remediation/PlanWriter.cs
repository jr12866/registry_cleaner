using System.Text.Json;
using System.Text.Json.Serialization;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// Writes a plan to a file.
/// </summary>
/// <remarks>
/// The plan is JSON because the apply step has to read it back, and because a human
/// should be able to open it and see what it says. The shape is stable: a plan
/// written by one version is read by the next, or refused with a clear message.
/// </remarks>
public static class PlanWriter
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    /// <summary>
    /// Renders a plan as JSON.
    /// </summary>
    public static string ToJson(PlanDocument plan)
    {
        var document = new
        {
            schemaVersion = plan.SchemaVersion,
            createdUtc = plan.CreatedUtc,
            machine = plan.Machine,
            user = plan.User,
            scanStartedAt = plan.ScanStartedAt,
            findingCount = plan.Entries.Count,
            entries = plan.Entries.Select(ToJson).ToArray(),
        };

        return JsonSerializer.Serialize(document, Options);
    }

    /// <summary>
    /// Writes a plan to a file.
    /// </summary>
    public static void Write(PlanDocument plan, string path)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));

        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        File.WriteAllText(path, ToJson(plan));
    }

    /// <summary>
    /// Renders one plan entry.
    /// </summary>
    private static object ToJson(PlanEntry entry) => new
    {
        id = entry.Id,
        ruleId = entry.RuleId,
        hive = entry.Hive.ToString(),
        keyPath = entry.KeyPath,
        valueName = entry.ValueName,
        view = entry.View.ToString(),
        kind = entry.Kind.ToString(),
        risk = entry.Risk.ToString(),
        confidence = entry.Confidence,
        summary = entry.Summary,
        evidence = entry.Evidence,
        estimatedBytes = entry.EstimatedBytes,
        currentValues = entry.CurrentValues.Select(value => new
        {
            name = value.Name,
            kind = value.Kind.ToString(),
            byteSize = value.ByteSize,
            sha256 = value.Sha256,
        }).ToArray(),
    };
}
