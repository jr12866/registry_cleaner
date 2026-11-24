using System.Text.Json;
using System.Text.Json.Serialization;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;

namespace RegistryCleaner.Core.Reporting;

/// <summary>
/// Writes a scan result as JSON.
/// </summary>
/// <remarks>
/// The shape is stable and scriptable: a <c>findings</c> array plus the metadata of the
/// scan that produced it. See <c>docs/UI.md</c> §1.8 for the PowerShell example that
/// consumes it.
/// </remarks>
public static class JsonReportWriter
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    /// <summary>
    /// Renders a scan result as a JSON string.
    /// </summary>
    public static string ToJson(ScanResult result)
    {
        var document = new
        {
            scanStartedAt = result.StartedAt,
            durationSeconds = Math.Round(result.Duration.TotalSeconds, 3),
            rulesRun = result.RulesRun,
            registryViewsScanned = result.RegistryViewsScanned,
            referencesIndexed = result.ReferencesIndexed,
            findingCount = result.Findings.Count,
            estimatedBytes = result.EstimatedBytes,
            findings = result.Findings.Select(ToJson).ToArray(),
        };

        return JsonSerializer.Serialize(document, Options);
    }

    /// <summary>
    /// Writes a scan result as JSON.
    /// </summary>
    public static void Write(ScanResult result, TextWriter writer)
    {
        writer.WriteLine(ToJson(result));
    }

    private static object ToJson(Finding finding) => new
    {
        id = finding.Id,
        ruleId = finding.RuleId,
        risk = TierName(finding.Risk),
        riskTier = (int)finding.Risk,
        confidence = finding.Confidence,
        category = finding.Category.ToString(),
        summary = finding.Summary,
        explanation = finding.Explanation,
        evidence = finding.Evidence,
        softwareName = finding.SoftwareName,
        selectable = finding.Selectable,
        estimatedBytes = finding.EstimatedBytes,
        location = new
        {
            hive = finding.Location.Hive.ToString(),
            keyPath = finding.Location.KeyPath,
            valueName = finding.Location.ValueName,
            view = finding.Location.View.ToString(),
            displayPath = finding.Location.DisplayPath,
            kind = finding.Kind.ToString(),
        },
    };

    /// <summary>
    /// The short tier name used on the command line and in reports.
    /// </summary>
    public static string TierName(RiskTier tier) => tier switch
    {
        RiskTier.Safe => "S1",
        RiskTier.Low => "S2",
        RiskTier.Moderate => "S3",
        RiskTier.High => "S4",
        RiskTier.Critical => "S5",
        _ => "S?",
    };
}
