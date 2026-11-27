using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// An immutable plan: the exact list of targets a user reviewed and approved.
/// </summary>
/// <remarks>
/// <para>
/// The plan is the hand-off between reviewing and removing. It is written before
/// anything is touched, and it records not only what will be removed but what the
/// target looked like at that moment — so that <c>apply</c> can notice a change
/// that happened in between and refuse to act on it (ADR-014).
/// </para>
/// <para>
/// A plan is a document, not a promise. It says what was found and what was
/// selected; it does not authorize anything on its own.
/// </para>
/// </remarks>
/// <param name="SchemaVersion">The version of the plan format.</param>
/// <param name="CreatedUtc">When the plan was written.</param>
/// <param name="Machine">The machine the plan was made on.</param>
/// <param name="User">The user who made it.</param>
/// <param name="ScanStartedAt">When the scan that produced it ran.</param>
/// <param name="Entries">The selected targets.</param>
public sealed record PlanDocument(
    int SchemaVersion,
    DateTimeOffset CreatedUtc,
    string Machine,
    string User,
    DateTimeOffset ScanStartedAt,
    IReadOnlyList<PlanEntry> Entries)
{
    /// <summary>The plan format this version of the tool writes.</summary>
    public const int CurrentSchemaVersion = 1;
}

/// <summary>
/// One target in a plan.
/// </summary>
/// <param name="Id">The finding's identifier.</param>
/// <param name="RuleId">The rule that found it.</param>
/// <param name="Hive">The hive the target is in.</param>
/// <param name="KeyPath">The key path of the target.</param>
/// <param name="ValueName">The value name, or null when the target is the key itself.</param>
/// <param name="View">The registry view the target was read from.</param>
/// <param name="Kind">Whether the target is a key or a value.</param>
/// <param name="Risk">The risk tier.</param>
/// <param name="Confidence">The confidence.</param>
/// <param name="Summary">The one-line summary.</param>
/// <param name="Evidence">The evidence that was shown to the user.</param>
/// <param name="EstimatedBytes">The estimated size of the target.</param>
/// <param name="CurrentValues">
/// The state of the target when the plan was written. This is what <c>apply</c>
/// compares against, so that a target that changed after the review is not removed.
/// </param>
public sealed record PlanEntry(
    string Id,
    string RuleId,
    RegistryHive Hive,
    string KeyPath,
    string? ValueName,
    RegistryViewScope View,
    FindingKind Kind,
    RiskTier Risk,
    int Confidence,
    string Summary,
    string Evidence,
    long EstimatedBytes,
    IReadOnlyList<PlanValue> CurrentValues);

/// <summary>
/// The state of one value inside a planned target.
/// </summary>
/// <param name="Name">The value name.</param>
/// <param name="Kind">The value's type.</param>
/// <param name="ByteSize">The size of the value's data.</param>
/// <param name="Sha256">
/// A hash of the value's data, so that a change can be detected without keeping the
/// data itself. Null for values whose name is on the sensitive list.
/// </param>
public sealed record PlanValue(string Name, RegistryValueKind Kind, long ByteSize, string? Sha256);

/// <summary>
/// Builds a plan from a scan result.
/// </summary>
/// <remarks>
/// <para>
/// The plan captures the current state of every target, because "the value was there
/// when I looked at it" is the only thing that makes a removal safe to perform
/// later. A target whose state no longer matches the plan is skipped and reported,
/// never removed (ADR-014).
/// </para>
/// <para>
/// Values whose names look like credentials are recorded by name and type only.
/// Their contents are never written to the plan file, and they are never hashed
/// either: a hash of a password is still something that can be attacked.
/// </para>
/// </remarks>
public sealed class PlanBuilder
{
    /// <summary>
    /// The value names whose data is never recorded in a plan.
    /// </summary>
    /// <remarks>
    /// From <c>docs/SAFETY.md</c> §8: values that commonly hold credentials are
    /// excluded from what the tool writes out.
    /// </remarks>
    private static readonly HashSet<string> SensitiveValueNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Password",
        "Token",
        "Secret",
        "LicenseKey",
    };

    private readonly IRegistryReader _reader;

    /// <summary>
    /// Creates a builder over a reader.
    /// </summary>
    public PlanBuilder(IRegistryReader reader)
    {
        _reader = reader;
    }

    /// <summary>
    /// Builds a plan from the selected findings.
    /// </summary>
    /// <param name="findings">The findings the user selected.</param>
    /// <param name="scanStartedAt">When the scan that found them ran.</param>
    public PlanDocument Build(IReadOnlyList<Finding> findings, DateTimeOffset scanStartedAt)
    {
        var entries = findings.Select(finding => BuildEntry(finding)).ToArray();

        return new PlanDocument(
            PlanDocument.CurrentSchemaVersion,
            DateTimeOffset.UtcNow,
            Environment.MachineName,
            Environment.UserName,
            scanStartedAt,
            entries);
    }

    /// <summary>
    /// Builds one plan entry.
    /// </summary>
    private PlanEntry BuildEntry(Finding finding)
    {
        var location = finding.Location;

        return new PlanEntry(
            finding.Id,
            finding.RuleId,
            location.Hive,
            location.KeyPath,
            location.ValueName,
            location.View,
            finding.Kind,
            finding.Risk,
            finding.Confidence,
            finding.Summary,
            finding.Evidence,
            finding.EstimatedBytes,
            CaptureValues(location));
    }

    /// <summary>
    /// Captures the current state of a target.
    /// </summary>
    /// <remarks>
    /// A key target records every value the key holds, because any of them changing
    /// means the key is not what the user looked at. A value target records only
    /// that one value: the other values in the same key are not what is being
    /// removed, and a change to one of them is not a change to the target.
    /// </remarks>
    private IReadOnlyList<PlanValue> CaptureValues(RegistryLocation location)
    {
        if (location.ValueName is not null)
        {
            return CaptureValue(location, location.ValueName);
        }

        var key = location.AsKey();

        if (!_reader.KeyExists(key))
        {
            return [];
        }

        var captured = new List<PlanValue>();

        foreach (var valueName in _reader.GetValueNames(key))
        {
            captured.AddRange(CaptureValue(location, valueName));
        }

        return captured;
    }

    /// <summary>
    /// Captures one value of a target.
    /// </summary>
    private IReadOnlyList<PlanValue> CaptureValue(RegistryLocation location, string valueName)
    {
        var value = _reader.GetValue(location.AsKey().WithValue(valueName));

        if (value is null)
        {
            return [];
        }

        var sensitive = SensitiveValueNames.Contains(valueName);

        return
        [
            new PlanValue(
                valueName,
                value.Value.Kind,
                value.Value.ByteSize,
                sensitive ? null : RegistryValueHash.Compute(value.Value)),
        ];
    }
}
