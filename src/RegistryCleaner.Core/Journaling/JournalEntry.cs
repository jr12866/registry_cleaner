namespace RegistryCleaner.Core.Journaling;

/// <summary>
/// One recorded action.
/// </summary>
/// <remarks>
/// <para>
/// The journal is the answer to "what did the tool do, and why". It records the
/// action, the target, the rule that produced the finding, the evidence the user was
/// shown, and the outcome — including the ones that failed or were skipped.
/// </para>
/// <para>
/// Nothing that could be a secret is recorded. The evidence strings are about
/// registry paths and file names, and the journal holds nothing else.
/// </para>
/// </remarks>
/// <param name="TimestampUtc">When the action happened.</param>
/// <param name="Action">What happened: <c>scan</c>, <c>plan</c>, <c>export</c>, <c>backup</c>, <c>apply</c>, <c>restore</c>.</param>
/// <param name="Outcome">How it ended: <c>ok</c>, <c>skipped</c>, <c>failed</c>.</param>
/// <param name="Id">The identifier of the backup, plan or scan the action belongs to.</param>
/// <param name="RuleId">The rule that produced the finding.</param>
/// <param name="Target">The registry location the action applied to.</param>
/// <param name="Risk">The risk tier of the finding.</param>
/// <param name="Confidence">The confidence of the finding.</param>
/// <param name="Evidence">The evidence the user was shown.</param>
/// <param name="Message">Anything else worth recording — an error, a count, a reason.</param>
public sealed record JournalEntry(
    DateTimeOffset TimestampUtc,
    string Action,
    string Outcome,
    string? Id = null,
    string? RuleId = null,
    string? Target = null,
    string? Risk = null,
    int? Confidence = null,
    string? Evidence = null,
    string? Message = null)
{
    /// <summary>The outcome of an action that completed as intended.</summary>
    public const string OutcomeOk = "ok";

    /// <summary>The outcome of an action that was deliberately not performed.</summary>
    public const string OutcomeSkipped = "skipped";

    /// <summary>The outcome of an action that could not be completed.</summary>
    public const string OutcomeFailed = "failed";
}
