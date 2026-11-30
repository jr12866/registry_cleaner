namespace RegistryCleaner.Core.Registry;

/// <summary>
/// How a write ended.
/// </summary>
public enum RegistryWriteOutcome
{
    /// <summary>Everything that was asked for happened.</summary>
    Succeeded = 0,

    /// <summary>
    /// Some of it happened and some of it did not — one copy of a merged location was
    /// changed and another was not.
    /// </summary>
    Partial = 1,

    /// <summary>
    /// The target was not there. Nothing was wrong: it was removed by somebody else,
    /// and there is nothing to undo.
    /// </summary>
    NotFound = 2,

    /// <summary>
    /// The writer declined on purpose. The request was understood and was not carried
    /// out — a key that still has subkeys is not deleted as if it were empty.
    /// </summary>
    Refused = 3,

    /// <summary>An error stopped the write.</summary>
    Failed = 4,
}

/// <summary>
/// What a write did.
/// </summary>
/// <param name="Outcome">How it ended.</param>
/// <param name="Message">
/// A sentence saying what happened, in plain words. This is what the apply engine
/// journals and what the user reads.
/// </param>
public sealed record RegistryWriteResult(RegistryWriteOutcome Outcome, string Message)
{
    /// <summary>
    /// Whether everything that was asked for happened.
    /// </summary>
    public bool IsSuccess => Outcome == RegistryWriteOutcome.Succeeded;

    /// <summary>
    /// Whether the write did something, even if not everything.
    /// </summary>
    public bool IsPartial => Outcome == RegistryWriteOutcome.Partial;

    /// <summary>
    /// Whether the target was not there to begin with.
    /// </summary>
    public bool IsNotFound => Outcome == RegistryWriteOutcome.NotFound;

    /// <summary>
    /// The result of a write that did what it was asked to do.
    /// </summary>
    /// <param name="message">What happened.</param>
    public static RegistryWriteResult Succeeded(string message) => new(RegistryWriteOutcome.Succeeded, message);

    /// <summary>
    /// The result of a write that changed some of what it was asked to change.
    /// </summary>
    /// <param name="message">What happened, and what did not.</param>
    public static RegistryWriteResult Partial(string message) => new(RegistryWriteOutcome.Partial, message);

    /// <summary>
    /// The result of a write whose target was not there.
    /// </summary>
    /// <param name="message">What was expected, and what was found instead.</param>
    public static RegistryWriteResult NotFound(string message) => new(RegistryWriteOutcome.NotFound, message);

    /// <summary>
    /// The result of a write the writer declined to carry out.
    /// </summary>
    /// <param name="message">Why it was declined.</param>
    public static RegistryWriteResult Refused(string message) => new(RegistryWriteOutcome.Refused, message);

    /// <summary>
    /// The result of a write that failed.
    /// </summary>
    /// <param name="message">What went wrong.</param>
    public static RegistryWriteResult Failed(string message) => new(RegistryWriteOutcome.Failed, message);
}
