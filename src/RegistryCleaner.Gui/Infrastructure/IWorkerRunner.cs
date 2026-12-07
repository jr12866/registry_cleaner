namespace RegistryCleaner.Gui.Infrastructure;

/// <summary>
/// The step that needs administrator rights, as something the view model can be
/// given.
/// </summary>
/// <remarks>
/// <para>
/// The removal and the restore write to <c>HKLM</c>, so they run in a process with
/// administrator rights. This is the seam those two steps go through, so that the
/// window's side of the conversation — what it asked for, what it does with the
/// answer, what it says when the user declines the prompt — can be tested without
/// a UAC prompt and without a registry.
/// </para>
/// </remarks>
internal interface IWorkerRunner
{
    /// <summary>
    /// Whether this process already has the rights the elevated steps need.
    /// </summary>
    bool IsElevated { get; }

    /// <summary>
    /// Carries out a request, elevating if it has to.
    /// </summary>
    /// <param name="request">What to do.</param>
    /// <param name="cancellation">Stops the wait when signalled.</param>
    /// <returns>What happened.</returns>
    Task<WorkerEnvelope> RunAsync(WorkerRequest request, CancellationToken cancellation);
}
