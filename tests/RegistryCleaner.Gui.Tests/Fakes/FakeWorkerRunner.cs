using RegistryCleaner.Gui.Infrastructure;

namespace RegistryCleaner.Gui.Tests.Fakes;

/// <summary>
/// The elevated step, without the elevation.
/// </summary>
/// <remarks>
/// This is the seam the removal and the restore go through. A test uses it to say
/// what the elevated step answered, and to look at what it was asked to do — which
/// operation, and which acknowledgments the user actually gave.
/// </remarks>
internal sealed class FakeWorkerRunner : IWorkerRunner
{
    /// <summary>Whether the process is already elevated.</summary>
    public bool IsElevated { get; set; }

    /// <summary>What the elevated step answers.</summary>
    public WorkerEnvelope Envelope { get; set; } =
        new(true, "apply", "backup-1", @"C:\backups\backup-1", @"C:\backups\backup-1\backup.reg", false, 0, 0, 0, 0, [], null);

    /// <summary>When set, the elevated step fails with this instead of answering.</summary>
    public Exception? FailsWith { get; set; }

    /// <summary>Every request the view model made, in order.</summary>
    public List<WorkerRequest> Requests { get; } = [];

    /// <inheritdoc />
    public Task<WorkerEnvelope> RunAsync(WorkerRequest request, CancellationToken cancellation)
    {
        Requests.Add(request);

        if (FailsWith is not null)
        {
            return Task.FromException<WorkerEnvelope>(FailsWith);
        }

        return Task.FromResult(Envelope);
    }
}
