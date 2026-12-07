using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Logging;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.Gui.Services;

namespace RegistryCleaner.Gui.Tests.Fakes;

/// <summary>
/// A scan that returns what the test tells it to return.
/// </summary>
/// <remarks>
/// The real scan reads the whole registry and takes half a minute. A test needs it
/// to finish at once, to fail on cue, and to be cancellable on cue.
/// </remarks>
internal sealed class FakeScanService : IScanService
{
    /// <summary>What the scan finds.</summary>
    public ScanResult Result { get; set; } = new(
        [],
        DateTimeOffset.Now,
        TimeSpan.FromSeconds(1),
        21,
        4,
        1000);

    /// <summary>When set, the scan fails with this instead of finding anything.</summary>
    public Exception? FailsWith { get; set; }

    /// <summary>
    /// When true, the scan waits for the cancellation token rather than returning.
    /// </summary>
    public bool WaitsForCancellation { get; set; }

    /// <summary>Whether the scan was asked to stop.</summary>
    public bool WasCancelled { get; private set; }

    /// <summary>Every rule the scan reported as finished.</summary>
    public List<string> ReportedRules { get; } = [];

    /// <inheritdoc />
    public async Task<ScanResult> ScanAsync(
        IReadOnlyList<IRegistryRule>? rules,
        IProgress<ScanProgress> progress,
        CancellationToken cancellation)
    {
        progress.Report(new ScanProgress(ScanPhase.Starting, "Starting", null, 0, 0));
        progress.Report(new ScanProgress(ScanPhase.BuildingReferenceIndex, "Indexing", null, 0, 0));

        if (FailsWith is not null)
        {
            throw FailsWith;
        }

        if (WaitsForCancellation)
        {
            try
            {
                await Task.Delay(Timeout.Infinite, cancellation);
            }
            catch (OperationCanceledException)
            {
                WasCancelled = true;
                throw;
            }
        }

        cancellation.ThrowIfCancellationRequested();

        progress.Report(new ScanProgress(ScanPhase.RunningRules, "Rules", "R-019", 1, 21));
        ReportedRules.Add("R-019");
        progress.Report(new ScanProgress(ScanPhase.Finishing, "Finishing", null, 21, 21));

        return Result;
    }
}
