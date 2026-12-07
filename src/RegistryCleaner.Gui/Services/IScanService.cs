using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Rules;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// The scan, as something the view model can be given.
/// </summary>
/// <remarks>
/// <para>
/// The scan reads the whole registry and takes half a minute, so the view model cannot
/// do it itself and neither can a test. This is the seam the view model takes it
/// through, so that the decisions the view model makes around a scan — what is
/// selected afterwards, what the header says, what happens when the scan fails — can
/// be tested without a registry.
/// </para>
/// <para>
/// The implementation reads the registry and nothing else. It has no write
/// capability of any kind.
/// </para>
/// </remarks>
internal interface IScanService
{
    /// <summary>
    /// Runs a scan.
    /// </summary>
    /// <param name="rules">The rules to run. Defaults to the normal set.</param>
    /// <param name="progress">Receives the progress of the scan.</param>
    /// <param name="cancellation">Stops the scan when signalled.</param>
    /// <returns>What the scan found.</returns>
    Task<ScanResult> ScanAsync(
        IReadOnlyList<IRegistryRule>? rules,
        IProgress<ScanProgress> progress,
        CancellationToken cancellation);
}
