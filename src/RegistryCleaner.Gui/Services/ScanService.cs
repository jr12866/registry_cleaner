using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Logging;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Core.Scanning;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// How far the scan has got.
/// </summary>
/// <param name="Phase">The phase the scan is in.</param>
/// <param name="Message">The phase, in words.</param>
/// <param name="RuleId">The rule that just finished, when one did.</param>
/// <param name="Completed">How many rules have finished.</param>
/// <param name="Total">How many rules there are.</param>
internal sealed record ScanProgress(
    ScanPhase Phase,
    string Message,
    string? RuleId,
    int Completed,
    int Total);

/// <summary>
/// Runs the scan, off the user interface thread.
/// </summary>
/// <remarks>
/// <para>
/// A scan reads the whole class store on both sides, and on the reference machine it
/// takes about half a minute. That is far too long to hold the interface with, so it
/// runs on a worker thread and reports what it is doing as it goes.
/// </para>
/// <para>
/// The scan itself is read-only. Nothing in this class can write to the registry, and
/// the reader it is given has no write capability at all.
/// </para>
/// </remarks>
internal sealed class ScanService : IScanService
{
    /// <summary>
    /// Runs a scan.
    /// </summary>
    /// <param name="rules">The rules to run. Defaults to the normal set.</param>
    /// <param name="progress">Receives the progress of the scan.</param>
    /// <param name="cancellation">Stops the scan when signalled.</param>
    public async Task<ScanResult> ScanAsync(
        IReadOnlyList<IRegistryRule>? rules,
        IProgress<ScanProgress> progress,
        CancellationToken cancellation)
    {
        var reader = new WindowsRegistryReader();
        var probe = new PhysicalFileSystemProbe();

        var logger = new ProgressLogger(progress);
        var reporter = new ProgressReporter(progress);

        var scanner = new RegistryScanner(
            reader,
            probe,
            new ProtectedPathGuard(),
            logger,
            null,
            reporter);

        return await Task.Run(() => scanner.Scan(rules, cancellation), cancellation);
    }

    /// <summary>
    /// Turns the scanner's log lines into progress.
    /// </summary>
    /// <remarks>
    /// The scanner's own messages are written for a console. The GUI wants the same
    /// information in a shape it can put on screen, so the lines are recognised and
    /// turned into phases rather than shown raw.
    /// </remarks>
    private sealed class ProgressLogger : IScanLogger
    {
        private readonly IProgress<ScanProgress> _progress;

        public ProgressLogger(IProgress<ScanProgress> progress) => _progress = progress;

        public void Info(string message) => _progress.Report(
            new ScanProgress(ScanPhase.Starting, message, null, 0, 0));

        public void Debug(string message)
        {
        }

        public void Warn(string message) => _progress.Report(
            new ScanProgress(ScanPhase.Starting, message, null, 0, 0));
    }

    /// <summary>
    /// Reports the scanner's phases and rules.
    /// </summary>
    private sealed class ProgressReporter : IScanProgress
    {
        private readonly IProgress<ScanProgress> _progress;

        public ProgressReporter(IProgress<ScanProgress> progress) => _progress = progress;

        public void ReportPhase(ScanPhase phase, string message) =>
            _progress.Report(new ScanProgress(phase, message, null, 0, 0));

        public void ReportRuleCompleted(string ruleId, int completed, int total) =>
            _progress.Report(new ScanProgress(ScanPhase.RunningRules, string.Empty, ruleId, completed, total));
    }
}
