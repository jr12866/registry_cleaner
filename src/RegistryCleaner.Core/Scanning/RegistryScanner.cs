using System.Collections.Concurrent;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Logging;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.Core.Safety;

namespace RegistryCleaner.Core.Scanning;

/// <summary>
/// Runs the rules and produces a <see cref="ScanResult"/>.
/// </summary>
/// <remarks>
/// <para>
/// The scan is read-only. Nothing in this class can write to the registry, and the
/// reader it is given has no write capability at all (ADR-007, and invariant 1 in
/// <c>docs/SAFETY.md</c>).
/// </para>
/// <para>
/// The safety guard is applied here, centrally, to every finding the rules produce.
/// A rule cannot opt out of it: there is no way for a rule to mark its own finding as
/// exempt (ADR-008). The risk tierer runs after it and adjusts the tier for the
/// context a rule cannot see on its own — where the target sits in the registry, and
/// how good the evidence is. Like the guard, it may only ever raise a tier.
/// </para>
/// </remarks>
public sealed class RegistryScanner
{
    private readonly IRegistryReader _reader;
    private readonly IFileSystemProbe _fileSystem;
    private readonly ProtectedPathGuard _guard;
    private readonly RiskTierer _tierer;
    private readonly IScanLogger _logger;

    /// <summary>
    /// Creates a scanner.
    /// </summary>
    public RegistryScanner(
        IRegistryReader reader,
        IFileSystemProbe fileSystem,
        ProtectedPathGuard? guard = null,
        IScanLogger? logger = null,
        RiskTierer? tierer = null)
    {
        _reader = reader;
        _fileSystem = fileSystem;
        _guard = guard ?? new ProtectedPathGuard();
        _tierer = tierer ?? new RiskTierer();
        _logger = logger ?? NullScanLogger.Instance;
    }

    /// <summary>
    /// Runs the given rules.
    /// </summary>
    public ScanResult Scan(IEnumerable<IRegistryRule>? rules = null, CancellationToken cancellation = default)
    {
        var startedAt = DateTimeOffset.Now;
        var ruleList = (rules ?? RuleCatalog.Default).ToArray();

        // The reference index comes first: a rule may not claim that something is an
        // orphan without it, and building it before the rules run means they all see
        // the same map.
        _logger.Info("Building the reference index…");
        var index = new ReferenceIndexBuilder(_reader, _logger).Build(cancellation: cancellation);
        _logger.Info($"Reference index: {index.DefinitionCount} definitions, {index.ReferencedGuidCount} referenced GUIDs.");

        var context = new ScanContext(_reader, index, _fileSystem, _logger, cancellation);
        var collected = new ConcurrentBag<Finding>();

        Parallel.ForEach(ruleList, new ParallelOptions { CancellationToken = cancellation }, rule =>
        {
            try
            {
                foreach (var finding in rule.Scan(context))
                {
                    collected.Add(finding);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                // One rule failing must not take the whole scan down.
                _logger.Warn($"Rule {rule.Id} failed: {ex.Message}");
            }
        });

        var findings = collected
            .Select(finding => _guard.Evaluate(finding))
            .Select(finding => _tierer.Evaluate(finding))
            .OrderBy(finding => finding.Risk)
            .ThenByDescending(finding => finding.EstimatedBytes)
            .ThenBy(finding => finding.RuleId, StringComparer.Ordinal)
            .ThenBy(finding => finding.Location.DisplayPath, StringComparer.OrdinalIgnoreCase)
            .Select((finding, index) => finding with { Id = $"F-{index + 1:D4}" })
            .ToArray();

        var duration = DateTimeOffset.Now - startedAt;
        _logger.Info($"Scan finished: {findings.Length} findings in {duration.TotalSeconds:F1}s.");

        return new ScanResult(findings, startedAt, duration, ruleList.Length, 4, index.ReferencedGuidCount);
    }
}
