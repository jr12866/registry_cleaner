namespace RegistryCleaner.Core.Logging;

/// <summary>The phase a scan is in.</summary>
public enum ScanPhase
{
    /// <summary>The scan has started; nothing has been read yet.</summary>
    Starting,

    /// <summary>The reference index is being built.</summary>
    BuildingReferenceIndex,

    /// <summary>The rules are running.</summary>
    RunningRules,

    /// <summary>The rules have finished and the findings are being scored.</summary>
    Finishing,
}

/// <summary>Receives scan progress. Optional: the CLI does not use it.</summary>
/// <remarks>
/// <para>
/// <see cref="IScanLogger"/> says what happened; this says where the scan has got
/// to. The two are deliberately separate: a progress display is not a log, and a
/// log is not a progress display.
/// </para>
/// <para>
/// The interface is optional. A scanner given no progress sink simply does not
/// report, and a sink that throws does not fail the scan.
/// </para>
/// </remarks>
public interface IScanProgress
{
    /// <summary>Reports that the scan moved to a new phase.</summary>
    void ReportPhase(ScanPhase phase, string message);

    /// <summary>Reports that a rule finished.</summary>
    void ReportRuleCompleted(string ruleId, int completed, int total);
}
