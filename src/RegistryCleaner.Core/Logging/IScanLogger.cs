namespace RegistryCleaner.Core.Logging;

/// <summary>
/// A sink for scan diagnostics.
/// </summary>
/// <remarks>
/// Rules log what they decided and why. The interface is deliberately tiny so that the
/// core never depends on a logging framework — the CLI supplies a console logger, tests
/// supply nothing, and the GUI can supply its own.
/// </remarks>
public interface IScanLogger
{
    /// <summary>Records a routine progress message.</summary>
    void Info(string message);

    /// <summary>Records a detailed diagnostic.</summary>
    void Debug(string message);

    /// <summary>Records something the user should know about.</summary>
    void Warn(string message);
}

/// <summary>
/// A logger that discards everything.
/// </summary>
public sealed class NullScanLogger : IScanLogger
{
    /// <summary>The shared instance.</summary>
    public static NullScanLogger Instance { get; } = new();

    private NullScanLogger()
    {
    }

    /// <inheritdoc />
    public void Info(string message)
    {
    }

    /// <inheritdoc />
    public void Debug(string message)
    {
    }

    /// <inheritdoc />
    public void Warn(string message)
    {
    }
}
