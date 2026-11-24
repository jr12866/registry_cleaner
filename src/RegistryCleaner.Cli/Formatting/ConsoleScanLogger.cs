using RegistryCleaner.Core.Logging;

namespace RegistryCleaner.Cli.Formatting;

/// <summary>
/// Writes scan diagnostics to stderr, so that stdout stays machine-readable.
/// </summary>
internal sealed class ConsoleScanLogger : IScanLogger
{
    private readonly bool _verbose;

    /// <summary>
    /// Creates a logger.
    /// </summary>
    /// <param name="verbose">Whether debug messages are shown.</param>
    public ConsoleScanLogger(bool verbose)
    {
        _verbose = verbose;
    }

    /// <inheritdoc />
    public void Info(string message) => Console.Error.WriteLine(message);

    /// <inheritdoc />
    public void Debug(string message)
    {
        if (_verbose)
        {
            Console.Error.WriteLine($"  {message}");
        }
    }

    /// <inheritdoc />
    public void Warn(string message) => Console.Error.WriteLine($"warning: {message}");
}
