using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Logging;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules;

/// <summary>
/// Everything a rule is allowed to look at.
/// </summary>
/// <remarks>
/// A rule receives the reader, the reference index, the file-system probe, a logger and
/// a cancellation token. It never touches the registry or the disk directly, which is
/// what lets a rule be tested against a fake registry and a fake disk (ADR-017).
/// </remarks>
public sealed class ScanContext
{
    /// <summary>
    /// Creates a scan context.
    /// </summary>
    public ScanContext(
        IRegistryReader reader,
        ReferenceIndex references,
        IFileSystemProbe fileSystem,
        IScanLogger? logger = null,
        CancellationToken cancellation = default)
    {
        Reader = reader;
        References = references;
        FileSystem = fileSystem;
        Logger = logger ?? NullScanLogger.Instance;
        Cancellation = cancellation;
    }

    /// <summary>Read-only registry access.</summary>
    public IRegistryReader Reader { get; }

    /// <summary>
    /// The map of GUID references. A rule may not claim that something is an orphan
    /// without consulting this (ADR-009).
    /// </summary>
    public ReferenceIndex References { get; }

    /// <summary>Filesystem probing, with <c>Unverifiable</c> as a first-class outcome.</summary>
    public IFileSystemProbe FileSystem { get; }

    /// <summary>Diagnostics.</summary>
    public IScanLogger Logger { get; }

    /// <summary>Cancellation.</summary>
    public CancellationToken Cancellation { get; }
}
