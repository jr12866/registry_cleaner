using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// Writes a backup of a plan's targets.
/// </summary>
/// <remarks>
/// <para>
/// This is the seam between the apply engine and the backup machinery. The engine
/// depends on the seam rather than on <see cref="BackupWriter"/> so that the order
/// of operations can be tested: an apply that cannot produce a verified backup must
/// remove nothing, and that is a claim about the order, not about the backup.
/// </para>
/// </remarks>
public interface IBackupWriter
{
    /// <summary>
    /// Writes a backup of the plan's targets.
    /// </summary>
    /// <param name="plan">The plan whose targets are captured.</param>
    /// <param name="directory">Where to write the backup. Defaults to a new directory under the backups root.</param>
    /// <param name="cancellation">Stops the capture when signalled.</param>
    /// <exception cref="IOException">The backup could not be written or verified.</exception>
    BackupResult Write(
        PlanDocument plan,
        string? directory = null,
        CancellationToken cancellation = default);
}
