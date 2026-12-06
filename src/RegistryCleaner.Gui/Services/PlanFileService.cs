using System.IO;
using RegistryCleaner.Core.Remediation;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// Writes the plan file that hands a reviewed selection over to the apply step.
/// </summary>
/// <remarks>
/// <para>
/// The plan is the hand-off between reviewing and removing (ADR-014). It is written
/// before anything is touched, and it records what each target looked like at that
/// moment, so that the apply step can notice a change that happened in between and
/// refuse to act on it.
/// </para>
/// <para>
/// The file lives in the user's temporary directory rather than under
/// <c>%ProgramData%</c>, because the window that writes it is not elevated and
/// <c>%ProgramData%</c> is not writable by a standard user. The elevated step that
/// reads it runs as the same user, so it can.
/// </para>
/// </remarks>
internal static class PlanFileService
{
    /// <summary>
    /// Writes a plan and returns the path it was written to.
    /// </summary>
    public static string Write(PlanDocument plan)
    {
        var path = Path.Combine(
            Path.GetTempPath(),
            $"RegistryCleaner-plan-{Guid.NewGuid():N}.json");

        PlanWriter.Write(plan, path);

        return path;
    }

    /// <summary>
    /// Removes a plan file, ignoring a failure to do so.
    /// </summary>
    public static void Delete(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return;
        }

        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The file is in the temporary directory, and the system will clear it
            // out eventually. A failure here is not worth reporting to the user.
        }
    }

    /// <summary>
    /// Builds the path the elevated step writes its result to.
    /// </summary>
    public static string ResultPath() =>
        Path.Combine(Path.GetTempPath(), $"RegistryCleaner-result-{Guid.NewGuid():N}.json");
}
