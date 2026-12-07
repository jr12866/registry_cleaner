using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Gui.Models;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// The real plan service: it reads the registry, writes the plan file, and cleans
/// the file up afterwards.
/// </summary>
/// <remarks>
/// The plan file lives in the user's temporary directory rather than under
/// <c>%ProgramData%</c>, because the window that writes it is not elevated and
/// <c>%ProgramData%</c> is not writable by a standard user. The elevated step that
/// reads it runs as the same user, so it can.
/// </remarks>
internal sealed class PlanService : IPlanService
{
    /// <inheritdoc />
    public string Write(IReadOnlyList<FindingRow> selected, DateTimeOffset startedAt)
    {
        var plan = new PlanBuilder(new WindowsRegistryReader()).Build(
            [.. selected.Select(row => row.Finding)],
            startedAt);

        return PlanFileService.Write(plan);
    }

    /// <inheritdoc />
    public string ResultPath() => PlanFileService.ResultPath();

    /// <inheritdoc />
    public void Delete(string? path) => PlanFileService.Delete(path);
}
