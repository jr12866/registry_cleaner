using RegistryCleaner.Gui.Models;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// The hand-off between reviewing a selection and removing it.
/// </summary>
/// <remarks>
/// <para>
/// The plan file is the document the removal reads. It records what each target
/// looked like at the moment it was reviewed, so that the removal can notice a
/// change that happened in between and refuse to act on it (ADR-014).
/// </para>
/// <para>
/// Writing it reads the registry, so this is the seam the view model takes it
/// through: the view model's job is to decide what goes into the plan and what the
/// user was told about it, and neither of those decisions needs a registry to test.
/// </para>
/// </remarks>
internal interface IPlanService
{
    /// <summary>
    /// Writes the plan for a selection.
    /// </summary>
    /// <param name="selected">The findings the user ticked.</param>
    /// <param name="startedAt">When the scan that found them began.</param>
    /// <returns>The path the plan was written to.</returns>
    string Write(IReadOnlyList<FindingRow> selected, DateTimeOffset startedAt);

    /// <summary>
    /// Builds the path the elevated step writes its result to.
    /// </summary>
    /// <returns>The path.</returns>
    string ResultPath();

    /// <summary>
    /// Removes a plan file, ignoring a failure to do so.
    /// </summary>
    /// <param name="path">The path, or null when there is nothing to remove.</param>
    void Delete(string? path);
}
