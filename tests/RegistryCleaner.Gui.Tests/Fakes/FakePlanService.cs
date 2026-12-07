using System.IO;
using RegistryCleaner.Gui.Models;
using RegistryCleaner.Gui.Services;

namespace RegistryCleaner.Gui.Tests.Fakes;

/// <summary>
/// The plan hand-off, without the registry.
/// </summary>
/// <remarks>
/// Writing a real plan reads the registry to record what each target looked like.
/// A test needs to know which findings went into the plan, not what the registry
/// said, so this one only remembers.
/// </remarks>
internal sealed class FakePlanService : IPlanService
{
    /// <summary>Every selection that was written, in order.</summary>
    public List<IReadOnlyList<FindingRow>> Written { get; } = [];

    /// <summary>Every plan file that was deleted, in order.</summary>
    public List<string?> Deleted { get; } = [];

    /// <summary>The findings that went into the last plan.</summary>
    public IReadOnlyList<FindingRow> LastSelection => Written.Count == 0 ? [] : Written[^1];

    /// <inheritdoc />
    public string Write(IReadOnlyList<FindingRow> selected, DateTimeOffset startedAt)
    {
        Written.Add(selected);

        return Path.Combine(Path.GetTempPath(), $"RegistryCleaner-test-plan-{Guid.NewGuid():N}.json");
    }

    /// <inheritdoc />
    public string ResultPath() =>
        Path.Combine(Path.GetTempPath(), $"RegistryCleaner-test-result-{Guid.NewGuid():N}.json");

    /// <inheritdoc />
    public void Delete(string? path) => Deleted.Add(path);
}
