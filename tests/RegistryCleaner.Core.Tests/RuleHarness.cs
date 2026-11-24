using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// Runs a rule against a fixture registry and a fake disk.
/// </summary>
/// <remarks>
/// Every rule test goes through here, so that each rule is exercised exactly the way
/// the product exercises it: against a fake registry, a fake filesystem and a real
/// reference index built from that fake registry.
/// </remarks>
internal static class RuleHarness
{
    /// <summary>
    /// The directory the fixture files are copied to.
    /// </summary>
    public static string FixtureDirectory => Path.Combine(AppContext.BaseDirectory, "Fixtures");

    /// <summary>
    /// Loads a fixture file.
    /// </summary>
    public static FakeRegistryReader LoadFixture(string fixtureName)
    {
        var path = Path.Combine(FixtureDirectory, fixtureName);

        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"Fixture '{fixtureName}' was not found at '{path}'.", path);
        }

        return FakeRegistryReader.FromFixture(path);
    }

    /// <summary>
    /// Runs a rule over a fixture.
    /// </summary>
    /// <param name="rule">The rule to run.</param>
    /// <param name="fixture">The fixture file name.</param>
    /// <param name="existingPaths">Paths the fake disk should report as existing.</param>
    /// <param name="unverifiablePaths">Paths the fake disk cannot reach.</param>
    public static IReadOnlyList<Finding> Run(
        IRegistryRule rule,
        string fixture,
        IEnumerable<string>? existingPaths = null,
        IEnumerable<string>? unverifiablePaths = null)
    {
        var reader = LoadFixture(fixture);

        var probe = new FakeFileSystemProbe();
        if (existingPaths is not null)
        {
            probe.WithExisting(existingPaths.ToArray());
        }

        if (unverifiablePaths is not null)
        {
            probe.WithUnverifiable(unverifiablePaths.ToArray());
        }

        var index = new ReferenceIndexBuilder(reader).Build();
        var context = new ScanContext(reader, index, probe);

        return rule.Scan(context).ToArray();
    }

    /// <summary>
    /// Runs a rule over an in-memory registry.
    /// </summary>
    public static IReadOnlyList<Finding> Run(
        IRegistryRule rule,
        FakeRegistryReader reader,
        IEnumerable<string>? existingPaths = null,
        IEnumerable<string>? unverifiablePaths = null)
    {
        var probe = new FakeFileSystemProbe();
        if (existingPaths is not null)
        {
            probe.WithExisting(existingPaths.ToArray());
        }

        if (unverifiablePaths is not null)
        {
            probe.WithUnverifiable(unverifiablePaths.ToArray());
        }

        var index = new ReferenceIndexBuilder(reader).Build();
        var context = new ScanContext(reader, index, probe);

        return rule.Scan(context).ToArray();
    }
}
