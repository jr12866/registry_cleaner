using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-007 — an orphaned TypeLib.
/// </summary>
/// <remarks>
/// <para>
/// A TypeLib is a COM type library: the file that describes the interfaces a class
/// exposes, so that other code can call it. It is registered under
/// <c>HKCR\TypeLib\{GUID}</c>, and the registration points at the <c>.tlb</c> file
/// itself.
/// </para>
/// <para>
/// The rule reports a TypeLib when two things hold: the library file is gone, and no
/// class refers to the TypeLib. The second half is what makes the claim provable. A
/// TypeLib that a live class points at is used by that class, however quiet the
/// registration looks, and removing it breaks the class's type information.
/// </para>
/// </remarks>
public sealed class OrphanedTypeLibRule : IRegistryRule
{
    private static readonly RegistryViewScope[] Views = [RegistryViewScope.Registry64, RegistryViewScope.Registry32];

    /// <summary>
    /// The subkeys that hold the library file for a platform.
    /// </summary>
    /// <remarks>
    /// The layout is <c>TypeLib\{GUID}\version\language\platform</c>, and the platform
    /// subkey's default value is the path of the library file.
    /// </remarks>
    private static readonly string[] PlatformNames = ["win32", "win64", "wow64"];

    /// <summary>
    /// How deep below the TypeLib the platform key may sit.
    /// </summary>
    private const int PlatformDepth = 3;

    /// <inheritdoc />
    public string Id => "R-007";

    /// <inheritdoc />
    public string Name => "Orphaned TypeLib";

    /// <inheritdoc />
    public string Description =>
        "A COM type library whose file is gone and which no class refers to.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.ComRegistration;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Moderate;

    /// <inheritdoc />
    public int ConfidenceBaseline => 85;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var view in Views)
        {
            var root = new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, "TypeLib", null, view);

            if (!context.Reader.KeyExists(root))
            {
                continue;
            }

            foreach (var name in context.Reader.GetSubKeyNames(root))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                if (!RuleSupport.IsGuidName(name))
                {
                    continue;
                }

                var key = new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, $"TypeLib\\{name}", null, view);
                var finding = Evaluate(key, name, view, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one TypeLib registration.
    /// </summary>
    private Finding? Evaluate(RegistryLocation key, string typeLibName, RegistryViewScope view, ScanContext context)
    {
        var libraries = FindLibraryFiles(context, key, view);

        if (libraries.Count == 0)
        {
            // No library file named: nothing to probe, so nothing to report.
            return null;
        }

        // A class that points at this TypeLib is using it.
        if (context.References.IsReferenced(typeLibName))
        {
            return null;
        }

        foreach (var library in libraries)
        {
            var outcome = RuleSupport.Probe(context, library.Path, view);

            if (outcome.Result == FileProbeResult.Exists)
            {
                // One of the platform files is still there: the TypeLib is in use.
                return null;
            }

            if (outcome.IsUnverifiable)
            {
                return new Finding(
                    Id,
                    Id,
                    key,
                    $"TypeLib {typeLibName} could not be verified",
                    "This type library points at a file that could not be checked. The file may be " +
                    "on a network share or removable drive that is not currently connected, so this " +
                    "is reported without confidence.",
                    $"TypeLib {typeLibName} points at '{library.Path}', which could not be verified.",
                    InherentRisk,
                    ConfidenceScorer.UnverifiableCap,
                    Category);
            }

            // An in-box component belongs to Windows itself and is never reported.
            if (RuleSupport.IsInBoxComponent(context, library.Path, view))
            {
                return null;
            }
        }

        var missing = libraries[0];

        return new Finding(
            Id,
            Id,
            key,
            $"TypeLib {typeLibName} points at a file that is gone",
            "This type library points at a library file that is no longer installed, and no class " +
            "refers to the type library. It is the residue of a program that was uninstalled.",
            $"TypeLib {typeLibName} points at '{missing.Path}', which does not exist, and no CLSID or " +
            "Interface registration refers to this type library.",
            InherentRisk,
            ConfidenceBaseline,
            Category);
    }

    /// <summary>
    /// Finds the library files a TypeLib registration points at.
    /// </summary>
    /// <remarks>
    /// The platform key may sit at different depths in different registrations, so the
    /// subtree is walked to a fixed depth rather than to a fixed path.
    /// </remarks>
    private static List<LibraryFile> FindLibraryFiles(ScanContext context, RegistryLocation key, RegistryViewScope view)
    {
        var found = new List<LibraryFile>();
        var pending = new Stack<(RegistryLocation Key, int Depth)>();
        pending.Push((key, 0));

        while (pending.Count > 0)
        {
            var (current, depth) = pending.Pop();

            foreach (var name in context.Reader.GetSubKeyNames(current))
            {
                var child = current with { KeyPath = $"{current.KeyPath}\\{name}" };

                if (PlatformNames.Contains(name, StringComparer.OrdinalIgnoreCase))
                {
                    var value = context.Reader.GetValue(child.WithValue(string.Empty));

                    if (value is not null)
                    {
                        var path = ExecutablePath.AsPath(value.Value.AsString());

                        if (path is not null && !IsBareName(path))
                        {
                            found.Add(new LibraryFile(name, path));
                        }
                    }

                    continue;
                }

                if (depth < PlatformDepth)
                {
                    pending.Push((child, depth + 1));
                }
            }
        }

        return found;
    }

    /// <summary>
    /// Returns whether a value is a bare file name rather than a path.
    /// </summary>
    /// <remarks>
    /// A bare name is resolved through the system's own search path, so there is
    /// nothing on disk to probe and nothing that can be missing.
    /// </remarks>
    private static bool IsBareName(string path) => path.IndexOfAny(['\\', '/']) < 0;

    /// <summary>
    /// One library file a TypeLib registration points at.
    /// </summary>
    /// <param name="Platform">The platform subkey it was found under.</param>
    /// <param name="Path">The path of the library file.</param>
    private sealed record LibraryFile(string Platform, string Path);
}
