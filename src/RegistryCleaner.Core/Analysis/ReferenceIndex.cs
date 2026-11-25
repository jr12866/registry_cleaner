using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Analysis;

/// <summary>
/// A map of every GUID referenced across the scanned hives, and of the keys that
/// reference them.
/// </summary>
/// <remarks>
/// <para>
/// This is the mechanism that makes an "orphan" claim provable rather than a guess
/// (ADR-009). A rule may say "nothing references this" only when this index says so,
/// and the index can say so only because it was built from a walk of the whole class
/// store.
/// </para>
/// <para>
/// The index distinguishes two things that are easy to confuse:
/// </para>
/// <list type="bullet">
///   <item><description>
///     A <em>definition</em> — the key that <em>is</em> the GUID, such as
///     <c>HKCR\CLSID\{…}</c>. Defining something is not referencing it.
///   </description></item>
///   <item><description>
///     A <em>reference</em> — some other key or value that mentions the GUID, such as
///     an extension handler's <c>TreatAs</c> value.
///   </description></item>
/// </list>
/// <para>
/// ProgIDs are indexed too, because the reference chain runs through them: an
/// extension names a ProgID, the ProgID names a CLSID, and removing the CLSID breaks
/// the extension. A CLSID whose only ProgID is itself referenced is referenced.
/// </para>
/// </remarks>
public sealed class ReferenceIndex
{
    private readonly Dictionary<string, IReadOnlyList<RegistryLocation>> _guidReferences;
    private readonly Dictionary<string, RegistryLocation> _definitions;
    private readonly Dictionary<string, IReadOnlyList<string>> _progIdsByClsid;
    private readonly Dictionary<string, string> _clsidByProgId;
    private readonly Dictionary<string, IReadOnlyList<RegistryLocation>> _progIdReferences;

    internal ReferenceIndex(
        Dictionary<string, IReadOnlyList<RegistryLocation>> guidReferences,
        Dictionary<string, RegistryLocation> definitions,
        Dictionary<string, IReadOnlyList<string>> progIdsByClsid,
        Dictionary<string, string> clsidByProgId,
        Dictionary<string, IReadOnlyList<RegistryLocation>> progIdReferences)
    {
        _guidReferences = guidReferences;
        _definitions = definitions;
        _progIdsByClsid = progIdsByClsid;
        _clsidByProgId = clsidByProgId;
        _progIdReferences = progIdReferences;
    }

    /// <summary>An empty index, for tests and for scans that build no index.</summary>
    public static ReferenceIndex Empty { get; } = new(
        new Dictionary<string, IReadOnlyList<RegistryLocation>>(StringComparer.OrdinalIgnoreCase),
        new Dictionary<string, RegistryLocation>(StringComparer.OrdinalIgnoreCase),
        new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase),
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
        new Dictionary<string, IReadOnlyList<RegistryLocation>>(StringComparer.OrdinalIgnoreCase));

    /// <summary>The number of GUIDs with at least one reference.</summary>
    public int ReferencedGuidCount => _guidReferences.Count;

    /// <summary>The number of GUIDs that are defined in the scanned hives.</summary>
    public int DefinitionCount => _definitions.Count;

    /// <summary>
    /// Returns whether the GUID is defined by a key in the scanned hives.
    /// </summary>
    public bool IsDefined(string guid) =>
        guid is not null && _definitions.ContainsKey(Normalize(guid));

    /// <summary>
    /// Returns the key that defines the GUID, when there is one.
    /// </summary>
    public RegistryLocation? GetDefinition(string guid)
    {
        if (guid is null)
        {
            return null;
        }

        return _definitions.TryGetValue(Normalize(guid), out var location) ? location : null;
    }

    /// <summary>
    /// Returns the locations that reference the GUID directly.
    /// </summary>
    public IReadOnlyList<RegistryLocation> GetReferences(string guid)
    {
        if (guid is null)
        {
            return Array.Empty<RegistryLocation>();
        }

        return _guidReferences.TryGetValue(Normalize(guid), out var locations)
            ? locations
            : Array.Empty<RegistryLocation>();
    }

    /// <summary>
    /// Returns whether anything references the GUID.
    /// </summary>
    /// <remarks>
    /// A GUID is referenced when a key mentions it directly, or when a ProgID that maps
    /// to it is mentioned somewhere. The second case is what stops a shared COM object
    /// from being reported as an orphan.
    /// </remarks>
    public bool IsReferenced(string guid) => IsReferenced(guid, null);

    /// <summary>
    /// Returns whether anything references the GUID, ignoring the references the
    /// caller excludes.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A registration that points at a class is itself a reference to that class. When
    /// a rule asks "is anything still using this class?", the registration under
    /// examination must not answer the question on its own — otherwise every handler
    /// would vouch for the class it registers.
    /// </para>
    /// <para>
    /// The filter is applied to both kinds of reference: the direct GUID mentions and
    /// the ProgID-mediated ones.
    /// </para>
    /// </remarks>
    /// <param name="guid">The GUID to look for.</param>
    /// <param name="include">
    /// A filter over the referencing locations. A location that the filter rejects is
    /// ignored. When <see langword="null"/>, every reference counts.
    /// </param>
    public bool IsReferenced(string guid, Func<RegistryLocation, bool>? include)
    {
        if (guid is null)
        {
            return false;
        }

        var normalized = Normalize(guid);

        foreach (var location in GetReferences(normalized))
        {
            if (include is null || include(location))
            {
                return true;
            }
        }

        if (!_progIdsByClsid.TryGetValue(normalized, out var progIds))
        {
            return false;
        }

        foreach (var progId in progIds)
        {
            if (!_clsidByProgId.ContainsKey(progId))
            {
                continue;
            }

            // The ProgID maps to this CLSID; if the ProgID itself is referenced
            // anywhere, the CLSID is referenced too.
            foreach (var location in GetProgIdReferences(progId))
            {
                if (include is null || include(location))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Returns the locations that reference a ProgID.
    /// </summary>
    public IReadOnlyList<RegistryLocation> GetProgIdReferences(string progId)
    {
        if (progId is null)
        {
            return Array.Empty<RegistryLocation>();
        }

        return _progIdReferences.TryGetValue(progId, out var locations)
            ? locations
            : Array.Empty<RegistryLocation>();
    }

    /// <summary>
    /// Returns the CLSID a ProgID resolves to, when one is known.
    /// </summary>
    public string? GetClsidForProgId(string progId)
    {
        if (progId is null)
        {
            return null;
        }

        return _clsidByProgId.TryGetValue(progId, out var clsid) ? clsid : null;
    }

    /// <summary>
    /// Normalizes a GUID to the canonical uppercase braced form.
    /// </summary>
    public static string Normalize(string guid) =>
        Guid.TryParse(guid, out var parsed) ? $"{{{parsed.ToString().ToUpperInvariant()}}}" : guid.Trim().ToUpperInvariant();
}
