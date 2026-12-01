using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Remediation;

/// <summary>
/// The record of everything a backup contains, in a form that can be read back and
/// checked.
/// </summary>
/// <remarks>
/// <para>
/// The manifest is the authoritative record. The <c>.reg</c> file next to it is what a
/// human can import into the Registry Editor; the manifest is what the tool uses to
/// restore, verify, and explain. Both describe the same thing, and the verifier
/// checks that they still agree (<c>docs/SAFETY.md</c> §6.2).
/// </para>
/// </remarks>
/// <param name="SchemaVersion">The version of the manifest format.</param>
/// <param name="BackupId">The identifier of the backup.</param>
/// <param name="CreatedUtc">When the backup was written.</param>
/// <param name="Machine">The machine it was taken on.</param>
/// <param name="User">The user who took it.</param>
/// <param name="ScanId">The identifier of the scan the plan came from, when there was one.</param>
/// <param name="BackupSha256">The SHA-256 of the <c>.reg</c> file, in lower-case hex.</param>
/// <param name="Entries">Everything the backup holds.</param>
public sealed record BackupManifest(
    int SchemaVersion,
    string BackupId,
    DateTimeOffset CreatedUtc,
    string Machine,
    string User,
    string? ScanId,
    string BackupSha256,
    IReadOnlyList<BackupEntry> Entries)
{
    /// <summary>The manifest format this version of the tool writes.</summary>
    public const int CurrentSchemaVersion = 2;

    /// <summary>
    /// Whether this tool can read a manifest of that format version.
    /// </summary>
    /// <param name="version">The manifest's format version.</param>
    /// <remarks>
    /// Version 1 did not record where a captured key physically lived, so a restore
    /// from one puts the key back through its logical location. Version 2 records
    /// the physical store, and a restore puts the key back where it came from
    /// (ADR-028).
    /// </remarks>
    public static bool IsSupportedSchemaVersion(int version) => version is 1 or 2;
}

/// <summary>
/// One target in a backup.
/// </summary>
/// <param name="Id">The finding's identifier.</param>
/// <param name="RuleId">The rule that found it.</param>
/// <param name="Hive">The hive the target is in.</param>
/// <param name="KeyPath">The key path of the target.</param>
/// <param name="ValueName">The value name, or null when the target is the key itself.</param>
/// <param name="View">The registry view the target was read from.</param>
/// <param name="Kind">Whether the target is a key or a value.</param>
/// <param name="Risk">The risk tier.</param>
/// <param name="Confidence">The confidence.</param>
/// <param name="Evidence">The evidence that was shown to the user.</param>
/// <param name="OriginalValues">The values the target held when the backup was taken.</param>
/// <param name="SubKeyNames">The names of the target key's immediate subkeys.</param>
/// <param name="CapturedKeys">
/// Everything the <c>.reg</c> file holds for this entry: the key itself and, for a key
/// target, every key beneath it. Restoring a deleted key means restoring its whole
/// subtree, so the backup has to hold all of it.
/// </param>
/// <param name="State">
/// What the writer found when it captured the target. A target that has changed since
/// the review is captured as it is now, but marked, so that the apply step can skip it
/// rather than remove something the user never saw.
/// </param>
public sealed record BackupEntry(
    string Id,
    string RuleId,
    RegistryHive Hive,
    string KeyPath,
    string? ValueName,
    RegistryViewScope View,
    FindingKind Kind,
    RiskTier Risk,
    int Confidence,
    string Evidence,
    IReadOnlyList<BackupValue> OriginalValues,
    IReadOnlyList<string> SubKeyNames,
    IReadOnlyList<CapturedKey> CapturedKeys,
    BackupEntryState State)
{
    /// <summary>
    /// Whether this entry's target is written into the <c>.reg</c> file.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The <c>.reg</c> format has no way to say which view a key belongs to: the
    /// Registry Editor always writes the native one. A target that lives in the
    /// 32-bit view is therefore recorded in the manifest and not in the
    /// <c>.reg</c> file.
    /// </para>
    /// <para>
    /// That is not a loss. The manifest is what the tool restores from, and it
    /// restores through the registry API with the right view. The <c>.reg</c> file is
    /// the convenience copy — the one a person can import by hand — and it can only
    /// ever cover the native view.
    /// </para>
    /// </remarks>
    public bool IsInRegFile => View != RegistryViewScope.Registry32;
}

/// <summary>
/// What the backup writer found when it captured a target.
/// </summary>
public enum BackupEntryState
{
    /// <summary>The target was there and was captured.</summary>
    Captured = 0,

    /// <summary>The target is gone already — there was nothing to capture.</summary>
    Missing = 1,

    /// <summary>
    /// The target is still there, but it no longer matches the state the plan
    /// recorded. The backup holds its current state, and the apply step skips it.
    /// </summary>
    Changed = 2,
}

/// <summary>
/// One captured key and the values it held.
/// </summary>
/// <param name="KeyPath">The key path, relative to the hive.</param>
/// <param name="Values">
/// The values the key held, as the merged view showed them.
/// </param>
/// <param name="Stores">
/// Where the key physically lived, and what it held there.
/// </param>
/// <remarks>
/// <para>
/// The values above are what the machine <em>shows</em>: for a merged hive such as
/// <c>HKEY_CLASSES_ROOT</c>, that is the union of the machine's class store and the
/// user's, with the user's winning. The stores below are the physical truth: which
/// of those two stores actually held the key, and what each one held on its own.
/// </para>
/// <para>
/// A restore needs both. The stores say where to put the key back; the values say
/// what the machine will show once it is there.
/// </para>
/// <para>
/// <b>Null means the backup did not say.</b> A manifest written before version 2 has
/// no stores at all, and a restore from one puts the key back through its logical
/// location — the way the tool always did, and the only thing it could do.
/// </para>
/// </remarks>
public sealed record CapturedKey(
    string KeyPath,
    IReadOnlyList<BackupValue> Values,
    IReadOnlyList<BackupStore>? Stores = null);

/// <summary>
/// One physical store of a captured key.
/// </summary>
/// <param name="Hive">The hive the key physically lives in.</param>
/// <param name="KeyPath">The path inside that hive, including any base path.</param>
/// <param name="View">The registry view the key was read in.</param>
/// <param name="Values">The values this store held, on their own.</param>
/// <remarks>
/// <para>
/// For most keys there is one store, and it is the key itself. For a key under
/// <c>HKEY_CLASSES_ROOT</c> there are up to two: <c>HKLM\SOFTWARE\Classes</c> and
/// <c>HKCU\Software\Classes</c>. A key that is in both is recorded in both, with each
/// store's own values, because putting the merged values into both would overwrite
/// one store's contents with the other's.
/// </para>
/// </remarks>
public sealed record BackupStore(
    RegistryHive Hive,
    string KeyPath,
    RegistryViewScope View,
    IReadOnlyList<BackupValue> Values);

/// <summary>
/// One captured value.
/// </summary>
/// <remarks>
/// <para>
/// The payload is kept in a form that survives a round trip. Strings keep their exact
/// text, a multi-string keeps its order, binary data is base64 so that it survives
/// JSON unchanged, and an integer keeps its number. Nothing is re-encoded into a
/// string, because a string that is parsed back into a number is a string that can be
/// parsed back wrong.
/// </para>
/// </remarks>
/// <param name="Name">The value name. The empty string is the key's default value.</param>
/// <param name="Kind">The value's type.</param>
/// <param name="String">The text, for a string or an expand-string.</param>
/// <param name="MultiString">The entries, for a multi-string, in order.</param>
/// <param name="Base64">The data, base64-encoded, for a binary value.</param>
/// <param name="Number">The value, for a 32-bit or 64-bit integer.</param>
public sealed record BackupValue(
    string Name,
    RegistryValueKind Kind,
    string? String = null,
    IReadOnlyList<string>? MultiString = null,
    string? Base64 = null,
    long? Number = null)
{
    /// <summary>
    /// Whether this value's type can be restored exactly.
    /// </summary>
    /// <remarks>
    /// <c>REG_NONE</c> — a value with no data at all — is the one type the tool does
    /// not restore, because it carries nothing to restore.
    /// </remarks>
    public bool IsRestorable => Kind switch
    {
        RegistryValueKind.String or RegistryValueKind.ExpandString => String is not null,
        RegistryValueKind.MultiString => MultiString is not null,
        RegistryValueKind.Binary => Base64 is not null,
        RegistryValueKind.DWord or RegistryValueKind.QWord => Number is not null,
        _ => false,
    };

    /// <summary>
    /// The type as the registry names it, such as <c>REG_SZ</c>.
    /// </summary>
    public string KindName => Kind switch
    {
        RegistryValueKind.String => "REG_SZ",
        RegistryValueKind.ExpandString => "REG_EXPAND_SZ",
        RegistryValueKind.MultiString => "REG_MULTI_SZ",
        RegistryValueKind.Binary => "REG_BINARY",
        RegistryValueKind.DWord => "REG_DWORD",
        RegistryValueKind.QWord => "REG_QWORD",
        _ => "REG_NONE",
    };
}
