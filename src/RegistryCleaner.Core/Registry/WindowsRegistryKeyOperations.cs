using Microsoft.Win32;

namespace RegistryCleaner.Core.Registry;

/// <summary>
/// The physical registry operations, over the live Windows registry.
/// </summary>
/// <remarks>
/// <para>
/// This is the only place in the product that writes to the registry. It is a thin
/// adapter: it opens a key, asks Windows to do the one thing it was asked to do, and
/// lets the exception through. Nothing here decides what should be changed — that is
/// <see cref="RegistryWriter"/>'s job, and it is decided there.
/// </para>
/// <para>
/// <b>What the platform will let us ask for.</b> The managed registry API opens a key
/// either for reading or for writing, and there is no narrower door than that: a handle
/// opened with a hand-picked <c>RegistryRights</c> comes back, but the framework
/// refuses to write through it. So "change this one value" is asked for as a write on
/// the key that holds the value, and "remove this key" is asked for as a write on the
/// key's <em>parent</em>, which is how Windows deletes a key. The rule the tool keeps is
/// the one that matters: a key is opened for writing only when it is about to be
/// changed, and <c>KEY_ALL_ACCESS</c> is never requested.
/// </para>
/// </remarks>
public sealed class WindowsRegistryKeyOperations : IRegistryKeyOperations
{
    /// <inheritdoc />
    public bool KeyExists(RegistryTarget target, RegistryAccess access)
    {
        using var key = Open(target, access);
        return key is not null;
    }

    /// <inheritdoc />
    public IReadOnlyList<string> GetSubKeyNames(RegistryTarget target, RegistryAccess access)
    {
        using var key = Open(target, access);
        return key is null ? [] : key.GetSubKeyNames();
    }

    /// <inheritdoc />
    public IReadOnlyList<string> GetValueNames(RegistryTarget target, RegistryAccess access)
    {
        using var key = Open(target, access);
        return key is null ? [] : key.GetValueNames();
    }

    /// <inheritdoc />
    public void DeleteValue(RegistryTarget target, string valueName, RegistryAccess access)
    {
        using var key = OpenForWriting(target)
            ?? throw new IOException($"The key {target.DisplayPath} does not exist.");

        key.DeleteValue(valueName, throwOnMissingValue: false);
    }

    /// <inheritdoc />
    public void DeleteKey(RegistryTarget target, bool recursive, RegistryAccess access)
    {
        var name = NameOf(target.KeyPath);

        if (name.Length == 0)
        {
            throw new ArgumentException("A hive root cannot be deleted.", nameof(target));
        }

        // A key is deleted through its parent, which is the handle that needs the
        // right to delete.
        var parent = new RegistryTarget(target.Hive, ParentPath(target.KeyPath), target.View);

        using var parentKey = OpenForWriting(parent)
            ?? throw new IOException($"The key {parent.DisplayPath} does not exist.");

        if (recursive)
        {
            parentKey.DeleteSubKeyTree(name, throwOnMissingSubKey: false);
            return;
        }

        // The platform refuses to delete a key that still has subkeys, which is the
        // behaviour we want: removing a tree is a different, bigger act.
        parentKey.DeleteSubKey(name, throwOnMissingSubKey: false);
    }

    /// <inheritdoc />
    public void CreateKey(RegistryTarget target, RegistryAccess access)
    {
        var segments = target.KeyPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);

        if (segments.Length == 0)
        {
            // The hive root always exists.
            return;
        }

        using var baseKey = OpenBaseKey(target.Hive, target.View)
            ?? throw new IOException($"The hive {target.Hive} could not be opened.");

        // The registry creates one key at a time, so a path that is three levels deep
        // needs three calls. Every level is opened for writing, because the next level
        // has to be created underneath it.
        var open = new List<RegistryKey> { baseKey };
        var current = baseKey;

        try
        {
            for (var index = 0; index < segments.Length; index++)
            {
                var child = current.CreateSubKey(segments[index], writable: index < segments.Length - 1);

                if (child is null)
                {
                    throw new IOException($"The key {target.DisplayPath} could not be created.");
                }

                open.Add(child);
                current = child;
            }
        }
        finally
        {
            for (var index = open.Count - 1; index >= 0; index--)
            {
                open[index].Dispose();
            }
        }
    }

    /// <inheritdoc />
    public void SetValue(RegistryTarget target, RegistryValue value, RegistryAccess access)
    {
        using var key = OpenForWriting(target)
            ?? throw new IOException($"The key {target.DisplayPath} does not exist.");

        key.SetValue(value.Name, DataOf(value), NativeKind(value.Kind));
    }

    /// <summary>
    /// Opens a key, or returns null when it is not there.
    /// </summary>
    /// <remarks>
    /// A read-only access opens the key for reading. Anything else opens it for
    /// writing, because that is the only door the managed API has.
    /// </remarks>
    private static RegistryKey? Open(RegistryTarget target, RegistryAccess access)
    {
        if (NeedsWrite(access))
        {
            return OpenForWriting(target);
        }

        using var baseKey = OpenBaseKey(target.Hive, target.View);

        if (baseKey is null)
        {
            return null;
        }

        if (target.KeyPath.Length == 0)
        {
            // The caller owns the handle from here.
            return baseKey;
        }

        try
        {
            return baseKey.OpenSubKey(target.KeyPath);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
        {
            return null;
        }
        finally
        {
            baseKey.Dispose();
        }
    }

    /// <summary>
    /// Opens a key for writing, or returns null when it is not there.
    /// </summary>
    private static RegistryKey? OpenForWriting(RegistryTarget target)
    {
        using var baseKey = OpenBaseKey(target.Hive, target.View);

        if (baseKey is null)
        {
            return null;
        }

        if (target.KeyPath.Length == 0)
        {
            // The caller owns the handle from here.
            return baseKey;
        }

        try
        {
            return baseKey.OpenSubKey(target.KeyPath, writable: true);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
        {
            return null;
        }
        finally
        {
            baseKey.Dispose();
        }
    }

    /// <summary>
    /// Whether an access asks for the key to be opened for writing.
    /// </summary>
    private static bool NeedsWrite(RegistryAccess access) =>
        (access & (RegistryAccess.SetValue | RegistryAccess.Delete | RegistryAccess.CreateSubKey)) != 0;

    /// <summary>
    /// Opens a hive root in a view.
    /// </summary>
    private static RegistryKey? OpenBaseKey(RegistryHive hive, RegistryViewScope view)
    {
        var registryView = view switch
        {
            RegistryViewScope.Registry64 => RegistryView.Registry64,
            RegistryViewScope.Registry32 => RegistryView.Registry32,
            _ => RegistryView.Default,
        };

        var nativeHive = hive switch
        {
            RegistryHive.HKEY_LOCAL_MACHINE => Microsoft.Win32.RegistryHive.LocalMachine,
            RegistryHive.HKEY_CURRENT_USER => Microsoft.Win32.RegistryHive.CurrentUser,
            RegistryHive.HKEY_CLASSES_ROOT => Microsoft.Win32.RegistryHive.ClassesRoot,
            RegistryHive.HKEY_USERS => Microsoft.Win32.RegistryHive.Users,
            RegistryHive.HKEY_CURRENT_CONFIG => Microsoft.Win32.RegistryHive.CurrentConfig,
            _ => Microsoft.Win32.RegistryHive.LocalMachine,
        };

        try
        {
            return RegistryKey.OpenBaseKey(nativeHive, registryView);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// The payload of a value, in the shape the registry API expects.
    /// </summary>
    private static object DataOf(RegistryValue value) => value.Kind switch
    {
        RegistryValueKind.String => value.Data as string ?? string.Empty,
        RegistryValueKind.ExpandString => value.Data as string ?? string.Empty,
        RegistryValueKind.MultiString => value.Data as string[] ?? [],
        RegistryValueKind.Binary => value.Data as byte[] ?? [],
        RegistryValueKind.DWord => value.Data is uint unsigned
            ? unsigned
            : value.Data is int signed
                ? unchecked((uint)signed)
                : 0u,
        RegistryValueKind.QWord => value.Data is ulong wide
            ? wide
            : value.Data is long number
                ? unchecked((ulong)number)
                : 0ul,
        _ => throw new ArgumentException($"A value of type {value.Kind} cannot be written.", nameof(value)),
    };

    /// <summary>
    /// The native kind of a value.
    /// </summary>
    private static Microsoft.Win32.RegistryValueKind NativeKind(RegistryValueKind kind) => kind switch
    {
        RegistryValueKind.String => Microsoft.Win32.RegistryValueKind.String,
        RegistryValueKind.ExpandString => Microsoft.Win32.RegistryValueKind.ExpandString,
        RegistryValueKind.MultiString => Microsoft.Win32.RegistryValueKind.MultiString,
        RegistryValueKind.Binary => Microsoft.Win32.RegistryValueKind.Binary,
        RegistryValueKind.DWord => Microsoft.Win32.RegistryValueKind.DWord,
        RegistryValueKind.QWord => Microsoft.Win32.RegistryValueKind.QWord,
        _ => throw new ArgumentException($"A value of type {kind} cannot be written.", nameof(kind)),
    };

    /// <summary>
    /// The path of a key's parent.
    /// </summary>
    private static string ParentPath(string path)
    {
        var cut = path.LastIndexOf('\\');
        return cut < 0 ? string.Empty : path[..cut];
    }

    /// <summary>
    /// The last segment of a path.
    /// </summary>
    private static string NameOf(string path)
    {
        var cut = path.LastIndexOf('\\');
        return cut < 0 ? path : path[(cut + 1)..];
    }
}
