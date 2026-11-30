using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.TestHarness;

/// <summary>
/// One recorded call to <see cref="IRegistryKeyOperations"/>.
/// </summary>
/// <param name="Operation">Which operation was called.</param>
/// <param name="Target">The physical key it was called on.</param>
/// <param name="Access">The access it asked for.</param>
/// <param name="Detail">The value name, the subkey name, or nothing.</param>
/// <param name="Kind">The type of the value that was written, when one was.</param>
public sealed record RegistryOperation(
    string Operation,
    RegistryTarget Target,
    RegistryAccess Access,
    string? Detail,
    RegistryValueKind? Kind = null);

/// <summary>
/// An in-memory implementation of <see cref="IRegistryKeyOperations"/>, so that the
/// writer can be tested without a registry.
/// </summary>
/// <remarks>
/// <para>
/// The fake is physical, like the real thing: it holds keys, values and subkeys under
/// exact targets, and it records every call that is made — including the access each
/// one asked for. That is what lets a test say "a value removal asked for the right to
/// change values and nothing else", which is a claim about behaviour rather than about
/// intent.
/// </para>
/// <para>
/// See ADR-017 in <c>docs/DECISIONS.md</c>.
/// </para>
/// </remarks>
public sealed class FakeRegistryKeyOperations : IRegistryKeyOperations
{
    private readonly HashSet<string> _keys = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, HashSet<string>> _values = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, HashSet<string>> _subKeys = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Every call made against this fake, in order.
    /// </summary>
    public List<RegistryOperation> Calls { get; } = [];

    /// <summary>
    /// When set, every operation throws it. Used to exercise the failure paths.
    /// </summary>
    public Exception? Failure { get; set; }

    /// <summary>
    /// When set, an operation on a matching target throws what it returns. Used to
    /// exercise the case where one store of a merged location fails and another does not.
    /// </summary>
    public Func<RegistryTarget, Exception?>? FailureFor { get; set; }

    /// <summary>
    /// Adds a key.
    /// </summary>
    /// <param name="target">The key to add.</param>
    public FakeRegistryKeyOperations AddKey(RegistryTarget target)
    {
        _keys.Add(KeyOf(target));
        return this;
    }

    /// <summary>
    /// Adds a value to a key, creating the key if it is not there.
    /// </summary>
    /// <param name="target">The key holding the value.</param>
    /// <param name="valueName">The value's name. The empty string is the default value.</param>
    public FakeRegistryKeyOperations AddValue(RegistryTarget target, string valueName)
    {
        AddKey(target);

        if (!_values.TryGetValue(KeyOf(target), out var names))
        {
            names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            _values[KeyOf(target)] = names;
        }

        names.Add(valueName);

        return this;
    }

    /// <summary>
    /// Adds a subkey to a key, creating the key if it is not there.
    /// </summary>
    /// <param name="target">The key holding the subkey.</param>
    /// <param name="subKeyName">The subkey's name.</param>
    public FakeRegistryKeyOperations AddSubKey(RegistryTarget target, string subKeyName)
    {
        AddKey(target);

        if (!_subKeys.TryGetValue(KeyOf(target), out var names))
        {
            names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            _subKeys[KeyOf(target)] = names;
        }

        names.Add(subKeyName);

        return this;
    }

    /// <inheritdoc />
    public bool KeyExists(RegistryTarget target, RegistryAccess access)
    {
        Record("KeyExists", target, access, null);
        Throw(target);
        return _keys.Contains(KeyOf(target));
    }

    /// <inheritdoc />
    public IReadOnlyList<string> GetSubKeyNames(RegistryTarget target, RegistryAccess access)
    {
        Record("GetSubKeyNames", target, access, null);
        Throw(target);

        return _subKeys.TryGetValue(KeyOf(target), out var names)
            ? names.OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToArray()
            : [];
    }

    /// <inheritdoc />
    public IReadOnlyList<string> GetValueNames(RegistryTarget target, RegistryAccess access)
    {
        Record("GetValueNames", target, access, null);
        Throw(target);

        return _values.TryGetValue(KeyOf(target), out var names)
            ? names.OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToArray()
            : [];
    }

    /// <inheritdoc />
    public void DeleteValue(RegistryTarget target, string valueName, RegistryAccess access)
    {
        Record("DeleteValue", target, access, valueName);
        Throw(target);

        if (_values.TryGetValue(KeyOf(target), out var names))
        {
            names.Remove(valueName);
        }
    }

    /// <inheritdoc />
    public void DeleteKey(RegistryTarget target, bool recursive, RegistryAccess access)
    {
        Record(recursive ? "DeleteKeyTree" : "DeleteKey", target, access, null);
        Throw(target);

        _keys.Remove(KeyOf(target));
        _values.Remove(KeyOf(target));
        _subKeys.Remove(KeyOf(target));
    }

    /// <inheritdoc />
    public void CreateKey(RegistryTarget target, RegistryAccess access)
    {
        Record("CreateKey", target, access, null);
        Throw(target);

        AddKey(target);
    }

    /// <inheritdoc />
    public void SetValue(RegistryTarget target, RegistryValue value, RegistryAccess access)
    {
        Record("SetValue", target, access, value.Name, value.Kind);
        Throw(target);

        AddValue(target, value.Name);
    }

    /// <summary>
    /// The calls of one kind.
    /// </summary>
    /// <param name="operation">The operation to look for.</param>
    public IEnumerable<RegistryOperation> CallsTo(string operation) =>
        Calls.Where(call => string.Equals(call.Operation, operation, StringComparison.Ordinal));

    private void Record(
        string operation,
        RegistryTarget target,
        RegistryAccess access,
        string? detail,
        RegistryValueKind? kind = null) =>
        Calls.Add(new RegistryOperation(operation, target, access, detail, kind));

    private void Throw(RegistryTarget target)
    {
        if (Failure is not null)
        {
            throw Failure;
        }

        var failure = FailureFor?.Invoke(target);

        if (failure is not null)
        {
            throw failure;
        }
    }

    private static string KeyOf(RegistryTarget target) => $"{target.Hive}|{target.View}|{target.KeyPath}";
}
