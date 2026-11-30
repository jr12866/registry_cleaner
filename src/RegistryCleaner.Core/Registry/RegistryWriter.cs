namespace RegistryCleaner.Core.Registry;

/// <summary>
/// Writes to the registry through <see cref="IRegistryKeyOperations"/>.
/// </summary>
/// <remarks>
/// <para>
/// The writer is where a location becomes an action. It resolves the location to the
/// physical places it covers, opens each of them with the least access the operation
/// needs, and reports what happened — including the parts that did not happen.
/// </para>
/// <para>
/// <b>A merged location is more than one place.</b> <c>HKEY_CLASSES_ROOT</c> is the union
/// of the machine's class store and the user's, so a removal has to reach both of them:
/// leaving one behind would leave the merged key standing, which is the thing the user
/// asked to have removed. A creation has to pick one, and it picks the place that
/// already holds the key.
/// </para>
/// <para>
/// <b>The rights are minimal.</b> A value is removed with the right to change values and
/// nothing else; a key is removed with the right to delete and nothing else. The writer
/// never asks for more access than the operation uses, and never for
/// <c>KEY_ALL_ACCESS</c>.
/// </para>
/// </remarks>
public sealed class RegistryWriter : IRegistryWriter
{
    private readonly IRegistryKeyOperations _operations;

    /// <summary>
    /// Creates a writer over a set of physical operations.
    /// </summary>
    /// <param name="operations">The operations to perform.</param>
    public RegistryWriter(IRegistryKeyOperations operations) => _operations = operations;

    /// <summary>
    /// Creates a writer over the live Windows registry.
    /// </summary>
    public RegistryWriter()
        : this(new WindowsRegistryKeyOperations())
    {
    }

    /// <inheritdoc />
    public RegistryWriteResult DeleteValue(RegistryLocation location)
    {
        if (location.ValueName is null)
        {
            return RegistryWriteResult.Refused(
                "A value removal needs a value name. The location points at a key, and a key is not a value.");
        }

        var valueName = location.ValueName;
        var deleted = 0;
        var problems = new List<string>();

        foreach (var target in Targets(location))
        {
            try
            {
                if (!HoldsValue(target, valueName))
                {
                    continue;
                }

                // The check above read the key; the removal asks for the right to
                // change values and nothing else.
                _operations.DeleteValue(target, valueName, RegistryAccess.SetValue);
                deleted++;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
            {
                problems.Add($"{target.DisplayPath}: {ex.Message}");
            }
        }

        if (deleted > 0 && problems.Count == 0)
        {
            return RegistryWriteResult.Succeeded($"Removed the value '{valueName}'.");
        }

        if (deleted > 0)
        {
            return RegistryWriteResult.Partial(
                $"Removed the value '{valueName}' from {deleted} of the places it was in. " +
                string.Join(" ", problems));
        }

        if (problems.Count > 0)
        {
            return RegistryWriteResult.Failed(
                $"The value '{valueName}' could not be removed. " + string.Join(" ", problems));
        }

        return RegistryWriteResult.NotFound($"There is no value named '{valueName}' in {location.AsKey().DisplayPath}.");
    }

    /// <inheritdoc />
    public RegistryWriteResult DeleteKey(RegistryLocation key)
    {
        var deleted = 0;
        var refused = new List<string>();
        var problems = new List<string>();

        foreach (var target in Targets(key))
        {
            try
            {
                if (!_operations.KeyExists(target, RegistryAccess.Read))
                {
                    continue;
                }

                var subKeyNames = _operations.GetSubKeyNames(target, RegistryAccess.Read);

                if (subKeyNames.Count > 0)
                {
                    // Removing a tree is a bigger act than removing a key, and it is
                    // asked for by name. A key that still has children is left alone.
                    refused.Add($"{target.DisplayPath} still holds {subKeyNames.Count} subkey(s).");
                    continue;
                }

                _operations.DeleteKey(target, recursive: false, RegistryAccess.Delete);
                deleted++;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
            {
                problems.Add($"{target.DisplayPath}: {ex.Message}");
            }
        }

        return SummariseKeyRemoval(key, deleted, refused, problems, "removed");
    }

    /// <inheritdoc />
    public RegistryWriteResult DeleteKeyTree(RegistryLocation key)
    {
        var deleted = 0;
        var problems = new List<string>();

        foreach (var target in Targets(key))
        {
            try
            {
                if (!_operations.KeyExists(target, RegistryAccess.Read))
                {
                    continue;
                }

                _operations.DeleteKey(target, recursive: true, RegistryAccess.Delete);
                deleted++;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
            {
                problems.Add($"{target.DisplayPath}: {ex.Message}");
            }
        }

        return SummariseKeyRemoval(key, deleted, [], problems, "removed with everything beneath it");
    }

    /// <inheritdoc />
    public RegistryWriteResult CreateKey(RegistryLocation key)
    {
        RegistryTarget chosen;

        try
        {
            chosen = ChooseForCreation(Targets(key));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
        {
            return RegistryWriteResult.Failed($"The key {key.AsKey().DisplayPath} could not be created: {ex.Message}");
        }

        try
        {
            _operations.CreateKey(chosen, RegistryAccess.CreateSubKey);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
        {
            return RegistryWriteResult.Failed($"The key {chosen.DisplayPath} could not be created: {ex.Message}");
        }

        return RegistryWriteResult.Succeeded($"Created the key {chosen.DisplayPath}.");
    }

    /// <inheritdoc />
    public RegistryWriteResult SetValue(RegistryLocation location, RegistryValue value)
    {
        if (location.ValueName is null)
        {
            return RegistryWriteResult.Refused(
                "A value write needs a value name. The location points at a key, and a key is not a value.");
        }

        if (value.Kind == RegistryValueKind.Unknown)
        {
            // REG_NONE carries no data, so there is nothing to write. Writing it would
            // create a value that cannot be restored and cannot be read back.
            return RegistryWriteResult.Refused(
                $"The value '{value.Name}' has a type that cannot be written exactly, so it was not written.");
        }

        RegistryTarget? target;

        try
        {
            target = ChooseForValue(location);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
        {
            return RegistryWriteResult.Failed($"The value '{value.Name}' could not be written: {ex.Message}");
        }

        if (!target.HasValue)
        {
            return RegistryWriteResult.NotFound(
                $"The key {location.AsKey().DisplayPath} does not exist, so the value '{value.Name}' was not written.");
        }

        try
        {
            // The location names the value; the value's own name is only its payload
            // carrier, and the two have to agree.
            _operations.SetValue(target.Value, value with { Name = location.ValueName }, RegistryAccess.SetValue);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
        {
            return RegistryWriteResult.Failed($"The value '{value.Name}' could not be written: {ex.Message}");
        }

        return RegistryWriteResult.Succeeded($"Wrote the value '{value.Name}'.");
    }

    /// <summary>
    /// The physical places a location covers.
    /// </summary>
    private IReadOnlyList<RegistryTarget> Targets(RegistryLocation location) =>
        RegistryHivePlan.For(location)
            .Select(probe => new RegistryTarget(probe.Hive, RegistryHivePlan.FullPath(probe, location.KeyPath), probe.View))
            .ToArray();

    /// <summary>
    /// Whether a physical key holds a value.
    /// </summary>
    private bool HoldsValue(RegistryTarget target, string valueName)
    {
        if (!_operations.KeyExists(target, RegistryAccess.Read))
        {
            return false;
        }

        return _operations
            .GetValueNames(target, RegistryAccess.Read)
            .Any(name => string.Equals(name, valueName, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Chooses where a new key should be created.
    /// </summary>
    /// <remarks>
    /// The place that already holds the key is the place a value belongs: a merged
    /// location that lives in one store must not be recreated in the other. When the key
    /// lives nowhere — because it was removed and is being put back — the first place
    /// the plan names is used, and the result says which one that was.
    /// </remarks>
    private RegistryTarget ChooseForCreation(IReadOnlyList<RegistryTarget> targets)
    {
        foreach (var target in targets)
        {
            if (_operations.KeyExists(target, RegistryAccess.Read))
            {
                return target;
            }
        }

        return targets[0];
    }

    /// <summary>
    /// Chooses where a value should be written.
    /// </summary>
    /// <remarks>
    /// A value belongs to the key that holds it. The key has to exist: writing a value
    /// into a key that is not there would create a key nobody asked for.
    /// </remarks>
    private RegistryTarget? ChooseForValue(RegistryLocation location)
    {
        foreach (var target in Targets(location))
        {
            if (_operations.KeyExists(target, RegistryAccess.Read))
            {
                return target;
            }
        }

        return null;
    }

    /// <summary>
    /// Turns the outcome of a key removal into a result.
    /// </summary>
    private static RegistryWriteResult SummariseKeyRemoval(
        RegistryLocation key,
        int deleted,
        IReadOnlyList<string> refused,
        IReadOnlyList<string> problems,
        string verb)
    {
        if (deleted > 0 && refused.Count == 0 && problems.Count == 0)
        {
            return RegistryWriteResult.Succeeded($"The key {key.AsKey().DisplayPath} was {verb}.");
        }

        if (deleted > 0)
        {
            return RegistryWriteResult.Partial(
                $"The key {key.AsKey().DisplayPath} was {verb} in {deleted} place(s), and not everywhere. " +
                string.Join(" ", refused) + " " + string.Join(" ", problems));
        }

        if (refused.Count > 0)
        {
            return RegistryWriteResult.Refused(
                $"The key {key.AsKey().DisplayPath} was not removed. " + string.Join(" ", refused));
        }

        if (problems.Count > 0)
        {
            return RegistryWriteResult.Failed(
                $"The key {key.AsKey().DisplayPath} could not be removed. " + string.Join(" ", problems));
        }

        return RegistryWriteResult.NotFound($"There is no key at {key.AsKey().DisplayPath}.");
    }
}
