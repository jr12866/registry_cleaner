namespace RegistryCleaner.Core.Registry;

/// <summary>
/// Writes to the registry.
/// </summary>
/// <remarks>
/// <para>
/// This is the only way anything in the tool changes the registry. It is deliberately
/// narrow: every method names one exact location, there is no wildcard, and the two
/// ways to remove a key are separate methods so that removing a tree is always asked
/// for by name.
/// </para>
/// <para>
/// Nothing here decides what <em>should</em> be removed. That is the apply engine's
/// job, and behind it the plan and the guard. The writer's job is to do exactly what
/// it is asked, with the least access that takes, and to say honestly what happened.
/// </para>
/// </remarks>
public interface IRegistryWriter
{
    /// <summary>
    /// Deletes one value.
    /// </summary>
    /// <param name="location">
    /// A location whose <see cref="RegistryLocation.ValueName"/> is non-null.
    /// </param>
    /// <returns>
    /// The outcome. A value that is not there is <see cref="RegistryWriteOutcome.NotFound"/>,
    /// not a failure: it was removed by somebody else, and there is nothing to undo.
    /// </returns>
    RegistryWriteResult DeleteValue(RegistryLocation location);

    /// <summary>
    /// Deletes a key that has no subkeys.
    /// </summary>
    /// <remarks>
    /// A key with subkeys is refused. Removing a tree is a bigger act than removing a
    /// key, and the caller has to say that it means it — with
    /// <see cref="DeleteKeyTree"/>.
    /// </remarks>
    /// <param name="key">The key to delete.</param>
    RegistryWriteResult DeleteKey(RegistryLocation key);

    /// <summary>
    /// Deletes a key and everything beneath it.
    /// </summary>
    /// <param name="key">The key to delete.</param>
    RegistryWriteResult DeleteKeyTree(RegistryLocation key);

    /// <summary>
    /// Creates a key, and any parent it is missing.
    /// </summary>
    /// <param name="key">The key to create.</param>
    RegistryWriteResult CreateKey(RegistryLocation key);

    /// <summary>
    /// Writes a value with its exact type.
    /// </summary>
    /// <param name="location">
    /// A location whose <see cref="RegistryLocation.ValueName"/> is non-null.
    /// </param>
    /// <param name="value">The value to write.</param>
    RegistryWriteResult SetValue(RegistryLocation location, RegistryValue value);
}
