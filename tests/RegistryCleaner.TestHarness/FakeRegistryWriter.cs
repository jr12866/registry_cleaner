using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.TestHarness;

/// <summary>
/// An in-memory implementation of <see cref="IRegistryWriter"/>, so that the apply
/// engine can be tested without a registry.
/// </summary>
/// <remarks>
/// The fake records what it was asked to do and returns whatever the test wants it to
/// return. It never touches the registry, and it never silently succeeds: a test that
/// wants a removal to happen has to say so.
/// </remarks>
public sealed class FakeRegistryWriter : IRegistryWriter
{
    /// <summary>
    /// Every call made against this fake, in order.
    /// </summary>
    public List<(string Operation, RegistryLocation Location, RegistryValue? Value)> Calls { get; } = [];

    /// <summary>
    /// The result every call returns, unless a test replaces it.
    /// </summary>
    public RegistryWriteResult Result { get; set; } =
        RegistryWriteResult.Succeeded("The fake writer did what it was asked.");

    /// <inheritdoc />
    public RegistryWriteResult DeleteValue(RegistryLocation location)
    {
        Calls.Add(("DeleteValue", location, null));
        return Result;
    }

    /// <inheritdoc />
    public RegistryWriteResult DeleteKey(RegistryLocation key)
    {
        Calls.Add(("DeleteKey", key, null));
        return Result;
    }

    /// <inheritdoc />
    public RegistryWriteResult DeleteKeyTree(RegistryLocation key)
    {
        Calls.Add(("DeleteKeyTree", key, null));
        return Result;
    }

    /// <inheritdoc />
    public RegistryWriteResult CreateKey(RegistryLocation key)
    {
        Calls.Add(("CreateKey", key, null));
        return Result;
    }

    /// <inheritdoc />
    public RegistryWriteResult SetValue(RegistryLocation location, RegistryValue value)
    {
        Calls.Add(("SetValue", location, value));
        return Result;
    }
}
