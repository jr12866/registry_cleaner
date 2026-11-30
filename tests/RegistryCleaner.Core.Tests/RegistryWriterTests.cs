using RegistryCleaner.Core.Registry;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The registry writer — the only way anything in the tool changes the registry.
/// </summary>
/// <remarks>
/// <para>
/// The writer's job is to turn a location into an action: to resolve the location to
/// the physical places it covers, to open each of them with the access the operation
/// needs, and to say honestly what happened. These tests are about those three things.
/// </para>
/// <para>
/// The access each operation asks for is part of the contract, not an implementation
/// detail. A value removal asks for the right to change values and nothing else; a key
/// removal asks for the right to delete. The fake records the access, so a test can
/// hold the writer to it.
/// </para>
/// </remarks>
public sealed class RegistryWriterTests
{
    [Fact]
    public void AValueIsRemovedFromTheKeyThatHoldsIt()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddValue(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"), "Path");

        var writer = new RegistryWriter(operations);

        var result = writer.DeleteValue(Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "Path"));

        Assert.Equal(RegistryWriteOutcome.Succeeded, result.Outcome);
        Assert.Contains("Path", result.Message, StringComparison.Ordinal);

        var deletion = Assert.Single(operations.CallsTo("DeleteValue"));
        Assert.Equal("Path", deletion.Detail);
    }

    [Fact]
    public void RemovingAValueAsksForTheRightToChangeValuesAndNothingElse()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddValue(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"), "Path");

        new RegistryWriter(operations)
            .DeleteValue(Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "Path"));

        var deletion = Assert.Single(operations.CallsTo("DeleteValue"));

        Assert.Equal(RegistryAccess.SetValue, deletion.Access);
        Assert.False(deletion.Access.HasFlag(RegistryAccess.Delete));
        Assert.False(deletion.Access.HasFlag(RegistryAccess.CreateSubKey));
    }

    [Fact]
    public void RemovingAValueThatIsNotThereIsNotAFailure()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddKey(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));

        var result = new RegistryWriter(operations)
            .DeleteValue(Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "Path"));

        Assert.Equal(RegistryWriteOutcome.NotFound, result.Outcome);
        Assert.Empty(operations.CallsTo("DeleteValue"));
    }

    [Fact]
    public void RemovingAValueNeedsAValueName()
    {
        var operations = new FakeRegistryKeyOperations();

        var result = new RegistryWriter(operations)
            .DeleteValue(new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", null, RegistryViewScope.Default));

        Assert.Equal(RegistryWriteOutcome.Refused, result.Outcome);
        Assert.Empty(operations.Calls);
    }

    [Fact]
    public void AKeyWithSubkeysIsNotRemoved()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddKey(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));
        operations.AddSubKey(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"), "Child");

        var result = new RegistryWriter(operations)
            .DeleteKey(Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));

        Assert.Equal(RegistryWriteOutcome.Refused, result.Outcome);
        Assert.Empty(operations.CallsTo("DeleteKey"));
        Assert.Contains("subkey", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AKeyIsRemovedWhenItHasNoSubkeys()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddKey(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));

        var result = new RegistryWriter(operations)
            .DeleteKey(Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));

        Assert.Equal(RegistryWriteOutcome.Succeeded, result.Outcome);

        var deletion = Assert.Single(operations.CallsTo("DeleteKey"));
        Assert.Equal(RegistryAccess.Delete, deletion.Access);
        Assert.False(deletion.Access.HasFlag(RegistryAccess.SetValue));
    }

    [Fact]
    public void RemovingATreeIsAskedForByName()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddKey(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));
        operations.AddSubKey(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"), "Child");

        var result = new RegistryWriter(operations)
            .DeleteKeyTree(Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));

        Assert.Equal(RegistryWriteOutcome.Succeeded, result.Outcome);

        var deletion = Assert.Single(operations.CallsTo("DeleteKeyTree"));
        Assert.Equal(RegistryAccess.Delete, deletion.Access);
    }

    [Fact]
    public void AKeyThatIsNotThereIsNotAFailure()
    {
        var operations = new FakeRegistryKeyOperations();

        var result = new RegistryWriter(operations)
            .DeleteKey(Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));

        Assert.Equal(RegistryWriteOutcome.NotFound, result.Outcome);
    }

    [Fact]
    public void AnErrorIsReportedRatherThanThrown()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddKey(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));
        operations.Failure = new UnauthorizedAccessException("Access is denied.");

        var result = new RegistryWriter(operations)
            .DeleteKey(Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));

        Assert.Equal(RegistryWriteOutcome.Failed, result.Outcome);
        Assert.Contains("Access is denied.", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AValueIsWrittenWithItsExactType()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddKey(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));

        var writer = new RegistryWriter(operations);

        var result = writer.SetValue(
            Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "InstallLocation"),
            new RegistryValue("InstallLocation", RegistryValueKind.ExpandString, @"%ProgramFiles%\Contoso", 40));

        Assert.Equal(RegistryWriteOutcome.Succeeded, result.Outcome);

        var write = Assert.Single(operations.CallsTo("SetValue"));
        Assert.Equal(RegistryAccess.SetValue, write.Access);
        Assert.Equal(RegistryValueKind.ExpandString, write.Kind);
    }

    [Fact]
    public void AValueIsNotWrittenIntoAKeyThatIsNotThere()
    {
        var operations = new FakeRegistryKeyOperations();

        var result = new RegistryWriter(operations)
            .SetValue(
                Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "Path"),
                new RegistryValue("Path", RegistryValueKind.String, @"C:\Contoso", 20));

        Assert.Equal(RegistryWriteOutcome.NotFound, result.Outcome);
        Assert.Empty(operations.CallsTo("SetValue"));
    }

    [Fact]
    public void AValueWithNoTypeIsNotWritten()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddKey(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso"));

        var result = new RegistryWriter(operations)
            .SetValue(
                Location(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "Empty"),
                new RegistryValue("Empty", RegistryValueKind.Unknown, Array.Empty<byte>(), 0));

        Assert.Equal(RegistryWriteOutcome.Refused, result.Outcome);
        Assert.Empty(operations.CallsTo("SetValue"));
    }

    [Fact]
    public void AKeyIsCreatedWhereItAlreadyLives()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddKey(Target(RegistryHive.HKEY_CURRENT_USER, @"Software\Classes\Contoso", RegistryViewScope.Registry64));

        var result = new RegistryWriter(operations)
            .CreateKey(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, @"Contoso", RegistryViewScope.Default));

        Assert.Equal(RegistryWriteOutcome.Succeeded, result.Outcome);

        var creation = Assert.Single(operations.CallsTo("CreateKey"));
        Assert.Equal(RegistryHive.HKEY_CURRENT_USER, creation.Target.Hive);
        Assert.Equal(@"Software\Classes\Contoso", creation.Target.KeyPath);
    }

    /// <summary>
    /// The merged class store is two real places, and a removal has to reach both.
    /// </summary>
    /// <remarks>
    /// Leaving one copy behind would leave the merged key standing, which is the thing
    /// the user asked to have removed. This is the case the whole resolution rule
    /// exists for.
    /// </remarks>
    [Fact]
    public void AValueIsRemovedFromBothClassStoresWhenBothHoldIt()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddValue(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Classes\Contoso", RegistryViewScope.Registry64), "Path");
        operations.AddValue(Target(RegistryHive.HKEY_CURRENT_USER, @"Software\Classes\Contoso", RegistryViewScope.Registry64), "Path");

        var result = new RegistryWriter(operations)
            .DeleteValue(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, @"Contoso", "Path", RegistryViewScope.Default));

        Assert.Equal(RegistryWriteOutcome.Succeeded, result.Outcome);
        Assert.Equal(2, operations.CallsTo("DeleteValue").Count());
    }

    [Fact]
    public void TheClassStoreIsResolvedToTheMachineAndTheUser()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddValue(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Classes\Contoso", RegistryViewScope.Registry64), "Path");

        new RegistryWriter(operations)
            .DeleteValue(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, @"Contoso", "Path", RegistryViewScope.Default));

        var deletion = Assert.Single(operations.CallsTo("DeleteValue"));

        Assert.Equal(RegistryHive.HKEY_LOCAL_MACHINE, deletion.Target.Hive);
        Assert.Equal(@"SOFTWARE\Classes\Contoso", deletion.Target.KeyPath);
    }

    [Fact]
    public void The32BitClassStoreIsAddressedExplicitly()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddValue(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Classes\Wow6432Node\Contoso", RegistryViewScope.Registry64), "Path");

        new RegistryWriter(operations)
            .DeleteValue(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, @"Contoso", "Path", RegistryViewScope.Registry32));

        var deletion = Assert.Single(operations.CallsTo("DeleteValue"));

        Assert.Equal(@"SOFTWARE\Classes\Wow6432Node\Contoso", deletion.Target.KeyPath);
        Assert.Equal(RegistryViewScope.Registry64, deletion.Target.View);
    }

    [Fact]
    public void AViewIsPartOfTheTarget()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddKey(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", RegistryViewScope.Registry32));

        new RegistryWriter(operations)
            .DeleteKey(new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", RegistryViewScope.Registry32));

        var deletion = Assert.Single(operations.CallsTo("DeleteKey"));

        Assert.Equal(RegistryViewScope.Registry32, deletion.Target.View);
    }

    [Fact]
    public void OneStoreSucceedingAndOneFailingIsAPartialOutcome()
    {
        var operations = new FakeRegistryKeyOperations();
        operations.AddValue(Target(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Classes\Contoso", RegistryViewScope.Registry64), "Path");
        operations.AddValue(Target(RegistryHive.HKEY_CURRENT_USER, @"Software\Classes\Contoso", RegistryViewScope.Registry64), "Path");

        // The machine's copy is removed; the user's copy cannot be.
        operations.FailureFor = target => target.Hive == RegistryHive.HKEY_CURRENT_USER
            ? new UnauthorizedAccessException("Access is denied.")
            : null;

        var result = new RegistryWriter(operations)
            .DeleteValue(new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, @"Contoso", "Path", RegistryViewScope.Default));

        Assert.Equal(RegistryWriteOutcome.Partial, result.Outcome);
        Assert.Contains("Access is denied.", result.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// A location pointing at a key rather than a value.
    /// </summary>
    private static RegistryLocation Location(RegistryHive hive, string keyPath, string? valueName = null) =>
        new(hive, keyPath, valueName, RegistryViewScope.Default);

    /// <summary>
    /// The physical place a location resolves to.
    /// </summary>
    private static RegistryTarget Target(RegistryHive hive, string keyPath, RegistryViewScope view = RegistryViewScope.Default) =>
        new(hive, keyPath, view);
}
