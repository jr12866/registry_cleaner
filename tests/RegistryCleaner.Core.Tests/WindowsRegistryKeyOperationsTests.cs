using Microsoft.Win32;
using RegistryCleaner.Core.Registry;
using RegistryHive = RegistryCleaner.Core.Registry.RegistryHive;
using RegistryValueKind = RegistryCleaner.Core.Registry.RegistryValueKind;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The registry writer, against the real Windows registry.
/// </summary>
/// <remarks>
/// <para>
/// This is the one test class that writes to the machine. It creates one scratch key
/// under <c>HKCU\Software\RegistryCleanerTests\</c> with a unique name, exercises the
/// writer against it, and removes it afterwards — with the raw registry API rather
/// than with the code under test, so that a broken removal cannot leave the key
/// behind.
/// </para>
/// <para>
/// It exists because the managed registry API does not behave the way its
/// documentation suggests: a key opened with hand-picked rights comes back, but the
/// framework refuses to write through it, and only the "writable" opening works. That
/// was found by asking the platform rather than by reading about it, and it is the
/// kind of thing that only a real registry can tell you.
/// </para>
/// <para>
/// Everything it touches is under the current user's own key, and it needs no
/// elevation. The 32-bit class store is not exercised here: writing to it means
/// writing to <c>HKLM\SOFTWARE\Classes\Wow6432Node</c>, which is the machine's, and
/// the view resolution for it is covered by the unit tests instead.
/// </para>
/// </remarks>
public sealed class WindowsRegistryKeyOperationsTests : IDisposable
{
    private readonly string _path = $@"Software\RegistryCleanerTests\{Guid.NewGuid():N}";

    /// <summary>
    /// Removes the scratch key, whatever the test did to it.
    /// </summary>
    /// <remarks>
    /// The folder the scratch key lives in is removed too, when it is empty. Leaving
    /// an empty folder behind on somebody's machine is untidy in a way that is easy to
    /// avoid.
    /// </remarks>
    public void Dispose()
    {
        using var baseKey = RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.CurrentUser, RegistryView.Default);

        try
        {
            baseKey.DeleteSubKeyTree(_path, false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
        {
            // The scratch key is under the current user's own key; if it cannot be
            // removed there is nothing useful left to do about it here.
            return;
        }

        try
        {
            // The parent only goes when it is empty, which it is when this was the
            // only scratch key under it.
            baseKey.DeleteSubKey(@"Software\RegistryCleanerTests", false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
        {
        }
    }

    [Fact]
    public void AKeyIsCreatedWithEveryValueTypeAndReadBack()
    {
        var writer = new RegistryWriter();
        var reader = new WindowsRegistryReader();

        var key = new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, _path, RegistryViewScope.Default);

        var created = writer.CreateKey(key);
        Assert.Equal(RegistryWriteOutcome.Succeeded, created.Outcome);

        var values = new[]
        {
            new RegistryValue("Plain", RegistryValueKind.String, "hello world", 22),
            new RegistryValue("Expanded", RegistryValueKind.ExpandString, @"%ProgramFiles%\Contoso", 42),
            new RegistryValue("List", RegistryValueKind.MultiString, new[] { "one", "two", "three" }, 28),
            new RegistryValue("Blob", RegistryValueKind.Binary, new byte[] { 0x00, 0x01, 0xFE, 0xFF }, 4),
            new RegistryValue("Small", RegistryValueKind.DWord, 42u, 4),
            new RegistryValue("Big", RegistryValueKind.QWord, 1234567890123ul, 8),
        };

        foreach (var value in values)
        {
            var written = writer.SetValue(key.WithValue(value.Name), value);
            Assert.Equal(RegistryWriteOutcome.Succeeded, written.Outcome);
        }

        // Read it back with the reader: the whole point of the type is that it
        // survives the round trip.
        Assert.True(reader.KeyExists(key));

        foreach (var expected in values)
        {
            var actual = reader.GetValue(key.WithValue(expected.Name));

            Assert.NotNull(actual);
            Assert.Equal(expected.Kind, actual!.Value.Kind);

            switch (expected.Kind)
            {
                case RegistryValueKind.String:
                case RegistryValueKind.ExpandString:
                    Assert.Equal(expected.AsString(), actual.Value.AsString());
                    break;

                case RegistryValueKind.MultiString:
                    Assert.Equal(expected.AsMultiString(), actual.Value.AsMultiString());
                    break;

                case RegistryValueKind.Binary:
                    Assert.Equal(expected.Data as byte[], actual.Value.Data as byte[]);
                    break;

                case RegistryValueKind.DWord:
                    Assert.Equal(expected.Data, actual.Value.Data);
                    break;

                case RegistryValueKind.QWord:
                    Assert.Equal(expected.Data, actual.Value.Data);
                    break;

                default:
                    Assert.Fail($"The test does not know how to check a {expected.Kind}.");
                    break;
            }
        }
    }

    [Fact]
    public void AValueIsRemovedAndTheRestOfTheKeyIsLeftAlone()
    {
        var writer = new RegistryWriter();
        var reader = new WindowsRegistryReader();

        var key = new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, _path, RegistryViewScope.Default);

        Assert.Equal(RegistryWriteOutcome.Succeeded, writer.CreateKey(key).Outcome);

        writer.SetValue(key.WithValue("Doomed"), new RegistryValue("Doomed", RegistryValueKind.String, "bye", 4));
        writer.SetValue(key.WithValue("Kept"), new RegistryValue("Kept", RegistryValueKind.String, "hello", 6));

        var removed = writer.DeleteValue(key.WithValue("Doomed"));

        Assert.Equal(RegistryWriteOutcome.Succeeded, removed.Outcome);
        Assert.Null(reader.GetValue(key.WithValue("Doomed")));
        Assert.NotNull(reader.GetValue(key.WithValue("Kept")));
        Assert.True(reader.KeyExists(key));
    }

    [Fact]
    public void AKeyWithSubkeysIsRefusedAndItsChildrenAreLeftAlone()
    {
        var writer = new RegistryWriter();
        var reader = new WindowsRegistryReader();

        var key = new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, _path, RegistryViewScope.Default);
        var child = new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, $"{_path}\\Child", RegistryViewScope.Default);

        Assert.Equal(RegistryWriteOutcome.Succeeded, writer.CreateKey(key).Outcome);
        Assert.Equal(RegistryWriteOutcome.Succeeded, writer.CreateKey(child).Outcome);

        var removed = writer.DeleteKey(key);

        Assert.Equal(RegistryWriteOutcome.Refused, removed.Outcome);
        Assert.True(reader.KeyExists(key));
        Assert.True(reader.KeyExists(child));
    }

    [Fact]
    public void AKeyTreeIsRemovedWhenItIsAskedForByName()
    {
        var writer = new RegistryWriter();
        var reader = new WindowsRegistryReader();

        var key = new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, _path, RegistryViewScope.Default);
        var child = new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, $"{_path}\\Child", RegistryViewScope.Default);

        Assert.Equal(RegistryWriteOutcome.Succeeded, writer.CreateKey(key).Outcome);
        Assert.Equal(RegistryWriteOutcome.Succeeded, writer.CreateKey(child).Outcome);

        var removed = writer.DeleteKeyTree(key);

        Assert.Equal(RegistryWriteOutcome.Succeeded, removed.Outcome);
        Assert.False(reader.KeyExists(key));
        Assert.False(reader.KeyExists(child));
    }

    [Fact]
    public void AKeyThatIsNotThereIsReportedAsMissing()
    {
        var writer = new RegistryWriter();

        var key = new RegistryLocation(
            RegistryHive.HKEY_CURRENT_USER,
            $@"Software\RegistryCleanerTests\{Guid.NewGuid():N}",
            RegistryViewScope.Default);

        var removed = writer.DeleteKey(key);

        Assert.Equal(RegistryWriteOutcome.NotFound, removed.Outcome);
    }
}
