using Microsoft.Win32;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Safety;
using RegistryHive = RegistryCleaner.Core.Registry.RegistryHive;
using NativeValueKind = Microsoft.Win32.RegistryValueKind;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The round trip, against the real Windows registry.
/// </summary>
/// <remarks>
/// <para>
/// This is the test that answers the question the whole design hangs on: does an
/// apply followed by a restore leave the registry exactly as it was? Everything else
/// can be proved against a fake, but the fake has no delete, so the middle of the
/// round trip — the part where the key is actually gone and has to come back — can
/// only be proved here.
/// </para>
/// <para>
/// It creates one scratch key under <c>HKCU\Software\RegistryCleanerRestoreTests\</c>
/// with a unique name, holds values of every type the tool can write, applies a plan
/// that targets it, restores it from the manifest the apply wrote, and compares the
/// registry before and after. The folder is its own, for the same reason the apply
/// test has its own: two test classes sharing a parent would race over who removes
/// it.
/// </para>
/// </remarks>
public sealed class RestoreLiveTests : IDisposable
{
    private readonly string _path = $@"Software\RegistryCleanerRestoreTests\{Guid.NewGuid():N}";
    private readonly string _classPath = $@"RegistryCleanerStoreTests\{Guid.NewGuid():N}";
    private readonly string _directory = Path.Combine(
        Path.GetTempPath(),
        "registry-cleaner-tests",
        Guid.NewGuid().ToString("N"));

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
        }

        try
        {
            baseKey.DeleteSubKey(@"Software\RegistryCleanerRestoreTests", false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException or InvalidOperationException)
        {
            // Another test is still using it, or it cannot be removed. Either way it
            // is a scratch folder.
        }

        // The class-store scratch key lives under the user's own class store, which
        // is the point of the test: it must come back to the user's store.
        try
        {
            baseKey.DeleteSubKeyTree($@"Software\Classes\{_classPath}", false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
        {
            // As above.
        }

        try
        {
            baseKey.DeleteSubKey(@"Software\Classes\RegistryCleanerStoreTests", false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException or InvalidOperationException)
        {
            // As above.
        }

        try
        {
            if (Directory.Exists(_directory))
            {
                Directory.Delete(_directory, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The temporary directory is the test's own; leaving it behind is untidy
            // but harmless.
        }
    }

    [Fact]
    public void AnApplyFollowedByARestoreLeavesTheRegistryAsItWas()
    {
        Create();

        var before = Snapshot();

        var reader = new WindowsRegistryReader();

        var finding = new Finding(
            "F-0001",
            "R-001",
            new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, _path, null, RegistryViewScope.Registry64),
            "A scratch key.",
            "The explanation.",
            "The evidence.",
            RiskTier.Low,
            95,
            FindingCategory.StaleApplicationRegistration);

        var plan = new PlanBuilder(reader).Build([finding], DateTimeOffset.UtcNow);

        var journal = new SilentJournal();

        var engine = new ApplyEngine(
            reader,
            new RegistryWriter(),
            new ProtectedPathGuard(),
            new BackupWriter(reader, _directory),
            journal);

        var applied = engine.Apply(plan, new ApplyPolicy { Confirmed = true });

        Assert.Equal(1, applied.RemovedCount);
        Assert.False(Exists());

        // The restore reads the manifest back from the disk, exactly as the command
        // does — the manifest is the record, and it has to survive the round trip
        // through JSON before it can be believed.
        var manifest = BackupManifestSerializer.Read(
            Path.Combine(applied.BackupDirectory, BackupWriter.ManifestFileName));

        var restored = new RestoreService(new RegistryWriter(), journal).Restore(manifest);

        Assert.Equal(1, restored.RestoredCount);
        Assert.Equal(0, restored.FailedCount);
        Assert.False(restored.IsPartial);

        Assert.True(Exists());

        // A fresh reader for the second snapshot: the reader caches, and a cached
        // snapshot of a key that has since been removed and put back would say
        // nothing about what is actually there.
        var after = Snapshot(new WindowsRegistryReader());

        Assert.Equal(before, after);
    }

    [Fact]
    public void ARestoredClassKeyGoesBackToTheStoreItCameFrom()
    {
        CreateClassKey();

        var reader = new WindowsRegistryReader();

        // The target is the merged view — the way a rule or a user would name it.
        var finding = new Finding(
            "F-0002",
            "R-005",
            new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, _classPath, null, RegistryViewScope.Registry64),
            "A scratch class registration.",
            "The explanation.",
            "The evidence.",
            RiskTier.Low,
            95,
            FindingCategory.ComRegistration);

        var plan = new PlanBuilder(reader).Build([finding], DateTimeOffset.UtcNow);

        var backup = new BackupWriter(reader, _directory).Write(
            plan,
            Path.Combine(_directory, "backup"));

        // The backup knows where the key lived: the user's class store, not the
        // machine's. The merged view cannot say, which is why the backup asks.
        var captured = Assert.Single(Assert.Single(backup.Manifest.Entries).CapturedKeys);

        var store = Assert.Single(captured.Stores!);
        Assert.Equal(RegistryHive.HKEY_CURRENT_USER, store.Hive);
        Assert.Equal($@"Software\Classes\{_classPath}", store.KeyPath);

        // The removal reaches whichever stores hold the key.
        var deleted = new RegistryWriter().DeleteKeyTree(
            new RegistryLocation(RegistryHive.HKEY_CLASSES_ROOT, _classPath, null, RegistryViewScope.Registry64));

        Assert.Equal(RegistryWriteOutcome.Succeeded, deleted.Outcome);
        Assert.False(ClassKeyExists());

        var restored = new RestoreService(new RegistryWriter(), new SilentJournal()).Restore(backup.Manifest);

        Assert.Equal(1, restored.RestoredCount);
        Assert.True(ClassKeyExists());

        // The machine's class store was never touched: a registration that belonged
        // to one user does not come back registered for everybody.
        Assert.False(MachineClassKeyExists());
    }

    /// <summary>
    /// Creates the scratch key, in the user's class store.
    /// </summary>
    private void CreateClassKey()
    {
        using var baseKey = RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.CurrentUser, RegistryView.Default);

        using var key = baseKey.CreateSubKey($@"Software\Classes\{_classPath}", writable: true);

        key.SetValue("Name", "Contoso Widget", NativeValueKind.String);
    }

    /// <summary>
    /// Whether the scratch class key is in the user's class store.
    /// </summary>
    private bool ClassKeyExists()
    {
        using var baseKey = RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.CurrentUser, RegistryView.Default);

        using var key = baseKey.OpenSubKey($@"Software\Classes\{_classPath}");

        return key is not null;
    }

    /// <summary>
    /// Whether the scratch class key is in the machine's class store.
    /// </summary>
    private bool MachineClassKeyExists()
    {
        using var baseKey = RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, RegistryView.Default);

        using var key = baseKey.OpenSubKey($@"SOFTWARE\Classes\{_classPath}");

        return key is not null;
    }

    /// <summary>
    /// Creates the scratch key, with a value of every type the tool can write.
    /// </summary>
    private void Create()
    {
        using var baseKey = RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.CurrentUser, RegistryView.Default);

        using var key = baseKey.CreateSubKey(_path, writable: true);

        key.SetValue("Name", "Contoso Widget", NativeValueKind.String);
        key.SetValue("Path", @"%ProgramFiles%\Contoso", NativeValueKind.ExpandString);
        key.SetValue("Tags", new[] { "alpha", "beta" }, NativeValueKind.MultiString);
        key.SetValue("Blob", new byte[] { 0, 1, 2, 250 }, NativeValueKind.Binary);
        key.SetValue("Count", 42u, NativeValueKind.DWord);
        key.SetValue("Big", 1234567890123ul, NativeValueKind.QWord);
        key.SetValue(string.Empty, "the default value", NativeValueKind.String);

        using var sub = key.CreateSubKey("Sub", writable: true);
        sub.SetValue("Inner", "inner value", NativeValueKind.String);

        using var deeper = sub.CreateSubKey("Deeper", writable: true);
        deeper.SetValue("Deepest", 7u, NativeValueKind.DWord);
    }

    /// <summary>
    /// A picture of everything under the scratch key.
    /// </summary>
    /// <remarks>
    /// Every key and every value is described by its path, its type, and a hash of
    /// its contents. The hash is the one the plan and the backup use, so "the same
    /// value" means the same thing in all three places.
    /// </remarks>
    private IReadOnlyList<string> Snapshot(IRegistryReader? reader = null)
    {
        reader ??= new WindowsRegistryReader();

        var key = new RegistryLocation(RegistryHive.HKEY_CURRENT_USER, _path, null, RegistryViewScope.Registry64);

        var lines = new List<string>();

        foreach (var location in new[] { key }.Concat(reader.EnumerateSubKeys(key)))
        {
            lines.Add($"KEY|{location.KeyPath}");

            foreach (var name in reader.GetValueNames(location))
            {
                var value = reader.GetValue(location.WithValue(name));

                if (value is null)
                {
                    continue;
                }

                lines.Add(
                    $"VALUE|{location.KeyPath}|{name}|{value.Value.Kind}|{RegistryValueHash.Compute(value.Value)}");
            }
        }

        lines.Sort(StringComparer.Ordinal);

        return lines;
    }

    /// <summary>
    /// Whether the scratch key is still there.
    /// </summary>
    private bool Exists()
    {
        using var baseKey = RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.CurrentUser, RegistryView.Default);

        using var key = baseKey.OpenSubKey(_path);

        return key is not null;
    }

    /// <summary>
    /// A journal that writes nowhere.
    /// </summary>
    /// <remarks>
    /// The journal is not the subject of this test, and writing one under
    /// <c>%ProgramData%</c> would need elevation this test does not have.
    /// </remarks>
    private sealed class SilentJournal : IAuditJournal
    {
        public void Write(JournalEntry entry)
        {
        }
    }
}
