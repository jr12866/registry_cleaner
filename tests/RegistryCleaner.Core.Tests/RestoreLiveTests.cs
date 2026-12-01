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
