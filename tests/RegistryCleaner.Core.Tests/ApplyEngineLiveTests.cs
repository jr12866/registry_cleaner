using Microsoft.Win32;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Journaling;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Safety;
using RegistryHive = RegistryCleaner.Core.Registry.RegistryHive;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The apply engine, against the real Windows registry.
/// </summary>
/// <remarks>
/// <para>
/// This is the second test class that writes to the machine, and it exists for the
/// same reason as the first: the fake registry cannot tell the truth about whether a
/// key is really removed. Everything above the writer is exercised against fakes
/// elsewhere; this checks the one thing that only a real registry can answer — that
/// the apply removes what it says it removes.
/// </para>
/// <para>
/// It creates one scratch key under <c>HKCU\Software\RegistryCleanerApplyTests\</c> with a
/// unique name, applies a plan that targets it, and removes the folder afterwards
/// with the raw registry API rather than with the code under test, so that a broken
/// removal cannot leave the key behind. The folder is its own: the writer tests use
/// <c>RegistryCleanerTests\</c>, and two test classes sharing a parent would race
/// over who removes it.
/// </para>
/// </remarks>
public sealed class ApplyEngineLiveTests : IDisposable
{
    private readonly string _path = $@"Software\RegistryCleanerApplyTests\{Guid.NewGuid():N}";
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

        // The folder the scratch key lived in is removed too, when it is empty.
        // Leaving an empty folder behind on somebody's machine is untidy in a way
        // that is easy to avoid.
        try
        {
            baseKey.DeleteSubKey(@"Software\RegistryCleanerApplyTests", false);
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
    public void AnApplyRemovesTheKeyItTargeted()
    {
        using (var baseKey = RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.CurrentUser, RegistryView.Default))
        {
            using var key = baseKey.CreateSubKey(_path, writable: true);
            key.SetValue("Name", "Contoso Widget");
        }

        Assert.True(Exists());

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

        var engine = new ApplyEngine(
            reader,
            new RegistryWriter(),
            new ProtectedPathGuard(),
            new BackupWriter(reader, _directory),
            new SilentJournal());

        var result = engine.Apply(plan, new ApplyPolicy { Confirmed = true });

        Assert.Equal(1, result.RemovedCount);
        Assert.False(Exists());
        Assert.True(File.Exists(result.RegFilePath));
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
