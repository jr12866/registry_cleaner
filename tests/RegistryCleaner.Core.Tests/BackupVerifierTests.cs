using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The backup verifier — the check that a backup on disk is still what it claims to
/// be.
/// </summary>
/// <remarks>
/// The tamper tests are the point of this file. A verifier that only ever sees a
/// healthy backup proves nothing; the question is whether it notices when the file
/// has been changed underneath it, including the case where the hash was updated to
/// match the change.
/// </remarks>
public sealed class BackupVerifierTests : IDisposable
{
    private readonly string _directory = Path.Combine(
        Path.GetTempPath(),
        "registry-cleaner-tests",
        Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public void AFreshBackupVerifies()
    {
        var verification = BackupVerifier.Verify(WriteBackup());

        Assert.True(verification.IsValid);
        Assert.Empty(verification.Problems);
        Assert.NotNull(verification.Sha256);
    }

    [Fact]
    public void ABackupWhoseRegFileWasChangedDoesNotVerify()
    {
        var directory = WriteBackup();

        File.AppendAllText(
            Path.Combine(directory, BackupWriter.RegFileName),
            "\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Injected]\r\n\"Name\"=\"value\"\r\n",
            System.Text.Encoding.Unicode);

        var verification = BackupVerifier.Verify(directory);

        Assert.False(verification.IsValid);
        Assert.Contains(verification.Problems, problem => problem.Contains("has changed since the backup was written", StringComparison.Ordinal));
    }

    [Fact]
    public void ABackupWhoseContentsWereChangedAndWhoseHashWasUpdatedStillDoesNotVerify()
    {
        // The harder case: somebody changes the file and updates the manifest so that
        // the hash matches again. The hash check passes, and the content check is
        // what catches it.
        var directory = WriteBackup();

        var regPath = Path.Combine(directory, BackupWriter.RegFileName);
        var manifestPath = Path.Combine(directory, BackupWriter.ManifestFileName);

        var text = File.ReadAllText(regPath, System.Text.Encoding.Unicode)
            .Replace("Contoso Widget Suite", "Something Else Entirely", StringComparison.Ordinal);

        File.WriteAllText(regPath, text, System.Text.Encoding.Unicode);

        var manifest = BackupManifestSerializer.Read(manifestPath);
        var newHash = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(regPath)))
            .ToLowerInvariant();

        BackupManifestSerializer.Write(manifest with { BackupSha256 = newHash }, manifestPath);

        var verification = BackupVerifier.Verify(directory);

        Assert.False(verification.IsValid);
        Assert.Contains(verification.Problems, problem => problem.Contains("does not match the manifest", StringComparison.Ordinal));
    }

    [Fact]
    public void ABackupWithNoRegFileDoesNotVerify()
    {
        var directory = WriteBackup();

        File.Delete(Path.Combine(directory, BackupWriter.RegFileName));

        var verification = BackupVerifier.Verify(directory);

        Assert.False(verification.IsValid);
        Assert.Contains(verification.Problems, problem => problem.Contains("backup.reg is missing", StringComparison.Ordinal));
    }

    [Fact]
    public void ABackupWithNoManifestDoesNotVerify()
    {
        var directory = WriteBackup();

        File.Delete(Path.Combine(directory, BackupWriter.ManifestFileName));

        var verification = BackupVerifier.Verify(directory);

        Assert.False(verification.IsValid);
        Assert.Contains(verification.Problems, problem => problem.Contains("manifest.json is missing", StringComparison.Ordinal));
    }

    [Fact]
    public void ABackupHoldingAValueTypeThatCannotBeRestoredDoesNotVerify()
    {
        var directory = WriteBackup();
        var manifestPath = Path.Combine(directory, BackupWriter.ManifestFileName);

        var manifest = BackupManifestSerializer.Read(manifestPath);

        var entry = manifest.Entries[0];
        var broken = entry with
        {
            OriginalValues = [new BackupValue("Empty", RegistryValueKind.Unknown, String: "")],
        };

        BackupManifestSerializer.Write(
            manifest with { Entries = [broken] },
            manifestPath);

        var verification = BackupVerifier.Verify(directory);

        Assert.False(verification.IsValid);
        Assert.Contains(verification.Problems, problem => problem.Contains("cannot be restored exactly", StringComparison.Ordinal));
    }

    [Fact]
    public void ABackupHoldingAStoreValueTypeThatCannotBeRestoredDoesNotVerify()
    {
        var directory = WriteBackup();
        var manifestPath = Path.Combine(directory, BackupWriter.ManifestFileName);

        var manifest = BackupManifestSerializer.Read(manifestPath);

        var entry = manifest.Entries[0];
        var captured = entry.CapturedKeys[0];

        // The store holds a type that cannot be restored exactly. The merged view's
        // copy of it is fine, so only the store's copy is wrong — and the restore
        // writes the store's copy.
        var broken = entry with
        {
            CapturedKeys =
            [
                captured with
                {
                    Stores =
                    [
                        new BackupStore(
                            RegistryHive.HKEY_LOCAL_MACHINE,
                            @"SOFTWARE\Contoso",
                            RegistryViewScope.Registry64,
                            [new BackupValue("Empty", RegistryValueKind.Unknown, String: "")]),
                    ],
                },
            ],
        };

        BackupManifestSerializer.Write(
            manifest with { Entries = [broken] },
            manifestPath);

        var verification = BackupVerifier.Verify(directory);

        Assert.False(verification.IsValid);
        Assert.Contains(verification.Problems, problem => problem.Contains("cannot be restored exactly", StringComparison.Ordinal));
    }

    [Fact]
    public void ABackupWithAnUnreadableManifestDoesNotVerify()
    {
        var directory = WriteBackup();

        File.WriteAllText(Path.Combine(directory, BackupWriter.ManifestFileName), "{ this is not json");

        var verification = BackupVerifier.Verify(directory);

        Assert.False(verification.IsValid);
        Assert.Contains(verification.Problems, problem => problem.Contains("manifest could not be read", StringComparison.Ordinal));
    }

    /// <summary>
    /// Writes a small, valid backup and returns its directory.
    /// </summary>
    private string WriteBackup()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(RegistryHive.HKEY_LOCAL_MACHINE, @"SOFTWARE\Contoso", "DisplayName", "Contoso Widget Suite");

        var plan = new PlanDocument(
            PlanDocument.CurrentSchemaVersion,
            DateTimeOffset.UtcNow,
            Environment.MachineName,
            Environment.UserName,
            DateTimeOffset.UtcNow,
            [
                new PlanEntry(
                    "F-0001",
                    "R-001",
                    RegistryHive.HKEY_LOCAL_MACHINE,
                    @"SOFTWARE\Contoso",
                    null,
                    RegistryViewScope.Registry64,
                    FindingKind.Key,
                    RiskTier.Low,
                    95,
                    "summary",
                    "evidence",
                    0,
                    []),
            ]);

        var directory = Path.Combine(_directory, "backup");

        new BackupWriter(reader, _directory).Write(plan, directory);

        return directory;
    }
}
