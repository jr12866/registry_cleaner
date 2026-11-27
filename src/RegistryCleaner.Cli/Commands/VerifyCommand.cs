using System.CommandLine;
using RegistryCleaner.Cli.Formatting;
using RegistryCleaner.Core.Configuration;
using RegistryCleaner.Core.Remediation;

namespace RegistryCleaner.Cli.Commands;

/// <summary>
/// The <c>rc verify</c> command: checks that the backups on disk are intact.
/// </summary>
/// <remarks>
/// A backup is a promise that a machine can be put back. This command is how that
/// promise is kept honest: it re-reads every backup, re-computes its hash, and
/// checks that the <c>.reg</c> file still parses and still holds what the manifest
/// says (<c>docs/SAFETY.md</c> §6.2).
/// </remarks>
internal static class VerifyCommand
{
    /// <summary>
    /// Creates the command.
    /// </summary>
    public static Command Create()
    {
        var command = new Command(
            "verify",
            "Verify that backups parse, match their hash, and can be restored. Read-only.");

        var backupId = new Argument<string?>("backupId")
        {
            Description = "The backup to verify. With no argument, every backup is verified.",
            Arity = ArgumentArity.ZeroOrOne,
        };

        command.Arguments.Add(backupId);

        command.SetAction(parseResult =>
        {
            try
            {
                return Run(parseResult.GetValue(backupId));
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Verify failed: {ex.Message}");
                return 2;
            }
        });

        return command;
    }

    private static int Run(string? backupId)
    {
        var root = RegistryCleanerPaths.Backups();

        if (!Directory.Exists(root))
        {
            Console.WriteLine($"No backups found in {root}");
            return 0;
        }

        var directories = Directory.GetDirectories(root)
            .OrderByDescending(path => Path.GetFileName(path), StringComparer.Ordinal)
            .ToArray();

        if (directories.Length == 0)
        {
            Console.WriteLine($"No backups found in {root}");
            return 0;
        }

        if (!string.IsNullOrWhiteSpace(backupId))
        {
            var wanted = directories.FirstOrDefault(path =>
                string.Equals(Path.GetFileName(path), backupId.Trim(), StringComparison.OrdinalIgnoreCase));

            if (wanted is null)
            {
                Console.Error.WriteLine($"No backup with the id '{backupId}' was found in {root}");
                return 4;
            }

            directories = [wanted];
        }

        var failures = 0;

        foreach (var directory in directories)
        {
            var verification = BackupVerifier.Verify(directory);
            var id = Path.GetFileName(directory);

            if (verification.IsValid)
            {
                Console.WriteLine($"  OK    {id}  sha256 {verification.Sha256}");
                continue;
            }

            failures++;

            Console.WriteLine($"  FAIL  {id}");

            foreach (var problem in verification.Problems)
            {
                Console.WriteLine($"        {problem}");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"  {directories.Length - failures} of {directories.Length} backup(s) verified.");

        return failures == 0 ? 0 : 2;
    }
}

/// <summary>
/// The <c>rc backups</c> command: lists the backups on disk.
/// </summary>
internal static class BackupsCommand
{
    /// <summary>
    /// Creates the command.
    /// </summary>
    public static Command Create()
    {
        var command = new Command("backups", "List the backups on disk with their size and whether they verify.");

        command.SetAction(_ =>
        {
            var root = RegistryCleanerPaths.Backups();

            if (!Directory.Exists(root))
            {
                Console.WriteLine($"No backups found in {root}");
                return 0;
            }

            var directories = Directory.GetDirectories(root)
                .OrderByDescending(path => Path.GetFileName(path), StringComparer.Ordinal)
                .ToArray();

            if (directories.Length == 0)
            {
                Console.WriteLine($"No backups found in {root}");
                return 0;
            }

            var table = new ConsoleTable("ID", "CREATED", "ENTRIES", "SIZE", "STATE");

            foreach (var directory in directories)
            {
                var id = Path.GetFileName(directory);
                var manifestPath = Path.Combine(directory, BackupWriter.ManifestFileName);

                var created = "-";
                var entries = "-";
                var state = "no manifest";

                if (File.Exists(manifestPath))
                {
                    try
                    {
                        var manifest = BackupManifestSerializer.Read(manifestPath);
                        created = manifest.CreatedUtc.ToString("yyyy-MM-dd HH:mm");
                        entries = manifest.Entries.Count.ToString();
                    }
                    catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException or IOException)
                    {
                        state = "unreadable manifest";
                    }
                }

                if (state == "no manifest")
                {
                    state = BackupVerifier.Verify(directory).IsValid ? "valid" : "invalid";
                }

                var size = Directory.GetFiles(directory, "*", SearchOption.AllDirectories)
                    .Sum(file => new FileInfo(file).Length);

                table.AddRow(id, created, entries, FormatBytes(size), state);
            }

            table.Write(Console.Out);
            Console.WriteLine();
            Console.WriteLine($"  {directories.Length} backup(s) in {root}");
            Console.WriteLine("  Verify:  rc verify");

            return 0;
        });

        return command;
    }

    /// <summary>
    /// Formats a byte count.
    /// </summary>
    private static string FormatBytes(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 KB";
        }

        if (bytes < 1024 * 1024)
        {
            return $"{bytes / 1024} KB";
        }

        return $"{bytes / (1024 * 1024)} MB";
    }
}
