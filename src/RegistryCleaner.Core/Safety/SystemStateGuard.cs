using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Safety;

/// <summary>
/// The conditions that make a machine least able to tolerate a mistake.
/// </summary>
/// <remarks>
/// <para>
/// Cleaning a registry is exactly the wrong thing to do while Windows is in the
/// middle of something else: in Safe Mode, with a reboot pending, with an update
/// half-done, or while an installer holds a transaction open. Each of those states
/// means the machine's own bookkeeping is already out of step, and a cleaner that
/// adds to the disorder makes it worse.
/// </para>
/// <para>
/// The conditions are checked before anything is removed, and any of them stops the
/// apply outright (exit code 5). This is a guard in the sense that the protected-path
/// guard is: it is in code, it is consulted at apply time, and it cannot be talked
/// out of it.
/// </para>
/// </remarks>
public sealed class SystemStateGuard
{
    /// <summary>
    /// The path of the Safe Mode keys, relative to the machine-wide hive.
    /// </summary>
    private const string SafeBootPath = @"SYSTEM\CurrentControlSet\Control\SafeBoot";

    /// <summary>
    /// The path of the session manager key, relative to the machine-wide hive.
    /// </summary>
    private const string SessionManagerPath = @"SYSTEM\CurrentControlSet\Control\Session Manager";

    /// <summary>
    /// The path of the Windows Update key, relative to the machine-wide hive.
    /// </summary>
    private const string WindowsUpdatePath =
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";

    /// <summary>
    /// The path of the installer's transaction key, relative to the machine-wide hive.
    /// </summary>
    private const string InstallerInProgressPath =
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress";

    /// <summary>
    /// The free space the system volume needs before a backup can be written.
    /// </summary>
    public const long MinimumFreeSpaceBytes = 512L * 1024 * 1024;

    private readonly IRegistryReader _reader;
    private readonly Func<bool> _isElevated;
    private readonly Func<string, long> _freeSpace;

    /// <summary>
    /// Creates a guard.
    /// </summary>
    /// <param name="reader">The read-only registry access.</param>
    /// <param name="isElevated">
    /// Whether the process is elevated. Defaults to the real check.
    /// </param>
    /// <param name="freeSpace">
    /// The free space on a volume, in bytes. Defaults to the real check.
    /// </param>
    public SystemStateGuard(
        IRegistryReader reader,
        Func<bool>? isElevated = null,
        Func<string, long>? freeSpace = null)
    {
        _reader = reader;
        _isElevated = isElevated ?? (() => ElevationGuard.IsElevated());
        _freeSpace = freeSpace ?? FreeSpaceOn;
    }

    /// <summary>
    /// Checks the machine's state.
    /// </summary>
    /// <returns>
    /// The conditions that hold. An empty list means the machine is in a state where
    /// an apply is safe to run.
    /// </returns>
    public IReadOnlyList<SystemStateProblem> Check()
    {
        var problems = new List<SystemStateProblem>();

        if (!_isElevated())
        {
            problems.Add(new SystemStateProblem(
                SystemStateCondition.NotElevated,
                "Administrator privileges are required to apply changes."));
        }

        if (KeyExists($@"{SafeBootPath}\Minimal") || KeyExists($@"{SafeBootPath}\Network"))
        {
            problems.Add(new SystemStateProblem(
                SystemStateCondition.SafeMode,
                "Safe Mode detected. Cleaning in Safe Mode is not supported."));
        }

        if (ValueExists($@"{SessionManagerPath}", "PendingFileRenameOperations") ||
            KeyExists($@"{SessionManagerPath}\PendingFileRenameOperations2"))
        {
            problems.Add(new SystemStateProblem(
                SystemStateCondition.PendingReboot,
                "Windows has pending file operations. Reboot before cleaning."));
        }

        if (KeyExists(WindowsUpdatePath))
        {
            problems.Add(new SystemStateProblem(
                SystemStateCondition.UpdateInProgress,
                "A Windows Update requires a reboot."));
        }

        if (KeyExists(InstallerInProgressPath))
        {
            problems.Add(new SystemStateProblem(
                SystemStateCondition.InstallerTransaction,
                "An installation is in progress."));
        }

        if (_freeSpace(SystemVolume()) < MinimumFreeSpaceBytes)
        {
            problems.Add(new SystemStateProblem(
                SystemStateCondition.LowDiskSpace,
                "Not enough free space to write the backup."));
        }

        return problems;
    }

    /// <summary>
    /// Returns whether a key exists in the machine-wide hive.
    /// </summary>
    private bool KeyExists(string keyPath) => _reader.KeyExists(
        new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, keyPath, null, RegistryViewScope.Registry64));

    /// <summary>
    /// Returns whether a key holds a value that is there.
    /// </summary>
    /// <remarks>
    /// An empty value still counts: Windows writes the value with an empty payload
    /// when a rename is queued with nothing to rename, and the reboot is still
    /// pending.
    /// </remarks>
    private bool ValueExists(string keyPath, string valueName) => _reader.GetValue(
        new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, keyPath, valueName, RegistryViewScope.Registry64)) is not null;

    /// <summary>
    /// The volume the operating system lives on.
    /// </summary>
    private static string SystemVolume()
    {
        var root = Path.GetPathRoot(Environment.SystemDirectory);

        return string.IsNullOrEmpty(root) ? @"C:\" : root;
    }

    /// <summary>
    /// The free space on a volume, in bytes.
    /// </summary>
    private static long FreeSpaceOn(string volume)
    {
        try
        {
            var drive = new DriveInfo(volume);
            return drive.AvailableFreeSpace;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            // The space cannot be measured. That is not a reason to refuse the apply:
            // the backup writer will fail on its own if there is no room for it.
            return long.MaxValue;
        }
    }
}

/// <summary>
/// The conditions that stop an apply.
/// </summary>
public enum SystemStateCondition
{
    /// <summary>The process is not elevated.</summary>
    NotElevated,

    /// <summary>The machine is in Safe Mode.</summary>
    SafeMode,

    /// <summary>Windows has file operations pending, and wants a reboot.</summary>
    PendingReboot,

    /// <summary>A Windows Update wants a reboot.</summary>
    UpdateInProgress,

    /// <summary>An installation is in progress.</summary>
    InstallerTransaction,

    /// <summary>There is not enough free space to write the backup.</summary>
    LowDiskSpace,
}

/// <summary>
/// One condition that stopped an apply.
/// </summary>
/// <param name="Condition">What holds.</param>
/// <param name="Message">The message the user is shown.</param>
public sealed record SystemStateProblem(SystemStateCondition Condition, string Message);
