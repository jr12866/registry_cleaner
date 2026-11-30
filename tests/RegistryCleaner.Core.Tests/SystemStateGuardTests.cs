using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.TestHarness;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The system state guard — the conditions that make a machine least able to
/// tolerate a mistake.
/// </summary>
/// <remarks>
/// Each condition is checked on its own, because each one is a separate reason to
/// stop. A guard that reports "something is wrong" is no use to the user; a guard
/// that names the condition is.
/// </remarks>
public sealed class SystemStateGuardTests
{
    [Fact]
    public void ItReportsNothingOnAHealthyMachine()
    {
        var problems = Check(new FakeRegistryReader(), elevated: true, freeSpace: 10L * 1024 * 1024 * 1024);

        Assert.Empty(problems);
    }

    [Fact]
    public void ItReportsSafeMode()
    {
        var reader = new FakeRegistryReader();
        reader.AddKey(RegistryHive.HKEY_LOCAL_MACHINE, @"SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal");

        var problem = Assert.Single(Check(reader, elevated: true, freeSpace: 10L * 1024 * 1024 * 1024));

        Assert.Equal(SystemStateCondition.SafeMode, problem.Condition);
        Assert.Contains("Safe Mode", problem.Message);
    }

    [Fact]
    public void ItReportsAPendingReboot()
    {
        var reader = new FakeRegistryReader();
        reader.AddString(
            RegistryHive.HKEY_LOCAL_MACHINE,
            @"SYSTEM\CurrentControlSet\Control\Session Manager",
            "PendingFileRenameOperations",
            @"\??\C:\Windows\Temp\stale.tmp");

        var problem = Assert.Single(Check(reader, elevated: true, freeSpace: 10L * 1024 * 1024 * 1024));

        Assert.Equal(SystemStateCondition.PendingReboot, problem.Condition);
    }

    [Fact]
    public void ItReportsAPendingRebootFromTheSecondKey()
    {
        var reader = new FakeRegistryReader();
        reader.AddKey(
            RegistryHive.HKEY_LOCAL_MACHINE,
            @"SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations2");

        var problem = Assert.Single(Check(reader, elevated: true, freeSpace: 10L * 1024 * 1024 * 1024));

        Assert.Equal(SystemStateCondition.PendingReboot, problem.Condition);
    }

    [Fact]
    public void ItReportsAnUpdateThatWantsAReboot()
    {
        var reader = new FakeRegistryReader();
        reader.AddKey(
            RegistryHive.HKEY_LOCAL_MACHINE,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");

        var problem = Assert.Single(Check(reader, elevated: true, freeSpace: 10L * 1024 * 1024 * 1024));

        Assert.Equal(SystemStateCondition.UpdateInProgress, problem.Condition);
    }

    [Fact]
    public void ItReportsAnInstallationInProgress()
    {
        var reader = new FakeRegistryReader();
        reader.AddKey(
            RegistryHive.HKEY_LOCAL_MACHINE,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress");

        var problem = Assert.Single(Check(reader, elevated: true, freeSpace: 10L * 1024 * 1024 * 1024));

        Assert.Equal(SystemStateCondition.InstallerTransaction, problem.Condition);
    }

    [Fact]
    public void ItReportsNotEnoughFreeSpace()
    {
        var problem = Assert.Single(Check(new FakeRegistryReader(), elevated: true, freeSpace: 10L * 1024 * 1024));

        Assert.Equal(SystemStateCondition.LowDiskSpace, problem.Condition);
    }

    [Fact]
    public void ItReportsThatTheProcessIsNotElevated()
    {
        var problem = Assert.Single(Check(new FakeRegistryReader(), elevated: false, freeSpace: 10L * 1024 * 1024 * 1024));

        Assert.Equal(SystemStateCondition.NotElevated, problem.Condition);
        Assert.Contains("Administrator", problem.Message);
    }

    [Fact]
    public void ItReportsEveryConditionThatHolds()
    {
        var reader = new FakeRegistryReader();
        reader.AddKey(RegistryHive.HKEY_LOCAL_MACHINE, @"SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal");
        reader.AddKey(
            RegistryHive.HKEY_LOCAL_MACHINE,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress");

        var problems = Check(reader, elevated: false, freeSpace: 1L * 1024 * 1024);

        Assert.Equal(4, problems.Count);
        Assert.Contains(problems, problem => problem.Condition == SystemStateCondition.SafeMode);
        Assert.Contains(problems, problem => problem.Condition == SystemStateCondition.InstallerTransaction);
        Assert.Contains(problems, problem => problem.Condition == SystemStateCondition.NotElevated);
        Assert.Contains(problems, problem => problem.Condition == SystemStateCondition.LowDiskSpace);
    }

    /// <summary>
    /// Runs the guard over a registry.
    /// </summary>
    private static IReadOnlyList<SystemStateProblem> Check(
        IRegistryReader reader,
        bool elevated,
        long freeSpace) =>
        new SystemStateGuard(reader, () => elevated, _ => freeSpace).Check();
}
