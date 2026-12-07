using System.IO;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Gui.Infrastructure;

namespace RegistryCleaner.Gui.Tests;

/// <summary>
/// The elevated step, exercised on the paths that cannot touch the registry.
/// </summary>
/// <remarks>
/// The worker refuses a job it cannot do before it writes anything, and that
/// refusal is what these tests check. A removal that is actually performed is not
/// tested here: it would write to the machine running the suite.
/// </remarks>
public sealed class WorkerRunnerTests
{
    [Fact]
    public void Apply_ThatCannotReadThePlan_RemovesNothing()
    {
        var request = new WorkerRequest(
            WorkerOperation.Apply,
            Path.Combine(Path.GetTempPath(), $"rc-no-plan-{Guid.NewGuid():N}.json"),
            Path.Combine(Path.GetTempPath(), $"rc-no-result-{Guid.NewGuid():N}.json"),
            AcceptModerate: true,
            AcceptHigh: true,
            DryRun: false);

        var envelope = WorkerRunner.Execute(request);

        Assert.False(envelope.Succeeded);
        Assert.Equal("apply", envelope.Operation);
        Assert.Equal(0, envelope.Removed);
        Assert.Contains("nothing was removed", envelope.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Backup_ThatCannotReadThePlan_WritesNoBackup()
    {
        var request = new WorkerRequest(
            WorkerOperation.Backup,
            Path.Combine(Path.GetTempPath(), $"rc-no-plan-{Guid.NewGuid():N}.json"),
            Path.Combine(Path.GetTempPath(), $"rc-no-result-{Guid.NewGuid():N}.json"),
            AcceptModerate: false,
            AcceptHigh: false,
            DryRun: false);

        var envelope = WorkerRunner.Execute(request);

        Assert.False(envelope.Succeeded);
        Assert.Equal("backup", envelope.Operation);
        Assert.Null(envelope.BackupId);
        Assert.Contains("no backup was written", envelope.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Restore_WhereThereIsNoBackup_RestoresNothing()
    {
        var request = new WorkerRequest(
            WorkerOperation.Restore,
            Path.Combine(Path.GetTempPath(), $"rc-no-backup-{Guid.NewGuid():N}"),
            Path.Combine(Path.GetTempPath(), $"rc-no-result-{Guid.NewGuid():N}.json"),
            AcceptModerate: false,
            AcceptHigh: false,
            DryRun: false);

        var envelope = WorkerRunner.Execute(request);

        Assert.False(envelope.Succeeded);
        Assert.Equal("restore", envelope.Operation);
        Assert.Equal(0, envelope.Removed);
        Assert.Contains("nothing was restored", envelope.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TheElevatedStep_AgreesWithTheCoreAboutWhetherItIsElevated()
    {
        // The window says "Elevated" in its title bar, and the elevated step
        // decides whether it has to start a second process. Both answers have to
        // come from the same place, or the window would claim one thing and do
        // another.
        Assert.Equal(ElevationGuard.IsElevated(), new ElevatedRunner().IsElevated);
    }
}
