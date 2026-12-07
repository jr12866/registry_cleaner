using RegistryCleaner.Gui.Infrastructure;
using RegistryCleaner.Gui.Services;
using RegistryCleaner.Gui.Tests.Fakes;

namespace RegistryCleaner.Gui.Tests;

/// <summary>
/// The step that needs administrator rights.
/// </summary>
/// <remarks>
/// <para>
/// The removal and the restore run in a second process, started with the "runas"
/// verb. The window's part of that conversation is what it asks for and what it
/// does with the answer, and that is what these tests cover: which operation, which
/// acknowledgments, and what the user is told when the elevated step says no.
/// </para>
/// <para>
/// The launch itself — the UAC prompt — is not covered here. It cannot be: a test
/// that triggered one would put a prompt on the screen of whoever ran the suite.
/// </para>
/// </remarks>
public sealed class MainViewModelElevationTests
{
    [Fact]
    public async Task Clean_AsksTheElevatedStepToRemoveWhatWasSelected()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAndSelectAsync("F-S1", "F-S2");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        var request = Assert.Single(harness.Worker.Requests);

        Assert.Equal(WorkerOperation.Apply, request.Operation);
        Assert.False(request.DryRun);
        Assert.Equal(
            ["F-S1", "F-S2"],
            harness.Plans.LastSelection.Select(row => row.Id).OrderBy(id => id, StringComparer.Ordinal));
    }

    [Fact]
    public async Task Clean_PassesOnTheModerateAcknowledgment()
    {
        var harness = new ViewModelHarness();
        harness.Dialogs.NextConfirmation = new ConfirmationOutcome(true, AcceptModerate: true, AcceptHigh: false);

        await harness.ScanAndSelectAsync("F-S3");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        var request = Assert.Single(harness.Worker.Requests);

        Assert.True(request.AcceptModerate);
        Assert.False(request.AcceptHigh);
    }

    [Fact]
    public async Task Clean_PassesOnTheHighAcknowledgment()
    {
        var harness = new ViewModelHarness();
        harness.Dialogs.NextConfirmation = new ConfirmationOutcome(true, AcceptModerate: true, AcceptHigh: true);

        await harness.ScanAndSelectAsync("F-S4");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        var request = Assert.Single(harness.Worker.Requests);

        Assert.True(request.AcceptModerate);
        Assert.True(request.AcceptHigh);
    }

    [Fact]
    public async Task Clean_DoesNotAskForAnAcknowledgmentTheUserDidNotGive()
    {
        var harness = new ViewModelHarness();
        harness.Dialogs.NextConfirmation = new ConfirmationOutcome(true, AcceptModerate: false, AcceptHigh: false);

        await harness.ScanAndSelectAsync("F-S1");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        var request = Assert.Single(harness.Worker.Requests);

        Assert.False(request.AcceptModerate);
        Assert.False(request.AcceptHigh);
    }

    [Fact]
    public async Task BackupOnly_AsksTheElevatedStepForADryRunThatRemovesNothing()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAndSelectAsync("F-S1");

        await harness.ViewModel.BackupOnlyCommand.ExecuteAsync(null);

        var request = Assert.Single(harness.Worker.Requests);

        Assert.Equal(WorkerOperation.Backup, request.Operation);
        Assert.True(request.DryRun);
        Assert.False(request.AcceptModerate);
        Assert.False(request.AcceptHigh);
    }

    [Fact]
    public async Task Clean_DeletesThePlanFileAfterwards()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAndSelectAsync("F-S1");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        var request = Assert.Single(harness.Worker.Requests);

        Assert.Contains(request.InputPath, harness.Plans.Deleted);
    }

    [Fact]
    public async Task Clean_ThatTheUserDeclinedToElevate_ShowsTheError()
    {
        var harness = new ViewModelHarness();
        harness.Worker.Envelope = WorkerEnvelope.Failure("apply", "The elevation was declined.");

        await harness.ScanAndSelectAsync("F-S1");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        Assert.True(harness.ViewModel.HasError);
        Assert.Equal("The elevation was declined.", harness.ViewModel.ErrorMessage);
        Assert.Empty(harness.Dialogs.Results);
    }

    [Fact]
    public async Task Clean_ThatRemovedNothing_ShowsTheError()
    {
        var harness = new ViewModelHarness();
        harness.Worker.Envelope = WorkerEnvelope.Failure("apply", "The plan could not be read, so nothing was removed.");

        await harness.ScanAndSelectAsync("F-S1");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        Assert.True(harness.ViewModel.HasError);
        Assert.Contains("nothing was removed", harness.ViewModel.ErrorMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Clean_ThatWorked_TakesTheRowsOutOfTheTable()
    {
        var harness = new ViewModelHarness();
        harness.Worker.Envelope = new(
            true,
            "apply",
            "backup-42",
            @"C:\backups\backup-42",
            @"C:\backups\backup-42\backup.reg",
            false,
            1,
            0,
            0,
            0,
            [new WorkerItem("F-S1", "R-019", @"HKCU\Software\X", "S1", "Removed", "It was gone.")],
            null);

        await harness.ScanAndSelectAsync("F-S1");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        Assert.DoesNotContain(harness.ViewModel.Findings, row => row.Id == "F-S1");
        Assert.Equal(0, harness.ViewModel.SelectedCount);
    }

    [Fact]
    public async Task Clean_ThatWorked_OffersTheUndo()
    {
        var harness = new ViewModelHarness();
        harness.Worker.Envelope = new(
            true,
            "apply",
            "backup-42",
            @"C:\backups\backup-42",
            @"C:\backups\backup-42\backup.reg",
            false,
            1,
            0,
            0,
            0,
            [new WorkerItem("F-S1", "R-019", @"HKCU\Software\X", "S1", "Removed", "It was gone.")],
            null);

        await harness.ScanAndSelectAsync("F-S1");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        var undo = Assert.Single(harness.Dialogs.UndoActions);

        Assert.NotNull(undo);
    }

    [Fact]
    public async Task TheUndo_AsksTheElevatedStepToPutTheBackupBack()
    {
        var harness = new ViewModelHarness();
        harness.Worker.Envelope = new(
            true,
            "apply",
            "backup-42",
            @"C:\backups\backup-42",
            @"C:\backups\backup-42\backup.reg",
            false,
            1,
            0,
            0,
            0,
            [new WorkerItem("F-S1", "R-019", @"HKCU\Software\X", "S1", "Removed", "It was gone.")],
            null);

        await harness.ScanAndSelectAsync("F-S1");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        var undo = Assert.Single(harness.Dialogs.UndoActions);
        await undo!();

        var request = harness.Worker.Requests[^1];

        Assert.Equal(WorkerOperation.Restore, request.Operation);
        Assert.Equal(@"C:\backups\backup-42", request.InputPath);
    }

    [Fact]
    public async Task Restore_AsksTheUserBeforeItRestores()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();
        harness.ViewModel.RestoreCommand.Execute(null);

        var restore = harness.Dialogs.BackupRestore;
        Assert.NotNull(restore);

        await restore!(new BackupInfo("backup-42", @"C:\backups\backup-42", DateTimeOffset.Now, 7, true, null));

        var question = Assert.Single(harness.Dialogs.RestoreQuestions);

        Assert.Equal(7, question.EntryCount);
        Assert.Equal("backup-42", question.BackupId);
    }

    [Fact]
    public async Task Restore_ThatWasDeclined_RestoresNothing()
    {
        var harness = new ViewModelHarness();
        harness.Dialogs.RestoreConfirmed = false;

        await harness.ScanAsync();
        harness.ViewModel.RestoreCommand.Execute(null);

        await harness.Dialogs.BackupRestore!(
            new BackupInfo("backup-42", @"C:\backups\backup-42", DateTimeOffset.Now, 7, true, null));

        Assert.Empty(harness.Worker.Requests);
    }

    [Fact]
    public async Task Restore_AsksTheElevatedStepToRestoreTheBackupDirectory()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();
        harness.ViewModel.RestoreCommand.Execute(null);

        await harness.Dialogs.BackupRestore!(
            new BackupInfo("backup-42", @"C:\backups\backup-42", DateTimeOffset.Now, 7, true, null));

        var request = Assert.Single(harness.Worker.Requests);

        Assert.Equal(WorkerOperation.Restore, request.Operation);
        Assert.Equal(@"C:\backups\backup-42", request.InputPath);
    }

    [Fact]
    public async Task Restore_ThatWorked_ShowsWhatHappened()
    {
        var harness = new ViewModelHarness();
        harness.Worker.Envelope = new(
            true,
            "restore",
            "backup-42",
            @"C:\backups\backup-42",
            null,
            false,
            7,
            0,
            0,
            0,
            [],
            null);

        await harness.ScanAsync();
        harness.ViewModel.RestoreCommand.Execute(null);

        await harness.Dialogs.BackupRestore!(
            new BackupInfo("backup-42", @"C:\backups\backup-42", DateTimeOffset.Now, 7, true, null));

        Assert.Single(harness.Dialogs.Results);
        Assert.False(harness.ViewModel.HasError);
    }

    [Fact]
    public async Task Restore_ThatFailed_ShowsTheError()
    {
        var harness = new ViewModelHarness();
        harness.Worker.Envelope = WorkerEnvelope.Failure("restore", "Nothing was restored.");

        await harness.ScanAsync();
        harness.ViewModel.RestoreCommand.Execute(null);

        await harness.Dialogs.BackupRestore!(
            new BackupInfo("backup-42", @"C:\backups\backup-42", DateTimeOffset.Now, 7, true, null));

        Assert.True(harness.ViewModel.HasError);
        Assert.Equal("Nothing was restored.", harness.ViewModel.ErrorMessage);
        Assert.Empty(harness.Dialogs.Results);
    }

    [Fact]
    public async Task TheWindow_SaysWhetherItIsAlreadyElevated()
    {
        var harness = new ViewModelHarness();

        Assert.False(harness.ViewModel.IsElevated);

        harness.Worker.IsElevated = true;

        Assert.True(harness.ViewModel.IsElevated);
    }
}
