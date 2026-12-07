using System.IO;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Gui.Services;
using RegistryCleaner.Gui.Tests.Fakes;

namespace RegistryCleaner.Gui.Tests;

/// <summary>
/// What the view model asks the screen, and what it does with the answer.
/// </summary>
/// <remarks>
/// The view model reaches the screen through <see cref="IDialogService"/>. These
/// tests say what the user said — confirmed or not, the report path chosen or
/// cancelled — and check that the view model believed them.
/// </remarks>
public sealed class MainViewModelDialogTests
{
    [Fact]
    public async Task Clean_AsksBeforeItRemovesAnything()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAndSelectAsync("F-S1", "F-S2");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        var request = Assert.Single(harness.Dialogs.Confirmations);

        Assert.Equal(2, request.Count);
        Assert.Equal(RiskTier.Low, request.HighestTier);
        Assert.False(string.IsNullOrWhiteSpace(request.BackupLocation));
    }

    [Fact]
    public async Task Clean_AsksForTheHighestTierInTheSelection()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAndSelectAsync("F-S1", "F-S2", "F-S3");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        Assert.Equal(RiskTier.Moderate, Assert.Single(harness.Dialogs.Confirmations).HighestTier);
    }

    [Fact]
    public async Task Clean_ThatWasDeclined_RemovesNothing()
    {
        var harness = new ViewModelHarness();
        harness.Dialogs.NextConfirmation = new ConfirmationOutcome(false, false, false);

        await harness.ScanAndSelectAsync("F-S1");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        Assert.Single(harness.Dialogs.Confirmations);
        Assert.Empty(harness.Worker.Requests);
        Assert.Empty(harness.Dialogs.Results);
        Assert.Empty(harness.Plans.Written);
    }

    [Fact]
    public async Task Clean_WithNothingSelected_SaysSoAndAsksNothing()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();
        harness.ViewModel.ClearSelectionCommand.Execute(null);

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        Assert.Empty(harness.Dialogs.Confirmations);
        Assert.Empty(harness.Worker.Requests);
        Assert.Single(harness.Dialogs.Messages);
    }

    [Fact]
    public async Task BackupOnly_WithNothingSelected_SaysSoAndAsksNothing()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();
        harness.ViewModel.ClearSelectionCommand.Execute(null);

        await harness.ViewModel.BackupOnlyCommand.ExecuteAsync(null);

        Assert.Empty(harness.Worker.Requests);
        Assert.Single(harness.Dialogs.Messages);
    }

    [Fact]
    public async Task Export_AsksWhereToPutTheReport_AndWritesIt()
    {
        var harness = new ViewModelHarness();
        var path = Path.Combine(Path.GetTempPath(), $"rc-report-{Guid.NewGuid():N}.html");
        harness.Dialogs.ReportPath = path;

        try
        {
            await harness.ScanAsync();

            harness.ViewModel.ExportCommand.Execute(null);

            Assert.True(File.Exists(path));
            Assert.Contains("F-S3", File.ReadAllText(path), StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Export_ThatWasCancelled_WritesNothing()
    {
        var harness = new ViewModelHarness();
        harness.Dialogs.ReportPath = null;

        await harness.ScanAsync();

        harness.ViewModel.ExportCommand.Execute(null);

        Assert.Empty(harness.Dialogs.Messages);
        Assert.Null(harness.ViewModel.ErrorMessage);
    }

    [Fact]
    public async Task Export_BeforeAScan_DoesNothing()
    {
        var harness = new ViewModelHarness();
        harness.Dialogs.ReportPath = Path.Combine(Path.GetTempPath(), "rc-report-never-written.html");

        harness.ViewModel.ExportCommand.Execute(null);

        Assert.Empty(harness.Dialogs.Messages);
    }

    [Fact]
    public async Task Restore_OpensTheBackupHistory()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        harness.ViewModel.RestoreCommand.Execute(null);

        Assert.Equal(1, harness.Dialogs.BackupHistoryShown);
        Assert.NotNull(harness.Dialogs.BackupRestore);
    }

    [Fact]
    public async Task TheRuleCatalog_CanBeOpened()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        harness.ViewModel.OpenRuleCatalogCommand.Execute(null);

        Assert.Equal(1, harness.Dialogs.RuleCatalogShown);
    }

    [Fact]
    public async Task AnError_CanBeDismissed()
    {
        var harness = new ViewModelHarness();
        harness.Scan.FailsWith = new InvalidOperationException("the registry could not be read");

        await harness.ScanAsync();

        Assert.True(harness.ViewModel.HasError);

        harness.ViewModel.DismissErrorCommand.Execute(null);

        Assert.False(harness.ViewModel.HasError);
        Assert.Null(harness.ViewModel.ErrorMessage);
    }

    [Fact]
    public async Task TheRemovalIsShownWithTheCommandThatUndoesIt()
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
            [],
            null);

        await harness.ScanAndSelectAsync("F-S1");

        await harness.ViewModel.CleanSelectedCommand.ExecuteAsync(null);

        Assert.Single(harness.Dialogs.Results);
        Assert.Contains("backup-42", Assert.Single(harness.Dialogs.UndoCommands)!, StringComparison.Ordinal);
    }
}
