using RegistryCleaner.Gui.Infrastructure;
using RegistryCleaner.Gui.Services;

namespace RegistryCleaner.Gui.Tests.Fakes;

/// <summary>
/// A dialog service that writes down what it was asked and answers as it is told.
/// </summary>
/// <remarks>
/// The view model reaches the screen through <see cref="IDialogService"/>, so this
/// is where a test says what the user said: confirmed or not, the moderate
/// acknowledgment given or not, the report path chosen or cancelled.
/// </remarks>
internal sealed class FakeDialogService : IDialogService
{
    /// <summary>Every confirmation the view model asked for, in order.</summary>
    public List<RemovalRequest> Confirmations { get; } = [];

    /// <summary>What the user says to the next confirmation.</summary>
    public ConfirmationOutcome NextConfirmation { get; set; } = new(true, true, true);

    /// <summary>Every result that was shown, in order.</summary>
    public List<WorkerEnvelope> Results { get; } = [];

    /// <summary>The undo command shown with each result.</summary>
    public List<string?> UndoCommands { get; } = [];

    /// <summary>The undo action offered with each result.</summary>
    public List<Func<Task>?> UndoActions { get; } = [];

    /// <summary>How many times the backup history was opened.</summary>
    public int BackupHistoryShown { get; private set; }

    /// <summary>The action the backup history window was given to restore with.</summary>
    public Func<BackupInfo, Task>? BackupRestore { get; private set; }

    /// <summary>How many times the rule catalog was opened.</summary>
    public int RuleCatalogShown { get; private set; }

    /// <summary>Where the user says the report should go, or null to cancel.</summary>
    public string? ReportPath { get; set; }

    /// <summary>Every message shown, in order.</summary>
    public List<(string Message, string? Detail)> Messages { get; } = [];

    /// <summary>What the user says to the restore question.</summary>
    public bool RestoreConfirmed { get; set; } = true;

    /// <summary>Every restore question that was asked, in order.</summary>
    public List<(int EntryCount, string BackupId)> RestoreQuestions { get; } = [];

    /// <inheritdoc />
    public ConfirmationOutcome ConfirmRemoval(RemovalRequest request)
    {
        Confirmations.Add(request);

        return NextConfirmation;
    }

    /// <inheritdoc />
    public void ShowResult(WorkerEnvelope envelope, string? undoCommand, Func<Task>? undo)
    {
        Results.Add(envelope);
        UndoCommands.Add(undoCommand);
        UndoActions.Add(undo);
    }

    /// <inheritdoc />
    public void ShowBackupHistory(Func<BackupInfo, Task> restore)
    {
        BackupHistoryShown++;
        BackupRestore = restore;
    }

    /// <inheritdoc />
    public void ShowRuleCatalog() => RuleCatalogShown++;

    /// <inheritdoc />
    public string? AskForReportPath() => ReportPath;

    /// <inheritdoc />
    public void ShowMessage(string message, string? detail) => Messages.Add((message, detail));

    /// <inheritdoc />
    public bool ConfirmRestore(int entryCount, string backupId)
    {
        RestoreQuestions.Add((entryCount, backupId));

        return RestoreConfirmed;
    }
}
