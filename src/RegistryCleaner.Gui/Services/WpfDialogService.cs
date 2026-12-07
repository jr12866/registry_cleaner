using System.Windows;
using Microsoft.Win32;
using RegistryCleaner.Gui.Infrastructure;
using RegistryCleaner.Gui.Resources;
using RegistryCleaner.Gui.Windows;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// Opens the windows, for the view model.
/// </summary>
/// <remarks>
/// The view model decides <em>what</em> to ask; this decides <em>how</em> to ask it.
/// Keeping the two apart is what lets the decisions be tested without a screen, and
/// it keeps the windows out of the view model.
/// </remarks>
internal sealed class WpfDialogService : IDialogService
{
    private readonly Window _owner;

    /// <summary>
    /// Creates the service.
    /// </summary>
    /// <param name="owner">The window the dialogs belong to.</param>
    public WpfDialogService(Window owner) => _owner = owner;

    /// <inheritdoc />
    public ConfirmationOutcome ConfirmRemoval(RemovalRequest request)
    {
        var window = new ConfirmationWindow(request)
        {
            Owner = _owner,
        };

        window.ShowDialog();

        return window.Outcome;
    }

    /// <inheritdoc />
    public void ShowResult(WorkerEnvelope envelope, string? undoCommand, Func<Task>? undo)
    {
        var window = new ResultWindow(envelope, undoCommand, undo)
        {
            Owner = _owner,
        };

        window.ShowDialog();
    }

    /// <inheritdoc />
    public void ShowBackupHistory(Func<BackupInfo, Task> restore)
    {
        var window = new BackupHistoryWindow(restore)
        {
            Owner = _owner,
        };

        window.ShowDialog();
    }

    /// <inheritdoc />
    public void ShowRuleCatalog()
    {
        var window = new RuleCatalogWindow
        {
            Owner = _owner,
        };

        window.ShowDialog();
    }

    /// <inheritdoc />
    public string? AskForReportPath()
    {
        var dialog = new SaveFileDialog
        {
            Title = Strings.ExportDialogTitle,
            Filter = "HTML report (*.html)|*.html|JSON report (*.json)|*.json|All files (*.*)|*.*",
            FileName = $"registry-scan-{DateTime.Now:yyyyMMdd-HHmmss}.html",
            DefaultExt = ".html",
            AddExtension = true,
        };

        return dialog.ShowDialog(_owner) == true ? dialog.FileName : null;
    }

    /// <inheritdoc />
    public void ShowMessage(string message, string? detail)
    {
        MessageBox.Show(
            _owner,
            detail is null ? message : $"{message}{Environment.NewLine}{Environment.NewLine}{detail}",
            Strings.ErrorTitle,
            MessageBoxButton.OK,
            MessageBoxImage.Warning);
    }

    /// <inheritdoc />
    public bool ConfirmRestore(int entryCount, string backupId)
    {
        var message =
            string.Format(Strings.BackupRestoreQuestion, entryCount, backupId) +
            Environment.NewLine + Environment.NewLine +
            Strings.BackupRestoreNote +
            Environment.NewLine + Environment.NewLine +
            Strings.BackupRestoreNeedsElevation;

        var answer = MessageBox.Show(
            _owner,
            message,
            Strings.BackupHistoryTitle,
            MessageBoxButton.OKCancel,
            MessageBoxImage.Question,
            MessageBoxResult.Cancel);

        return answer == MessageBoxResult.OK;
    }
}
