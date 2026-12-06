using System.Windows;
using RegistryCleaner.Gui.Infrastructure;
using RegistryCleaner.Gui.Resources;

namespace RegistryCleaner.Gui.Windows;

/// <summary>
/// Shows what a removal or a restore did.
/// </summary>
/// <remarks>
/// The result says three things: what went, what did not, and how to put it back.
/// The third one matters most — a removal that the user cannot undo is a different
/// thing from one that they can, and the window says so explicitly rather than
/// leaving it in the journal.
/// </remarks>
public partial class ResultWindow : Window
{
    private readonly Func<Task>? _undo;

    /// <summary>
    /// Creates the window.
    /// </summary>
    /// <param name="envelope">What happened.</param>
    /// <param name="undoCommand">The command that undoes it, when there is one.</param>
    /// <param name="undo">The action that undoes it, when the window offers one.</param>
    internal ResultWindow(WorkerEnvelope envelope, string? undoCommand, Func<Task>? undo = null)
    {
        InitializeComponent();

        _undo = undo;

        var isBackupOnly = string.Equals(envelope.Operation, "backup", StringComparison.OrdinalIgnoreCase);

        TitleText.Text = isBackupOnly ? Strings.ApplyBackupOnlyTitle : Strings.ApplyTitle;

        RemovedText.Text = string.Format(Strings.ApplyRemoved, envelope.Removed);
        SkippedText.Text = string.Format(Strings.ApplySkipped, envelope.Skipped);
        FailedText.Text = string.Format(Strings.ApplyFailed, envelope.Failed);

        BackupText.Text = string.Format(Strings.ApplyBackup, envelope.BackupDirectory ?? envelope.BackupId ?? string.Empty);

        if (!string.IsNullOrEmpty(undoCommand))
        {
            UndoText.Text = string.Format(Strings.ApplyUndo, undoCommand);
        }
        else
        {
            UndoText.Text = isBackupOnly
                ? string.Format(Strings.ApplyBackupOnlyBody, envelope.Removed)
                : string.Empty;
        }

        if (envelope.Failed > 0 || envelope.Partial > 0)
        {
            PartialText.Text = Strings.ApplyPartial;
            PartialText.Visibility = Visibility.Visible;
        }

        var problems = envelope.Items
            .Where(item => !string.Equals(item.Outcome, "Removed", StringComparison.OrdinalIgnoreCase) &&
                           !string.Equals(item.Outcome, "Restored", StringComparison.OrdinalIgnoreCase) &&
                           !string.Equals(item.Outcome, "WouldRemove", StringComparison.OrdinalIgnoreCase) &&
                           !string.Equals(item.Outcome, "WouldRestore", StringComparison.OrdinalIgnoreCase))
            .ToArray();

        if (problems.Length > 0)
        {
            Items.ItemsSource = problems;
        }
        else
        {
            ItemsPanel.Visibility = Visibility.Collapsed;
        }

        UndoButton.Visibility = _undo is null ? Visibility.Collapsed : Visibility.Visible;
    }

    /// <summary>
    /// Puts the removal back.
    /// </summary>
    private async void UndoButton_Click(object sender, RoutedEventArgs e)
    {
        if (_undo is null)
        {
            return;
        }

        UndoButton.IsEnabled = false;

        try
        {
            await _undo();
        }
        finally
        {
            UndoButton.IsEnabled = true;
        }
    }

    /// <summary>
    /// Closes the window.
    /// </summary>
    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();
}
