using System.IO;
using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using RegistryCleaner.Gui.Resources;
using RegistryCleaner.Gui.Services;

namespace RegistryCleaner.Gui.Windows;

/// <summary>
/// Lists the backups the tool has written, and offers to restore one.
/// </summary>
/// <remarks>
/// <para>
/// The backup directory is the undo history of the tool: every removal writes one
/// first. This window is where a person goes to put something back.
/// </para>
/// <para>
/// A backup that does not verify is listed, and cannot be restored. Restoring from a
/// damaged backup would put back bytes that were never there, so the tool refuses
/// before it writes anything.
/// </para>
/// </remarks>
public partial class BackupHistoryWindow : Window
{
    private readonly BackupHistoryService _service = new();
    private readonly Func<BackupInfo, Task>? _restore;

    /// <summary>
    /// Creates the window.
    /// </summary>
    /// <param name="restore">The action that restores a chosen backup.</param>
    internal BackupHistoryWindow(Func<BackupInfo, Task>? restore = null)
    {
        InitializeComponent();

        _restore = restore;

        Refresh();
    }

    /// <summary>The backups on this machine.</summary>
    internal ObservableCollection<BackupInfo> Backups { get; } = [];

    /// <summary>The backup the user has chosen.</summary>
    internal BackupInfo? SelectedBackup => BackupsGrid.SelectedItem as BackupInfo;

    /// <summary>
    /// Reads the backups again.
    /// </summary>
    private void Refresh()
    {
        Backups.Clear();

        foreach (var backup in _service.List())
        {
            Backups.Add(backup);
        }

        BackupsGrid.ItemsSource = Backups;

        EmptyPanel.Visibility = Backups.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        BackupsGrid.Visibility = Backups.Count == 0 ? Visibility.Collapsed : Visibility.Visible;

        UpdateRestoreButton();
    }

    /// <summary>
    /// Keeps the restore button in step with the selection.
    /// </summary>
    private void BackupsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e) =>
        UpdateRestoreButton();

    /// <summary>
    /// Keeps the restore button in step with the selection.
    /// </summary>
    private void UpdateRestoreButton()
    {
        var selected = SelectedBackup;

        RestoreButton.IsEnabled = selected is not null &&
                                  selected.Verifies &&
                                  _restore is not null;
    }

    /// <summary>
    /// Reads the backups again.
    /// </summary>
    private void RefreshButton_Click(object sender, RoutedEventArgs e) => Refresh();

    /// <summary>
    /// Restores the chosen backup.
    /// </summary>
    private async void RestoreButton_Click(object sender, RoutedEventArgs e)
    {
        var selected = SelectedBackup;

        if (selected is null || _restore is null)
        {
            return;
        }

        if (!selected.Verifies)
        {
            MessageBox.Show(
                this,
                Strings.BackupDoesNotVerify,
                Strings.BackupHistoryTitle,
                MessageBoxButton.OK,
                MessageBoxImage.Warning);

            return;
        }

        RestoreButton.IsEnabled = false;

        try
        {
            await _restore(selected);
        }
        finally
        {
            RestoreButton.IsEnabled = true;
        }
    }
}
