using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using RegistryCleaner.Gui.Models;
using RegistryCleaner.Gui.Resources;
using RegistryCleaner.Gui.Services;
using RegistryCleaner.Gui.ViewModels;

namespace RegistryCleaner.Gui;

/// <summary>
/// The main window.
/// </summary>
/// <remarks>
/// The window is a thin shell. It builds the view model, gives it a way to open
/// dialogs, and forwards the two gestures that need a real window — choosing a
/// filter node, and double-clicking a row to open it in the Registry Editor.
/// </remarks>
public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;

    /// <summary>
    /// Creates the window.
    /// </summary>
    public MainWindow()
    {
        InitializeComponent();

        _viewModel = new MainViewModel(new WpfDialogService(this));
        DataContext = _viewModel;

        if (_viewModel.IsElevated)
        {
            Title += Strings.TitleBarElevatedSuffix;
        }
    }

    /// <summary>
    /// Applies the filter node the user chose.
    /// </summary>
    private void FilterTree_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (e.NewValue is FilterNode node)
        {
            _viewModel.ApplyFilter(node);
        }
    }

    /// <summary>
    /// Opens the row that was double-clicked in the Registry Editor.
    /// </summary>
    private void FindingsGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (_viewModel.SelectedFinding is null)
        {
            return;
        }

        // A double-click on the column headers or on empty space below the rows is
        // not a request to open anything.
        if (ContainerFromRow(e.OriginalSource as DependencyObject) is null)
        {
            return;
        }

        _viewModel.OpenInRegeditCommand.Execute(null);
    }

    /// <summary>
    /// Returns the row that holds an element, if any.
    /// </summary>
    private DataGridRow? ContainerFromRow(DependencyObject? element)
    {
        if (element is null)
        {
            return null;
        }

        var container = ItemsControl.ContainerFromElement(FindingsGrid, element) as DataGridRow;

        if (container is not null)
        {
            return container;
        }

        return FindAncestor<DataGridRow>(element);
    }

    /// <summary>
    /// Walks up the tree looking for an ancestor of a given type.
    /// </summary>
    private static T? FindAncestor<T>(DependencyObject? element) where T : DependencyObject
    {
        while (element is not null)
        {
            if (element is T match)
            {
                return match;
            }

            element = element is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(element)
                : LogicalTreeHelper.GetParent(element);
        }

        return null;
    }
}
