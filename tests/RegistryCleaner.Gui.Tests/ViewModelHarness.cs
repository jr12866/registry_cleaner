using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Gui.Models;
using RegistryCleaner.Gui.Tests.Fakes;
using RegistryCleaner.Gui.ViewModels;

namespace RegistryCleaner.Gui.Tests;

/// <summary>
/// A view model with everything behind it replaced.
/// </summary>
/// <remarks>
/// The view model talks to the screen, the registry and the elevated step through
/// interfaces, so a test can give it a scan that finishes at once, a dialog that
/// answers as it is told, and an elevated step that never asks for a UAC prompt.
/// </remarks>
internal sealed class ViewModelHarness
{
    /// <summary>The windows it may open.</summary>
    public FakeDialogService Dialogs { get; } = new();

    /// <summary>The scan.</summary>
    public FakeScanService Scan { get; } = new();

    /// <summary>The elevated step.</summary>
    public FakeWorkerRunner Worker { get; } = new();

    /// <summary>The plan hand-off.</summary>
    public FakePlanService Plans { get; } = new();

    /// <summary>The view model under test.</summary>
    public MainViewModel ViewModel { get; }

    /// <summary>
    /// Creates a harness.
    /// </summary>
    /// <param name="findings">What the scan finds. Defaults to one finding in each tier.</param>
    public ViewModelHarness(IReadOnlyList<Finding>? findings = null)
    {
        Scan.Result = new ScanResult(
            findings ?? TestFindings.OneInEachTier(),
            DateTimeOffset.Now,
            TimeSpan.FromSeconds(9.1),
            21,
            4,
            36490);

        ViewModel = new MainViewModel(Dialogs, Scan, Worker, Plans);
    }

    /// <summary>
    /// Runs a scan and waits for it.
    /// </summary>
    public async Task ScanAsync() => await ViewModel.ScanCommand.ExecuteAsync(null);

    /// <summary>
    /// Runs a scan and waits for it, then ticks the given findings.
    /// </summary>
    /// <param name="ids">The identifiers of the findings to tick.</param>
    public async Task ScanAndSelectAsync(params string[] ids)
    {
        await ScanAsync();

        ViewModel.ClearSelectionCommand.Execute(null);

        foreach (var row in ViewModel.Findings)
        {
            if (ids.Contains(row.Id, StringComparer.Ordinal))
            {
                row.IsSelected = true;
            }
        }
    }

    /// <summary>
    /// Waits for a condition to hold.
    /// </summary>
    /// <param name="condition">The condition.</param>
    /// <param name="seconds">How long to wait for it.</param>
    /// <returns>Whether it held in time.</returns>
    /// <remarks>
    /// Some of the view model's work is handed to the dispatcher rather than run
    /// inline — the scan's progress is — so a test that watches it has to wait for
    /// it rather than look once.
    /// </remarks>
    public static bool WaitUntil(Func<bool> condition, int seconds = 5)
    {
        var deadline = DateTime.UtcNow.AddSeconds(seconds);

        while (DateTime.UtcNow < deadline)
        {
            if (condition())
            {
                return true;
            }

            Thread.Sleep(20);
        }

        return condition();
    }
}

/// <summary>
/// Reads the rows the table is actually showing.
/// </summary>
/// <remarks>
/// The table is bound to every finding the scan produced, and the view in front of
/// that collection decides which of them are shown. A test that wants to know what
/// the user can see has to ask the view, not the collection.
/// </remarks>
internal static class ViewModelExtensions
{
    /// <summary>
    /// Returns the rows the table is showing.
    /// </summary>
    /// <param name="viewModel">The view model.</param>
    /// <returns>The visible rows.</returns>
    public static IReadOnlyList<FindingRow> VisibleRows(this MainViewModel viewModel) =>
        viewModel.View.Cast<FindingRow>().ToArray();
}
