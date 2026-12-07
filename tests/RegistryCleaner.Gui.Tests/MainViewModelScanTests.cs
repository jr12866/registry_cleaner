using RegistryCleaner.Core.Findings;
using RegistryCleaner.Gui.Models;
using RegistryCleaner.Gui.Tests.Fakes;

namespace RegistryCleaner.Gui.Tests;

/// <summary>
/// The scan, the selection and the filters.
/// </summary>
/// <remarks>
/// These are the tests that would have caught the two bugs M4 shipped with: a tick
/// box that changed its own picture without changing the model, and a Clean button
/// that stayed greyed out after the scan finished.
/// </remarks>
public sealed class MainViewModelScanTests
{
    [Fact]
    public async Task Scan_PutsEveryFindingInTheTable()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        Assert.Equal(5, harness.ViewModel.Findings.Count);
        Assert.True(harness.ViewModel.HasScanned);
        Assert.True(harness.ViewModel.HasFindings);
        Assert.Equal(5, harness.ViewModel.VisibleCount);
    }

    [Fact]
    public async Task Scan_SaysHowManyFindingsThereAreInTheHeader()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        Assert.Contains("5", harness.ViewModel.HeaderText, StringComparison.Ordinal);
        Assert.Contains("findings", harness.ViewModel.HeaderText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scan_TicksTheSafeTierAndNothingElse()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        var ticked = harness.ViewModel.Findings.Where(row => row.IsSelected).ToArray();

        Assert.Single(ticked);
        Assert.Equal("F-S1", ticked[0].Id);
        Assert.Equal(1, harness.ViewModel.SelectedCount);
    }

    [Fact]
    public async Task Scan_ThatFails_ShowsTheErrorBanner()
    {
        var harness = new ViewModelHarness();
        harness.Scan.FailsWith = new InvalidOperationException("the registry could not be read");

        await harness.ScanAsync();

        Assert.True(harness.ViewModel.HasError);
        Assert.Contains("the registry could not be read", harness.ViewModel.ErrorMessage, StringComparison.Ordinal);
        Assert.NotNull(harness.ViewModel.ErrorDetail);
        Assert.False(harness.ViewModel.IsScanning);
    }

    [Fact]
    public async Task Scan_CanBeCancelled()
    {
        var harness = new ViewModelHarness();
        harness.Scan.WaitsForCancellation = true;

        var running = harness.ViewModel.ScanCommand.ExecuteAsync(null);

        Assert.True(ViewModelHarness.WaitUntil(() => harness.ViewModel.IsScanning));

        harness.ViewModel.CancelScanCommand.Execute(null);

        await running;

        Assert.True(harness.Scan.WasCancelled);
        Assert.False(harness.ViewModel.IsScanning);
    }

    /// <summary>
    /// The bug: the Safe tier was ticked at the end of the scan, while the scan was
    /// still running, so <c>CanClean</c> was false — and nothing told the button
    /// that the scan had finished. The findings sat there ticked with nothing able
    /// to act on them.
    /// </summary>
    [Fact]
    public async Task TheCleanButton_IsOfferedAsSoonAsTheScanFinishes()
    {
        var harness = new ViewModelHarness();

        Assert.False(harness.ViewModel.CanClean);

        await harness.ScanAsync();

        Assert.True(harness.ViewModel.HasSelection);
        Assert.True(harness.ViewModel.CanClean);
    }

    [Fact]
    public async Task TheCleanButton_IsRefusedWhileTheScanIsRunning()
    {
        var harness = new ViewModelHarness();
        harness.Scan.WaitsForCancellation = true;

        var running = harness.ViewModel.ScanCommand.ExecuteAsync(null);

        Assert.True(ViewModelHarness.WaitUntil(() => harness.ViewModel.IsScanning));
        Assert.False(harness.ViewModel.CanClean);

        harness.ViewModel.CancelScanCommand.Execute(null);
        await running;
    }

    /// <summary>
    /// The bug: the tick box in the table changed its own picture without changing
    /// the model, so what the user saw and what would have been removed could
    /// disagree.
    /// </summary>
    [Fact]
    public async Task TickingARow_UpdatesTheSelectionCount()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        var row = harness.ViewModel.Findings.Single(row => row.Id == "F-S3");

        row.IsSelected = true;

        Assert.Equal(2, harness.ViewModel.SelectedCount);
        Assert.True(harness.ViewModel.HasSelection);
        Assert.Contains("2 selected", harness.ViewModel.StatusText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UntickARow_UpdatesTheSelectionCount()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        var row = harness.ViewModel.Findings.Single(row => row.Id == "F-S1");

        row.IsSelected = false;

        Assert.Equal(0, harness.ViewModel.SelectedCount);
        Assert.False(harness.ViewModel.HasSelection);
        Assert.False(harness.ViewModel.CanClean);
    }

    [Fact]
    public async Task ACriticalFinding_CannotBeTicked()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        var row = harness.ViewModel.Findings.Single(row => row.Id == "F-S5");

        Assert.False(row.IsSelectable);

        row.IsSelected = true;

        Assert.False(row.IsSelected);
        Assert.Equal(1, harness.ViewModel.SelectedCount);
    }

    [Fact]
    public async Task ClearSelection_UnticksEverything()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();
        harness.ViewModel.ClearSelectionCommand.Execute(null);

        Assert.Equal(0, harness.ViewModel.SelectedCount);
        Assert.All(harness.ViewModel.Findings, row => Assert.False(row.IsSelected));
    }

    [Fact]
    public async Task SelectSafeTier_TicksOnlyTheSafeTier()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();
        harness.ViewModel.ClearSelectionCommand.Execute(null);
        harness.ViewModel.SelectSafeTierCommand.Execute(null);

        var ticked = harness.ViewModel.Findings.Where(row => row.IsSelected).ToArray();

        Assert.Single(ticked);
        Assert.Equal("F-S1", ticked[0].Id);
    }

    [Fact]
    public async Task TheFilterTree_IsSeverityThenCategoryThenRule()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        var all = Assert.Single(harness.ViewModel.FilterTree);

        Assert.Equal("Show everything", all.Label);

        var tier = all.Children.Single(node => node.Label == "S3 · Moderate");
        Assert.Equal(FilterNodeKind.Tier, tier.Kind);

        var category = Assert.Single(tier.Children);
        Assert.Equal("COM registration", category.Label);
        Assert.Equal(FilterNodeKind.Category, category.Kind);

        var rule = Assert.Single(category.Children);
        Assert.Equal("R-005", rule.Label);
        Assert.Equal(FilterNodeKind.Rule, rule.Kind);
    }

    [Fact]
    public async Task TheFilterTree_CountsWhatEachNodeHolds()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        var all = Assert.Single(harness.ViewModel.FilterTree);
        Assert.Equal(5, all.Count);

        var tier = all.Children.Single(node => node.Label == "S3 · Moderate");
        Assert.Equal(1, tier.Count);
    }

    [Fact]
    public async Task ChoosingATier_FiltersTheTable()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        var tier = harness.ViewModel.FilterTree
            .Single()
            .Children.Single(node => node.Label == "S3 · Moderate");

        harness.ViewModel.ApplyFilter(tier);

        Assert.Equal(1, harness.ViewModel.VisibleCount);
        Assert.Equal("F-S3", Assert.Single(harness.ViewModel.VisibleRows()).Id);
    }

    [Fact]
    public async Task TheSearchBox_FiltersTheTable()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        harness.ViewModel.SearchText = "F-S3";

        Assert.Equal(1, harness.ViewModel.VisibleCount);
        Assert.Equal("F-S3", Assert.Single(harness.ViewModel.VisibleRows()).Id);
    }

    [Fact]
    public async Task TheSpeculativeBand_CanBeOpened()
    {
        var findings = new List<Finding>
        {
            TestFindings.Make("F-S1", RiskTier.Safe, confidence: 95),
            TestFindings.Make("F-SPEC", RiskTier.Low, confidence: 40),
        };

        var harness = new ViewModelHarness(findings);

        await harness.ScanAsync();

        Assert.Equal(1, harness.ViewModel.VisibleCount);

        harness.ViewModel.IncludeSpeculative = true;

        Assert.Equal(2, harness.ViewModel.VisibleCount);
    }

    [Fact]
    public async Task TheSortButton_TogglesBetweenTheTwoOrders()
    {
        var harness = new ViewModelHarness();

        await harness.ScanAsync();

        var before = harness.ViewModel.SortLabel;

        harness.ViewModel.ToggleSortCommand.Execute(null);

        Assert.NotEqual(before, harness.ViewModel.SortLabel);
    }
}
