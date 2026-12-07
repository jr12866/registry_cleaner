using System.IO;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Configuration;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Logging;
using RegistryCleaner.Core.Reporting;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Gui.Infrastructure;
using RegistryCleaner.Gui.Models;
using RegistryCleaner.Gui.Resources;
using RegistryCleaner.Gui.Services;

namespace RegistryCleaner.Gui.ViewModels;

/// <summary>
/// The state of the window, and everything it can do.
/// </summary>
/// <remarks>
/// <para>
/// The view model owns the findings, the filters, the selection and the commands.
/// It knows nothing about windows: when it needs a dialog it asks the
/// <see cref="IDialogService"/> for one, which is what keeps the decisions it makes
/// — what was selected, what was authorized — testable without a screen.
/// </para>
/// <para>
/// The rules themselves live in the Core. Nothing here decides what is stale, what
/// is risky, or whether a target may be removed; this only presents what the Core
/// said and collects what the user decided.
/// </para>
/// </remarks>
internal sealed partial class MainViewModel : ObservableObject
{
    /// <summary>The risk tiers, in the order they are shown.</summary>
    private static readonly RiskTier[] TierOrder =
    [
        RiskTier.Safe,
        RiskTier.Low,
        RiskTier.Moderate,
        RiskTier.High,
        RiskTier.Critical,
    ];

    /// <summary>The lowest confidence a finding can have and still be shown.</summary>
    private const int MinimumConfidence = 70;

    private readonly IDialogService _dialogs;
    private readonly IScanService _scanService;
    private readonly IWorkerRunner _worker;
    private readonly IPlanService _planService;
    private readonly Dictionary<string, FindingRow> _rows = new(StringComparer.Ordinal);
    private readonly Dictionary<string, IRegistryRule> _rules = new(StringComparer.OrdinalIgnoreCase);

    private ScanResult? _result;
    private CancellationTokenSource? _scanCancellation;
    private FilterNode? _activeNode;
    private bool _isRefiltering;

    /// <summary>
    /// Creates the view model.
    /// </summary>
    /// <param name="dialogs">The windows it may open.</param>
    /// <param name="scanService">
    /// The scan. The default reads the registry; a test gives it something else.
    /// </param>
    /// <param name="worker">
    /// The step that needs administrator rights. The default elevates; a test gives
    /// it something else.
    /// </param>
    /// <param name="planService">
    /// The hand-off to the removal. The default reads the registry to write the plan;
    /// a test gives it something else.
    /// </param>
    public MainViewModel(
        IDialogService dialogs,
        IScanService? scanService = null,
        IWorkerRunner? worker = null,
        IPlanService? planService = null)
    {
        _dialogs = dialogs;
        _scanService = scanService ?? new ScanService();
        _worker = worker ?? new ElevatedRunner();
        _planService = planService ?? new PlanService();

        foreach (var rule in RuleCatalog.All)
        {
            _rules[rule.Id] = rule;
        }

        View = CollectionViewSource.GetDefaultView(Findings);

        ApplySort();
    }

    /// <summary>The findings the table is bound to.</summary>
    public RowCollection Findings { get; } = [];

    /// <summary>The filter tree: severity, then category, then rule.</summary>
    public ObservableCollection<FilterNode> FilterTree { get; } = [];

    /// <summary>The view over the findings, which is what the table sorts.</summary>
    public ICollectionView View { get; }

    /// <summary>The finding whose detail is shown on the right.</summary>
    [ObservableProperty]
    private FindingRow? _selectedFinding;

    /// <summary>The text the search box filters on.</summary>
    [ObservableProperty]
    private string _searchText = string.Empty;

    /// <summary>Whether the speculative band is shown.</summary>
    [ObservableProperty]
    private bool _includeSpeculative;

    /// <summary>Whether the risk tiers are shown worst first.</summary>
    [ObservableProperty]
    private bool _sortDescending;

    /// <summary>Whether a scan is running.</summary>
    [ObservableProperty]
    private bool _isScanning;

    /// <summary>The phase the scan is in.</summary>
    [ObservableProperty]
    private string _scanPhaseText = string.Empty;

    /// <summary>How far the scan has got, from 0 to 100.</summary>
    [ObservableProperty]
    private double _scanProgress;

    /// <summary>Whether the progress bar should be indeterminate.</summary>
    [ObservableProperty]
    private bool _isProgressIndeterminate = true;

    /// <summary>The line under the header.</summary>
    [ObservableProperty]
    private string _headerText = string.Empty;

    /// <summary>The line at the bottom of the window.</summary>
    [ObservableProperty]
    private string _statusText = string.Empty;

    /// <summary>The message in the error banner, when there is one.</summary>
    [ObservableProperty]
    private string? _errorMessage;

    /// <summary>The technical detail behind the error.</summary>
    [ObservableProperty]
    private string? _errorDetail;

    /// <summary>A short message shown beside the header, for a few seconds.</summary>
    [ObservableProperty]
    private string? _notice;

    /// <summary>Whether the error banner is showing.</summary>
    public bool HasError => !string.IsNullOrEmpty(ErrorMessage);

    /// <summary>Whether a scan has finished at least once.</summary>
    [ObservableProperty]
    private bool _hasScanned;

    /// <summary>Whether the scan found anything.</summary>
    [ObservableProperty]
    private bool _hasFindings;

    /// <summary>How many findings the table is showing.</summary>
    [ObservableProperty]
    private int _visibleCount;

    /// <summary>How many findings are ticked.</summary>
    [ObservableProperty]
    private int _selectedCount;

    /// <summary>How much the ticked findings would reclaim.</summary>
    [ObservableProperty]
    private long _selectedBytes;

    /// <summary>Whether anything is ticked.</summary>
    public bool HasSelection => SelectedCount > 0;

    /// <summary>Whether there is anything to clean.</summary>
    public bool CanClean => HasSelection && !IsScanning;

    /// <summary>
    /// Whether this process is already elevated.
    /// </summary>
    /// <remarks>
    /// The application starts with the privileges the user has, so this is usually
    /// false. It is shown either way, because the state should never be ambiguous:
    /// an elevated window may remove things without asking, and a standard one will
    /// ask when it gets to the removal.
    /// </remarks>
    public bool IsElevated => _worker.IsElevated;

    /// <summary>The label on the sort button.</summary>
    public string SortLabel => SortDescending ? Strings.FilterSortDescending : Strings.FilterSortAscending;

    /// <summary>
    /// Runs the scan.
    /// </summary>
    [RelayCommand]
    private async Task ScanAsync()
    {
        if (IsScanning)
        {
            return;
        }

        IsScanning = true;
        ErrorMessage = null;
        ErrorDetail = null;

        ScanProgress = 0;
        IsProgressIndeterminate = true;
        ScanPhaseText = Strings.ProgressStarting;

        _scanCancellation = new CancellationTokenSource();
        var cancellation = _scanCancellation.Token;

        try
        {
            var progress = new Progress<ScanProgress>(Apply);
            var result = await _scanService.ScanAsync(null, progress, cancellation);

            _result = result;
            BuildRows(result);

            HasScanned = true;
            HasFindings = result.Findings.Count > 0;

            Refilter();
            SelectSafeTier();
        }
        catch (OperationCanceledException)
        {
            StatusText = Strings.ProgressCancelled;
        }
        catch (Exception ex)
        {
            ErrorMessage = string.Format(Strings.ProgressFailed, ex.Message);
            ErrorDetail = ex.ToString();
        }
        finally
        {
            _scanCancellation?.Dispose();
            _scanCancellation = null;

            IsScanning = false;
            IsProgressIndeterminate = false;

            UpdateStatus();
        }
    }

    /// <summary>
    /// Stops a running scan.
    /// </summary>
    [RelayCommand]
    private void CancelScan() => _scanCancellation?.Cancel();

    /// <summary>
    /// Writes a report of the findings the table is showing.
    /// </summary>
    [RelayCommand]
    private void Export()
    {
        if (_result is null)
        {
            return;
        }

        var path = _dialogs.AskForReportPath();

        if (string.IsNullOrEmpty(path))
        {
            return;
        }

        try
        {
            var visible = Findings.Select(row => row.Finding).ToArray();
            var filtered = _result with { Findings = visible };

            var content = Path.GetExtension(path).Equals(".json", StringComparison.OrdinalIgnoreCase)
                ? JsonReportWriter.ToJson(filtered)
                : HtmlReportWriter.ToHtml(filtered);

            var directory = Path.GetDirectoryName(Path.GetFullPath(path));

            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            File.WriteAllText(path, content);

            _ = ShowNoticeAsync(string.Format(Strings.ExportWritten, path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = ex.Message;
            ErrorDetail = ex.ToString();
        }
    }

    /// <summary>
    /// Opens the backup history.
    /// </summary>
    /// <remarks>
    /// The window itself does not restore anything: it hands the chosen backup back
    /// to the view model, which asks the user to confirm it and then does the
    /// elevating. Keeping the decision here is what lets the restore path be tested
    /// without a UAC prompt.
    /// </remarks>
    [RelayCommand]
    private void Restore() => _dialogs.ShowBackupHistory(RestoreBackupAsync);

    /// <summary>
    /// Restores a backup the user chose from the history.
    /// </summary>
    /// <param name="backup">The backup to put back.</param>
    private async Task RestoreBackupAsync(BackupInfo backup)
    {
        if (!_dialogs.ConfirmRestore(backup.EntryCount, backup.Id))
        {
            return;
        }

        await RestoreAsync(backup.Directory, backup.Id);
    }

    /// <summary>
    /// Puts a backup back, elevating to do it, and shows what happened.
    /// </summary>
    /// <param name="directory">Where the backup lives.</param>
    /// <param name="backupId">Which backup it is.</param>
    private async Task RestoreAsync(string directory, string? backupId)
    {
        var request = new WorkerRequest(
            WorkerOperation.Restore,
            directory,
            _planService.ResultPath(),
            false,
            false,
            false);

        var envelope = await _worker.RunAsync(request, CancellationToken.None);

        if (envelope.Succeeded)
        {
            _dialogs.ShowResult(envelope, null, null);
            return;
        }

        ShowFailure(envelope);
    }

    /// <summary>
    /// Builds the action that puts a removal back, when the result offers one.
    /// </summary>
    /// <param name="envelope">What the removal did.</param>
    /// <returns>The action, or null when there is nothing to put back.</returns>
    private Func<Task>? BuildUndo(WorkerEnvelope envelope)
    {
        if (!string.Equals(envelope.Operation, "apply", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (envelope.BackupDirectory is null)
        {
            return null;
        }

        return () => RestoreAsync(envelope.BackupDirectory, envelope.BackupId);
    }

    /// <summary>
    /// Opens the rule catalog.
    /// </summary>
    [RelayCommand]
    private void OpenRuleCatalog() => _dialogs.ShowRuleCatalog();

    /// <summary>
    /// Removes what is ticked, after the confirmation.
    /// </summary>
    [RelayCommand]
    private async Task CleanSelectedAsync()
    {
        var selected = SelectedRows();

        if (selected.Count == 0)
        {
            _dialogs.ShowMessage(Strings.ApplyNothingSelected, null);
            return;
        }

        var highest = HighestTier(selected);
        var outcome = _dialogs.ConfirmRemoval(
            new RemovalRequest(selected.Count, highest, RegistryCleanerPaths.Backups()));

        if (!outcome.Confirmed)
        {
            return;
        }

        var planPath = WritePlan(selected);
        var resultPath = _planService.ResultPath();

        try
        {
            var request = new WorkerRequest(
                WorkerOperation.Apply,
                planPath,
                resultPath,
                outcome.AcceptModerate,
                outcome.AcceptHigh,
                false);

            var envelope = await _worker.RunAsync(request, CancellationToken.None);

            HandleApplyResult(envelope);
        }
        finally
        {
            _planService.Delete(planPath);
        }
    }

    /// <summary>
    /// Writes a backup of what is ticked, and removes nothing.
    /// </summary>
    [RelayCommand]
    private async Task BackupOnlyAsync()
    {
        var selected = SelectedRows();

        if (selected.Count == 0)
        {
            _dialogs.ShowMessage(Strings.ApplyNothingSelected, null);
            return;
        }

        var planPath = WritePlan(selected);
        var resultPath = _planService.ResultPath();

        try
        {
            var request = new WorkerRequest(
                WorkerOperation.Backup,
                planPath,
                resultPath,
                false,
                false,
                true);

            var envelope = await _worker.RunAsync(request, CancellationToken.None);

            if (envelope.Succeeded)
            {
                _dialogs.ShowResult(envelope, null, null);
            }
            else
            {
                ShowFailure(envelope);
            }
        }
        finally
        {
            _planService.Delete(planPath);
        }
    }

    /// <summary>
    /// Copies the selected finding's path to the clipboard.
    /// </summary>
    [RelayCommand]
    private void CopyPath()
    {
        if (SelectedFinding is null)
        {
            return;
        }

        try
        {
            Clipboard.SetText(SelectedFinding.LocationPath);
            _ = ShowNoticeAsync(Strings.PathCopied);
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.COMException)
        {
            // The clipboard is sometimes held by another process. It is not worth
            // an error banner for a convenience action.
        }
    }

    /// <summary>
    /// Opens the selected finding's key in the Registry Editor.
    /// </summary>
    [RelayCommand]
    private void OpenInRegedit()
    {
        if (SelectedFinding is null)
        {
            return;
        }

        var failure = RegeditLauncher.Open(SelectedFinding.Finding.Location);

        if (failure is not null)
        {
            _dialogs.ShowMessage(string.Format(Strings.RegeditFailed, failure), null);
        }
    }

    /// <summary>
    /// Ticks everything in the safe tier.
    /// </summary>
    [RelayCommand]
    private void SelectSafeTier()
    {
        foreach (var row in _rows.Values)
        {
            if (row.Risk == RiskTier.Safe)
            {
                row.IsSelected = row.IsSelectable;
            }
        }

        UpdateSelection();
    }

    /// <summary>
    /// Unticks everything.
    /// </summary>
    [RelayCommand]
    private void ClearSelection()
    {
        foreach (var row in _rows.Values)
        {
            row.IsSelected = false;
        }

        UpdateSelection();
    }

    /// <summary>
    /// Dismisses the error banner.
    /// </summary>
    [RelayCommand]
    private void DismissError()
    {
        ErrorMessage = null;
        ErrorDetail = null;
    }

    /// <summary>
    /// Applies a filter-tree selection.
    /// </summary>
    /// <param name="node">
    /// The node that was clicked. Clicking the node that is already active clears the
    /// filter, which is the one way back to showing everything.
    /// </param>
    public void ApplyFilter(FilterNode? node)
    {
        if (node is not null &&
            _activeNode is not null &&
            node.Kind == _activeNode.Kind &&
            node.Tier == _activeNode.Tier &&
            node.Category == _activeNode.Category &&
            string.Equals(node.RuleId, _activeNode.RuleId, StringComparison.OrdinalIgnoreCase))
        {
            node = null;
        }

        _activeNode = node;
        Refilter();
    }

    /// <summary>
    /// Switches between the two sort orders.
    /// </summary>
    [RelayCommand]
    private void ToggleSort() => SortDescending = !SortDescending;

    /// <summary>
    /// Shows what the scan is doing.
    /// </summary>
    private void Apply(ScanProgress progress)
    {
        switch (progress.Phase)
        {
            case ScanPhase.BuildingReferenceIndex:
                ScanPhaseText = Strings.ProgressBuildingIndex;
                IsProgressIndeterminate = true;
                break;

            case ScanPhase.RunningRules:
                IsProgressIndeterminate = false;
                ScanPhaseText = Strings.ProgressRunningRules;

                if (progress.Total > 0)
                {
                    ScanProgress = progress.Completed * 100.0 / progress.Total;
                    ScanPhaseText = string.Format(
                        Strings.ProgressRuleDone,
                        progress.RuleId ?? string.Empty,
                        progress.Completed,
                        progress.Total);
                }

                break;

            case ScanPhase.Finishing:
                ScanPhaseText = Strings.ProgressFinishing;
                IsProgressIndeterminate = false;
                break;

            default:
                ScanPhaseText = Strings.ProgressStarting;
                break;
        }
    }

    /// <summary>
    /// Creates a row for every finding the scan produced.
    /// </summary>
    private void BuildRows(ScanResult result)
    {
        _rows.Clear();

        var rows = new List<FindingRow>(result.Findings.Count);

        foreach (var finding in result.Findings)
        {
            _rules.TryGetValue(finding.RuleId, out var rule);

            var row = new FindingRow(finding, rule);
            row.SelectionChanged += OnRowSelectionChanged;

            _rows[finding.Id] = row;
            rows.Add(row);
        }

        Findings.ReplaceAll(rows);
    }

    /// <summary>
    /// Applies the filters and rebuilds the table and the tree.
    /// </summary>
    private void Refilter()
    {
        if (_isRefiltering)
        {
            return;
        }

        _isRefiltering = true;

        try
        {
            if (_result is null)
            {
                Findings.Clear();
                FilterTree.Clear();
                VisibleCount = 0;

                return;
            }

            // The tree's counts are computed against everything except the tree's own
            // filter, so a node says what it holds rather than what is left of it.
            var baseFindings = FindingFilters.Apply(
                _result,
                AllTierNames(),
                [],
                [],
                MinimumConfidence,
                IncludeSpeculative,
                SearchText,
                out _);

            BuildFilterTree(baseFindings);

            var (severities, ruleIds, categories) = FilterArguments();

            var visible = FindingFilters.Apply(
                _result,
                severities,
                ruleIds,
                categories,
                MinimumConfidence,
                IncludeSpeculative,
                SearchText,
                out _);

            // The table is bound to every finding the scan produced, and the view
            // in front of that collection decides which of them are shown.
            // Rebuilding the collection instead would throw away the row
            // containers the grid had already made, on every keystroke of the
            // search box.
            var visibleIds = visible
                .Select(finding => finding.Id)
                .ToHashSet(StringComparer.Ordinal);

            View.Filter = item => item is FindingRow row && visibleIds.Contains(row.Id);
            View.Refresh();

            VisibleCount = visibleIds.Count;
            HasFindings = _result.Findings.Count > 0;

            UpdateHeader();
            UpdateStatus();
        }
        finally
        {
            _isRefiltering = false;
        }
    }

    /// <summary>
    /// Rebuilds the filter tree from the findings that pass the other filters.
    /// </summary>
    private void BuildFilterTree(IReadOnlyList<Finding> baseFindings)
    {
        var root = new FilterNode(Strings.FilterClear, FilterNodeKind.All)
        {
            Count = baseFindings.Count,
        };

        foreach (var tier in TierOrder)
        {
            var tierFindings = baseFindings.Where(finding => finding.Risk == tier).ToArray();

            var tierNode = new FilterNode(
                $"{FindingLabels.Tier(tier)} · {TierName(tier)}",
                FilterNodeKind.Tier,
                tier)
            {
                Count = tierFindings.Length,
            };

            foreach (var categoryGroup in tierFindings
                         .GroupBy(finding => finding.Category)
                         .OrderBy(group => FindingLabels.Category(group.Key), StringComparer.OrdinalIgnoreCase))
            {
                var categoryNode = new FilterNode(
                    FindingLabels.Category(categoryGroup.Key),
                    FilterNodeKind.Category,
                    tier,
                    categoryGroup.Key)
                {
                    Count = categoryGroup.Count(),
                };

                foreach (var ruleGroup in categoryGroup
                             .GroupBy(finding => finding.RuleId)
                             .OrderBy(group => group.Key, StringComparer.OrdinalIgnoreCase))
                {
                    categoryNode.Add(new FilterNode(
                        ruleGroup.Key,
                        FilterNodeKind.Rule,
                        tier,
                        categoryGroup.Key,
                        ruleGroup.Key)
                    {
                        Count = ruleGroup.Count(),
                    });
                }

                tierNode.Add(categoryNode);
            }

            root.Add(tierNode);
        }

        FilterTree.Clear();
        FilterTree.Add(root);

        MarkActiveNode(root);
    }

    /// <summary>
    /// Marks the node the current filter came from.
    /// </summary>
    private void MarkActiveNode(FilterNode node)
    {
        var isActive = _activeNode is not null &&
                       node.Kind == _activeNode.Kind &&
                       node.Tier == _activeNode.Tier &&
                       node.Category == _activeNode.Category &&
                       string.Equals(node.RuleId, _activeNode.RuleId, StringComparison.OrdinalIgnoreCase);

        node.IsActive = isActive;

        foreach (var child in node.Children)
        {
            MarkActiveNode(child);
        }
    }

    /// <summary>
    /// Turns the active tree node into filter arguments.
    /// </summary>
    private (string[] Severities, string[] RuleIds, string[] Categories) FilterArguments()
    {
        if (_activeNode is null || _activeNode.Kind == FilterNodeKind.All)
        {
            return (AllTierNames(), [], []);
        }

        string[] severities = _activeNode.Tier is null ? [] : [TierName(_activeNode.Tier.Value)];

        string[] ruleIds = _activeNode.RuleId is null ? [] : [_activeNode.RuleId];

        string[] categories = _activeNode.Category is null ? [] : [_activeNode.Category.Value.ToString()];

        return (severities, ruleIds, categories);
    }

    /// <summary>
    /// Every tier name, in the order the tiers are shown.
    /// </summary>
    private static string[] AllTierNames() =>
        [.. TierOrder.Select(FindingLabels.Tier)];

    /// <summary>
    /// The name of a tier, as the interface shows it.
    /// </summary>
    private static string TierName(RiskTier tier) => tier switch
    {
        RiskTier.Safe => Strings.TierSafe,
        RiskTier.Low => Strings.TierLow,
        RiskTier.Moderate => Strings.TierModerate,
        RiskTier.High => Strings.TierHigh,
        _ => Strings.TierCritical,
    };

    /// <summary>
    /// Recounts the selection and updates everything that depends on it.
    /// </summary>
    private void UpdateSelection()
    {
        var selected = _rows.Values.Where(row => row.IsSelected).ToArray();

        SelectedCount = selected.Length;
        SelectedBytes = selected.Sum(row => row.EstimatedBytes);

        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(CanClean));

        UpdateStatus();
    }

    /// <summary>
    /// Reacts to a row being ticked.
    /// </summary>
    private void OnRowSelectionChanged(object? sender, EventArgs e) => UpdateSelection();

    /// <summary>
    /// Updates the line under the header.
    /// </summary>
    private void UpdateHeader()
    {
        if (_result is null)
        {
            HeaderText = string.Empty;
            return;
        }

        HeaderText = string.Format(
            Strings.StatusMachine,
            Environment.MachineName,
            VisibleCount,
            _result.Findings.Count);
    }

    /// <summary>
    /// Updates the line at the bottom of the window.
    /// </summary>
    private void UpdateStatus()
    {
        if (IsScanning)
        {
            StatusText = Strings.StatusScanning;
            return;
        }

        if (_result is null)
        {
            StatusText = Strings.StatusNotScanned;
            return;
        }

        if (_result.Findings.Count == 0)
        {
            StatusText = string.Format(
                Strings.StatusNothingFound,
                _result.RegistryViewsScanned,
                _result.RulesRun,
                $"{_result.Duration.TotalSeconds:F1} s");

            return;
        }

        var selected = _rows.Values.Where(row => row.IsSelected).ToArray();

        var breakdown = string.Join(
            " · ",
            selected
                .GroupBy(row => row.Risk)
                .OrderBy(group => (int)group.Key)
                .Select(group => string.Format(Strings.StatusTierBreakdown, FindingLabels.Tier(group.Key), group.Count())));

        StatusText = string.Format(
            Strings.StatusSummary,
            VisibleCount,
            selected.Length,
            FormatBytes(selected.Sum(row => row.EstimatedBytes)));

        if (breakdown.Length > 0)
        {
            StatusText += $"  ({breakdown})";
        }
    }

    /// <summary>
    /// The rows that are ticked.
    /// </summary>
    private List<FindingRow> SelectedRows() =>
        [.. _rows.Values.Where(row => row.IsSelected)];

    /// <summary>
    /// The highest tier in a selection, as the apply engine will see it.
    /// </summary>
    /// <remarks>
    /// The guard is consulted here for the same reason the engine consults it
    /// again later: a plan is a document and not a permit, and the tier a target
    /// really sits in may be higher than the tier the scan showed. Asking for the
    /// acknowledgment the engine will demand means the confirmation the user gave
    /// is the confirmation the engine needs.
    /// </remarks>
    private static RiskTier HighestTier(IReadOnlyList<FindingRow> selected)
    {
        var guard = new ProtectedPathGuard();

        return selected
            .Select(row => guard.Evaluate(row.Finding.Location, row.Finding.Risk).EffectiveRisk)
            .Where(tier => tier != RiskTier.Critical)
            .DefaultIfEmpty(RiskTier.Safe)
            .Max();
    }

    /// <summary>
    /// Writes the plan for a selection.
    /// </summary>
    private string WritePlan(IReadOnlyList<FindingRow> selected) =>
        _planService.Write(selected, _result?.StartedAt ?? DateTimeOffset.Now);

    /// <summary>
    /// Shows what an apply did.
    /// </summary>
    private void HandleApplyResult(WorkerEnvelope envelope)
    {
        if (!envelope.Succeeded)
        {
            ShowFailure(envelope);
            return;
        }

        // The findings that went are gone, and the table should say so.
        foreach (var item in envelope.Items)
        {
            if (string.Equals(item.Outcome, "Removed", StringComparison.OrdinalIgnoreCase) &&
                _rows.TryGetValue(item.Id, out var row))
            {
                _rows.Remove(item.Id);
                Findings.Remove(row);
                row.SelectionChanged -= OnRowSelectionChanged;
            }
        }

        Refilter();
        UpdateSelection();

        var undo = envelope.BackupId is null
            ? null
            : string.Format(Strings.UndoCommandFormat, envelope.BackupId);

        _dialogs.ShowResult(envelope, undo, BuildUndo(envelope));
    }

    /// <summary>
    /// Shows why an operation failed.
    /// </summary>
    private void ShowFailure(WorkerEnvelope envelope)
    {
        ErrorMessage = envelope.Error ?? Strings.ErrorTitle;
        ErrorDetail = envelope.BackupId is null ? null : $"Backup: {envelope.BackupId}";
    }

    /// <summary>
    /// Applies the sort the toggle asks for.
    /// </summary>
    private void ApplySort()
    {
        View.SortDescriptions.Clear();

        View.SortDescriptions.Add(new SortDescription(
            nameof(FindingRow.Risk),
            SortDescending ? ListSortDirection.Descending : ListSortDirection.Ascending));

        View.SortDescriptions.Add(new SortDescription(
            nameof(FindingRow.EstimatedBytes),
            ListSortDirection.Descending));
    }

    /// <summary>
    /// Shows a short message beside the header.
    /// </summary>
    /// <param name="message">The message.</param>
    private async Task ShowNoticeAsync(string message)
    {
        Notice = message;

        await Task.Delay(TimeSpan.FromSeconds(4));

        if (string.Equals(Notice, message, StringComparison.Ordinal))
        {
            Notice = null;
        }
    }

    /// <summary>
    /// Formats a byte count.
    /// </summary>
    private static string FormatBytes(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 KB";
        }

        if (bytes < 1024)
        {
            return $"{bytes} B";
        }

        if (bytes < 1024 * 1024)
        {
            return $"{bytes / 1024} KB";
        }

        return $"{bytes / (1024 * 1024)} MB";
    }

    /// <summary>
    /// Refilters when the search text changes.
    /// </summary>
    partial void OnSearchTextChanged(string value) => Refilter();

    /// <summary>
    /// Refilters when the speculative band is opened or closed.
    /// </summary>
    partial void OnIncludeSpeculativeChanged(bool value) => Refilter();

    /// <summary>
    /// Re-sorts when the sort direction changes.
    /// </summary>
    partial void OnSortDescendingChanged(bool value)
    {
        ApplySort();
        OnPropertyChanged(nameof(SortLabel));
        UpdateStatus();
    }

    /// <summary>
    /// Keeps the error banner in step with the message.
    /// </summary>
    partial void OnErrorMessageChanged(string? value) => OnPropertyChanged(nameof(HasError));

    /// <summary>
    /// Keeps the clean button in step with the scan.
    /// </summary>
    /// <remarks>
    /// The safe tier is ticked at the end of the scan, while the scan is still
    /// running, so the button is refused then. It has to be offered again the
    /// moment the scan finishes, or the findings would sit there ticked with
    /// nothing able to act on them.
    /// </remarks>
    partial void OnIsScanningChanged(bool value) => OnPropertyChanged(nameof(CanClean));

    /// <summary>
    /// Keeps the clean button in step with the selection.
    /// </summary>
    partial void OnSelectedCountChanged(int value)
    {
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(CanClean));
    }

    /// <summary>
    /// Looks up the backup that holds the newly selected finding.
    /// </summary>
    partial void OnSelectedFindingChanged(FindingRow? value)
    {
        if (value is null)
        {
            return;
        }

        try
        {
            value.BackupReference = new BackupHistoryService().FindBackupFor(value.Finding.Location);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The backup directory cannot be read. The detail pane then says that no
            // backup holds the entry, which is the honest answer.
        }
    }
}
