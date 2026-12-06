using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using RegistryCleaner.Core.Findings;

namespace RegistryCleaner.Gui.Models;

/// <summary>
/// What a node in the filter tree stands for.
/// </summary>
public enum FilterNodeKind
{
    /// <summary>Everything: the node that clears the filter.</summary>
    All,

    /// <summary>A risk tier.</summary>
    Tier,

    /// <summary>A category, within a tier.</summary>
    Category,

    /// <summary>A rule, within a category.</summary>
    Rule,
}

/// <summary>
/// One node of the filter tree: severity, then category, then rule.
/// </summary>
/// <remarks>
/// <para>
/// The tree is a filter, not a summary. Clicking a node narrows the table to that
/// tier, that category, or that rule — and the counts beside each node say how many
/// findings it would show, so the tree doubles as an overview of what the scan
/// found.
/// </para>
/// <para>
/// The counts are computed against everything except the tree's own filter, so that
/// a node always says what it holds rather than what is left after it has been
/// applied.
/// </para>
/// </remarks>
public sealed partial class FilterNode : ObservableObject
{
    [ObservableProperty]
    private int _count;

    [ObservableProperty]
    private bool _isActive;

    /// <summary>
    /// Creates a node.
    /// </summary>
    /// <param name="label">The text shown for the node.</param>
    /// <param name="kind">What the node filters on.</param>
    /// <param name="tier">The tier the node stands for, when it has one.</param>
    /// <param name="category">The category the node stands for, when it has one.</param>
    /// <param name="ruleId">The rule the node stands for, when it has one.</param>
    public FilterNode(
        string label,
        FilterNodeKind kind,
        RiskTier? tier = null,
        FindingCategory? category = null,
        string? ruleId = null)
    {
        Label = label;
        Kind = kind;
        Tier = tier;
        Category = category;
        RuleId = ruleId;
    }

    /// <summary>The text shown for the node.</summary>
    public string Label { get; }

    /// <summary>What the node filters on.</summary>
    public FilterNodeKind Kind { get; }

    /// <summary>The tier the node stands for, when it has one.</summary>
    public RiskTier? Tier { get; }

    /// <summary>The category the node stands for, when it has one.</summary>
    public FindingCategory? Category { get; }

    /// <summary>The rule the node stands for, when it has one.</summary>
    public string? RuleId { get; }

    /// <summary>The nodes beneath this one.</summary>
    public ObservableCollection<FilterNode> Children { get; } = [];

    /// <summary>Whether this node has anything beneath it.</summary>
    public bool HasChildren => Children.Count > 0;

    /// <summary>
    /// The count, shown beside the label.
    /// </summary>
    public string CountLabel => Count.ToString();

    /// <summary>
    /// Keeps the label in step with the count.
    /// </summary>
    partial void OnCountChanged(int value) => OnPropertyChanged(nameof(CountLabel));

    /// <summary>
    /// Adds a node beneath this one.
    /// </summary>
    public void Add(FilterNode child)
    {
        Children.Add(child);
        OnPropertyChanged(nameof(HasChildren));
    }
}
