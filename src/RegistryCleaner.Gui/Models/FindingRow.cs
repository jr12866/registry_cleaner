using CommunityToolkit.Mvvm.ComponentModel;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.Gui.Resources;

namespace RegistryCleaner.Gui.Models;

/// <summary>
/// One finding, as the interface shows it.
/// </summary>
/// <remarks>
/// <para>
/// The finding itself is immutable and belongs to the Core; this is the presentation
/// of it — the labels, the bar, the tick box, and the state of that tick box.
/// </para>
/// <para>
/// The selection lives here rather than in a set held by the window, because the
/// check box in the table is bound to it and the two have to agree.
/// </para>
/// </remarks>
public sealed partial class FindingRow : ObservableObject
{
    [ObservableProperty]
    private bool _isSelected;

    /// <summary>
    /// The backup that holds this finding, when one does.
    /// </summary>
    /// <remarks>
    /// The detail pane says which backup a finding came from, so that a person can
    /// put it back without hunting through the backup directory.
    /// </remarks>
    [ObservableProperty]
    private string? _backupReference;

    /// <summary>
    /// Creates a row for a finding.
    /// </summary>
    /// <param name="finding">The finding the row shows.</param>
    /// <param name="rule">The rule that found it, when it is known.</param>
    public FindingRow(Finding finding, IRegistryRule? rule)
    {
        Finding = finding;
        Rule = rule;
    }

    /// <summary>The finding behind the row.</summary>
    public Finding Finding { get; }

    /// <summary>The rule that found it, when the catalog knows it.</summary>
    public IRegistryRule? Rule { get; }

    /// <summary>Raised when the row is ticked or unticked.</summary>
    public event EventHandler? SelectionChanged;

    /// <summary>The finding's identifier.</summary>
    public string Id => Finding.Id;

    /// <summary>
    /// The tier, as the short code the badge shows: <c>S1</c> through <c>S5</c>.
    /// </summary>
    public string TierKey => FindingLabels.Tier(Finding.Risk);

    /// <summary>The tier, as the word the badge shows next to the code.</summary>
    public string TierName => TierNameOf(Finding.Risk);

    /// <summary>The tier itself.</summary>
    public RiskTier Risk => Finding.Risk;

    /// <summary>How strongly the evidence supports the finding, from 0 to 100.</summary>
    public int Confidence => Finding.Confidence;

    /// <summary>The rule that found it.</summary>
    public string RuleId => Finding.RuleId;

    /// <summary>The rule's name.</summary>
    public string RuleName => Rule?.Name ?? Finding.RuleId;

    /// <summary>
    /// What this registry entry belongs to and what it controls.
    /// </summary>
    /// <remarks>
    /// The text is written per rule, by a person, for that specific rule. It is not
    /// generated from a template: a rule that cannot explain itself in a sentence
    /// has not finished being written.
    /// </remarks>
    public string WhatItIs => Rule?.Description ?? Strings.DetailNone;

    /// <summary>The broad family the finding belongs to.</summary>
    public string CategoryLabel => FindingLabels.Category(Finding.Category);

    /// <summary>The one-line label.</summary>
    public string Summary => Finding.Summary;

    /// <summary>The plain-English reason the finding was flagged.</summary>
    public string Explanation => Finding.Explanation;

    /// <summary>The raw fact, so a skeptical reader can check it.</summary>
    public string Evidence => Finding.Evidence;

    /// <summary>The full registry path.</summary>
    public string LocationPath => Finding.Location.DisplayPath;

    /// <summary>The friendly software name, when one is known.</summary>
    public string Software => Finding.SoftwareNameOrLocation;

    /// <summary>
    /// Which registry view the target lives in.
    /// </summary>
    /// <remarks>
    /// The same key path exists in both the 64-bit and the 32-bit view, with
    /// different content, and they are two different keys (ADR-012). Without this
    /// column two genuinely separate findings look like the same one repeated.
    /// </remarks>
    public string ViewLabel => ViewNameOf(Finding.Location.View);

    /// <summary>Whether the user is allowed to select this finding for removal.</summary>
    public bool IsSelectable => Finding.Selectable;

    /// <summary>Whether this finding is in the tier that is never removed.</summary>
    public bool IsCritical => Finding.Risk == RiskTier.Critical;

    /// <summary>The estimated size of the target.</summary>
    public long EstimatedBytes => Finding.EstimatedBytes;

    /// <summary>
    /// The backup that holds this finding, or the reason there is not one.
    /// </summary>
    public string BackupReferenceText =>
        string.IsNullOrEmpty(BackupReference) ? Strings.DetailNoBackupReference : BackupReference;

    /// <summary>
    /// What removing it would do, in words.
    /// </summary>
    public string RemovalConsequence => Finding.Risk switch
    {
        RiskTier.Safe => Strings.DetailRemoveSafe,
        RiskTier.Low => Strings.DetailRemoveLow,
        RiskTier.Moderate => Strings.DetailRemoveModerate,
        RiskTier.High => Strings.DetailRemoveHigh,
        _ => Strings.DetailRemoveCritical,
    };

    /// <summary>
    /// Why the finding sits in that tier, in words.
    /// </summary>
    public string RiskReason => Finding.Risk switch
    {
        RiskTier.Safe => Strings.DetailRiskReasonSafe,
        RiskTier.Low => Strings.DetailRiskReasonLow,
        RiskTier.Moderate => Strings.DetailRiskReasonModerate,
        RiskTier.High => Strings.DetailRiskReasonHigh,
        _ => Strings.DetailRiskReasonCritical,
    };

    /// <summary>
    /// Keeps the text in step with the reference.
    /// </summary>
    partial void OnBackupReferenceChanged(string? value) => OnPropertyChanged(nameof(BackupReferenceText));

    /// <summary>
    /// Keeps a finding that may not be removed from being ticked.
    /// </summary>
    partial void OnIsSelectedChanged(bool value)
    {
        if (value && !IsSelectable)
        {
            // The critical tier is never offered for removal, and neither is
            // anything the protected-path guard has claimed.
            IsSelected = false;
            return;
        }

        SelectionChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>
    /// Returns the name of a tier.
    /// </summary>
    private static string TierNameOf(RiskTier tier) => tier switch
    {
        RiskTier.Safe => Strings.TierSafe,
        RiskTier.Low => Strings.TierLow,
        RiskTier.Moderate => Strings.TierModerate,
        RiskTier.High => Strings.TierHigh,
        _ => Strings.TierCritical,
    };

    /// <summary>
    /// Returns the name of a registry view.
    /// </summary>
    private static string ViewNameOf(RegistryViewScope view) => view switch
    {
        RegistryViewScope.Registry64 => Strings.ViewNative,
        RegistryViewScope.Registry32 => Strings.View32,
        _ => Strings.ViewDefault,
    };
}
