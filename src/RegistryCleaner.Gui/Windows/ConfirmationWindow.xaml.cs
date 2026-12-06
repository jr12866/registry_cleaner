using System.Windows;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Gui.Resources;
using RegistryCleaner.Gui.Services;

namespace RegistryCleaner.Gui.Windows;

/// <summary>
/// Asks the user to confirm a removal, and asks for more when the selection
/// deserves it.
/// </summary>
/// <remarks>
/// <para>
/// The question escalates with the highest tier in the selection
/// (<c>docs/SAFETY.md</c> §5). A low-risk selection is a yes-or-no question. A
/// selection that may affect an application that is still installed needs an
/// acknowledgment. A selection that may affect the system's own behaviour needs
/// the word typed out.
/// </para>
/// <para>
/// The dialog also says where the backup will be written, because a removal that
/// cannot be undone is a different thing from one that can.
/// </para>
/// </remarks>
public partial class ConfirmationWindow : Window
{
    /// <summary>The word the user has to type for a high-risk removal.</summary>
    private const string HighRiskAnswer = "REMOVE";

    /// <summary>
    /// Creates the dialog.
    /// </summary>
    /// <param name="request">What to tell the user.</param>
    internal ConfirmationWindow(RemovalRequest request)
    {
        InitializeComponent();

        Request = request;

        CountText.Text = string.Format(Strings.ConfirmCount, request.Count);
        RiskText.Text = string.Format(Strings.ConfirmHighestTier, TierName(request.HighestTier));

        BackupText.Text = string.Format(Strings.ConfirmBackupLocation, request.BackupLocation);
        UndoText.Text = string.Format(Strings.ConfirmUndoCommand, Strings.UndoCommandPlaceholder);

        var requiresModerate = request.HighestTier >= RiskTier.Moderate;
        var requiresHigh = request.HighestTier >= RiskTier.High;

        if (requiresModerate)
        {
            ModerateCheck.Visibility = Visibility.Visible;
            RiskText.Text += "  " + Strings.ConfirmModerateWarning;
        }

        if (requiresHigh)
        {
            HighPanel.Visibility = Visibility.Visible;
            RiskText.Text += "  " + Strings.ConfirmHighWarning;
        }

        if (!requiresModerate)
        {
            RiskText.Text += "  " + Strings.ConfirmAllLowRisk;
        }

        UpdateRemoveButton();

        Loaded += (_, _) => RemoveButton.Focus();
    }

    /// <summary>What the dialog was asked about.</summary>
    internal RemovalRequest Request { get; }

    /// <summary>What the user said.</summary>
    internal ConfirmationOutcome Outcome { get; private set; } = new(false, false, false);

    /// <summary>
    /// Keeps the remove button disabled until the acknowledgments that are needed
    /// have been given.
    /// </summary>
    private void UpdateRemoveButton()
    {
        var moderateGiven = ModerateCheck.Visibility != Visibility.Visible || ModerateCheck.IsChecked == true;
        var highGiven = HighPanel.Visibility != Visibility.Visible ||
                        string.Equals(HighText.Text.Trim(), HighRiskAnswer, StringComparison.Ordinal);

        RemoveButton.IsEnabled = moderateGiven && highGiven;
    }

    /// <summary>
    /// The name of a tier, as the dialog shows it.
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
    /// Keeps the remove button in step with the acknowledgment.
    /// </summary>
    private void ModerateCheck_Changed(object sender, RoutedEventArgs e) => UpdateRemoveButton();

    /// <summary>
    /// Keeps the remove button in step with the typed word.
    /// </summary>
    private void HighText_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e) =>
        UpdateRemoveButton();

    /// <summary>
    /// Confirms the removal.
    /// </summary>
    private void RemoveButton_Click(object sender, RoutedEventArgs e)
    {
        var high = HighPanel.Visibility == Visibility.Visible &&
                   string.Equals(HighText.Text.Trim(), HighRiskAnswer, StringComparison.Ordinal);

        Outcome = new ConfirmationOutcome(
            Confirmed: true,
            AcceptModerate: ModerateCheck.Visibility != Visibility.Visible || ModerateCheck.IsChecked == true,
            AcceptHigh: high);

        DialogResult = true;
    }

    /// <summary>
    /// Cancels the removal.
    /// </summary>
    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        Outcome = new ConfirmationOutcome(false, false, false);
        DialogResult = false;
    }
}
