using RegistryCleaner.Core.Findings;
using RegistryCleaner.Gui.Infrastructure;

namespace RegistryCleaner.Gui.Services;

/// <summary>
/// What the confirmation dialog needs to say.
/// </summary>
/// <param name="Count">How many items are selected.</param>
/// <param name="HighestTier">The highest tier in the selection.</param>
/// <param name="BackupLocation">Where the backup will be written.</param>
internal sealed record RemovalRequest(int Count, RiskTier HighestTier, string BackupLocation);

/// <summary>
/// What the user said in the confirmation dialog.
/// </summary>
/// <param name="Confirmed">Whether the removal was confirmed at all.</param>
/// <param name="AcceptModerate">Whether the <c>S3</c> acknowledgment was given.</param>
/// <param name="AcceptHigh">Whether the <c>S4</c> acknowledgment was given.</param>
internal sealed record ConfirmationOutcome(bool Confirmed, bool AcceptModerate, bool AcceptHigh);

/// <summary>
/// The windows the view model needs to open.
/// </summary>
/// <remarks>
/// The view model does not create windows. It asks for them through this seam, so
/// that the decisions it makes — what was selected, what was authorized — can be
/// tested without a screen, and so that the rule that maps a tier onto a
/// confirmation lives in one place rather than being spread across a window and a
/// view model.
/// </remarks>
internal interface IDialogService
{
    /// <summary>
    /// Asks the user to confirm a removal.
    /// </summary>
    /// <param name="request">What to tell the user.</param>
    /// <returns>What the user said.</returns>
    ConfirmationOutcome ConfirmRemoval(RemovalRequest request);

    /// <summary>
    /// Shows what an apply or a restore did.
    /// </summary>
    /// <param name="envelope">What happened.</param>
    /// <param name="undoCommand">The command that undoes it, when there is one.</param>
    void ShowResult(WorkerEnvelope envelope, string? undoCommand);

    /// <summary>
    /// Shows the backups on this machine and offers to restore one.
    /// </summary>
    void ShowBackupHistory();

    /// <summary>
    /// Shows the rule catalog.
    /// </summary>
    void ShowRuleCatalog();

    /// <summary>
    /// Asks where to write the report.
    /// </summary>
    /// <returns>The path, or null when the user cancelled.</returns>
    string? AskForReportPath();

    /// <summary>
    /// Shows a message the user needs to see.
    /// </summary>
    /// <param name="message">The message.</param>
    /// <param name="detail">The technical detail behind it, if there is any.</param>
    void ShowMessage(string message, string? detail);
}
