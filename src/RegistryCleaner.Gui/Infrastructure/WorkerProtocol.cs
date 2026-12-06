using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RegistryCleaner.Gui.Infrastructure;

/// <summary>
/// The operation an elevated worker was asked to carry out.
/// </summary>
internal enum WorkerOperation
{
    /// <summary>Remove what the plan names, after writing and verifying a backup.</summary>
    Apply,

    /// <summary>Write a verified backup of the plan's targets, removing nothing.</summary>
    Backup,

    /// <summary>Put back what a backup holds.</summary>
    Restore,
}

/// <summary>
/// What happened to one target during an elevated operation.
/// </summary>
/// <param name="Id">The finding's identifier.</param>
/// <param name="RuleId">The rule that found it.</param>
/// <param name="Target">The registry location.</param>
/// <param name="Risk">The risk tier, after the guard.</param>
/// <param name="Outcome">What happened.</param>
/// <param name="Reason">Why it happened, in plain words.</param>
internal sealed record WorkerItem(
    string Id,
    string RuleId,
    string Target,
    string Risk,
    string Outcome,
    string Reason);

/// <summary>
/// The result of an elevated operation, handed back to the window that asked for it.
/// </summary>
/// <param name="Succeeded">Whether the operation finished without an error.</param>
/// <param name="Operation">Which operation it was.</param>
/// <param name="BackupId">The identifier of the backup that was written.</param>
/// <param name="BackupDirectory">Where the backup was written.</param>
/// <param name="RegFilePath">The backup's <c>.reg</c> file.</param>
/// <param name="IsDryRun">Whether the removals were withheld.</param>
/// <param name="Removed">How many targets were removed or restored.</param>
/// <param name="Skipped">How many targets were deliberately not touched.</param>
/// <param name="Partial">How many targets were put back only in part.</param>
/// <param name="Failed">How many targets did not go.</param>
/// <param name="Items">What happened to each target.</param>
/// <param name="Error">The reason the operation failed, when it did.</param>
internal sealed record WorkerEnvelope(
    bool Succeeded,
    string Operation,
    string? BackupId,
    string? BackupDirectory,
    string? RegFilePath,
    bool IsDryRun,
    int Removed,
    int Skipped,
    int Partial,
    int Failed,
    IReadOnlyList<WorkerItem> Items,
    string? Error)
{
    /// <summary>Builds an envelope that reports a failure.</summary>
    public static WorkerEnvelope Failure(string operation, string error) =>
        new(false, operation, null, null, null, false, 0, 0, 0, 0, [], error);
}

/// <summary>
/// The request an elevated worker is started with.
/// </summary>
/// <param name="Operation">Which operation to carry out.</param>
/// <param name="InputPath">
/// The plan file for an apply or a backup; the backup directory for a restore.
/// </param>
/// <param name="ResultPath">Where the worker writes its result.</param>
/// <param name="AcceptModerate">Whether the user acknowledged the <c>S3</c> tier.</param>
/// <param name="AcceptHigh">Whether the user acknowledged the <c>S4</c> tier.</param>
/// <param name="DryRun">Whether the removals are to be withheld.</param>
internal sealed record WorkerRequest(
    WorkerOperation Operation,
    string InputPath,
    string ResultPath,
    bool AcceptModerate,
    bool AcceptHigh,
    bool DryRun);

/// <summary>
/// The command-line contract between the window and the elevated worker.
/// </summary>
/// <remarks>
/// <para>
/// The worker is the same executable, started again with the <c>runas</c> verb. It
/// takes no window, writes a JSON result to a file, and exits. The window waits for
/// it and reads the result back.
/// </para>
/// <para>
/// The result is a file rather than the exit code because the operation has more to
/// say than "it worked": which targets went, which did not, and where the backup
/// landed.
/// </para>
/// </remarks>
internal static class WorkerProtocol
{
    /// <summary>The switch that names the operation.</summary>
    public const string WorkerSwitch = "--worker";

    /// <summary>The switch that names the plan file or the backup directory.</summary>
    public const string InputSwitch = "--input";

    /// <summary>The switch that names the file the result is written to.</summary>
    public const string ResultSwitch = "--result";

    /// <summary>The switch that records the <c>S3</c> acknowledgment.</summary>
    public const string AcceptModerateSwitch = "--accept-moderate";

    /// <summary>The switch that records the <c>S4</c> acknowledgment.</summary>
    public const string AcceptHighSwitch = "--accept-high";

    /// <summary>The switch that asks for a dry run.</summary>
    public const string DryRunSwitch = "--dry-run";

    private static readonly JsonSerializerOptions WriteOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private static readonly JsonSerializerOptions ReadOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    /// <summary>
    /// Reads a request out of a command line.
    /// </summary>
    /// <param name="arguments">The command-line arguments.</param>
    /// <param name="request">The request, when the command line names one.</param>
    /// <returns>Whether the command line asks for a worker.</returns>
    public static bool TryParse(string[] arguments, out WorkerRequest? request)
    {
        request = null;

        var operation = (WorkerOperation?)null;
        string? input = null;
        string? result = null;
        var acceptModerate = false;
        var acceptHigh = false;
        var dryRun = false;

        for (var i = 0; i < arguments.Length; i++)
        {
            switch (arguments[i])
            {
                case WorkerSwitch when i + 1 < arguments.Length:
                    operation = ParseOperation(arguments[++i]);
                    break;

                case InputSwitch when i + 1 < arguments.Length:
                    input = arguments[++i];
                    break;

                case ResultSwitch when i + 1 < arguments.Length:
                    result = arguments[++i];
                    break;

                case AcceptModerateSwitch:
                    acceptModerate = true;
                    break;

                case AcceptHighSwitch:
                    acceptHigh = true;
                    break;

                case DryRunSwitch:
                    dryRun = true;
                    break;
            }
        }

        if (operation is null || string.IsNullOrWhiteSpace(input) || string.IsNullOrWhiteSpace(result))
        {
            return false;
        }

        request = new WorkerRequest(operation.Value, input, result, acceptModerate, acceptHigh, dryRun);
        return true;
    }

    /// <summary>
    /// Builds the command line for a worker.
    /// </summary>
    public static string[] BuildArguments(WorkerRequest request)
    {
        var arguments = new List<string>
        {
            WorkerSwitch,
            request.Operation.ToString().ToLowerInvariant(),
            InputSwitch,
            request.InputPath,
            ResultSwitch,
            request.ResultPath,
        };

        if (request.AcceptModerate)
        {
            arguments.Add(AcceptModerateSwitch);
        }

        if (request.AcceptHigh)
        {
            arguments.Add(AcceptHighSwitch);
        }

        if (request.DryRun)
        {
            arguments.Add(DryRunSwitch);
        }

        return [.. arguments];
    }

    /// <summary>
    /// Writes a result to a file.
    /// </summary>
    public static void Write(WorkerEnvelope envelope, string path)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));

        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        File.WriteAllText(path, JsonSerializer.Serialize(envelope, WriteOptions));
    }

    /// <summary>
    /// Reads a result back from a file.
    /// </summary>
    /// <returns>The result, or null when the file is not readable.</returns>
    public static WorkerEnvelope? Read(string path)
    {
        try
        {
            return JsonSerializer.Deserialize<WorkerEnvelope>(File.ReadAllText(path), ReadOptions);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Parses an operation name.
    /// </summary>
    private static WorkerOperation? ParseOperation(string text) =>
        text.Trim().ToLowerInvariant() switch
        {
            "apply" => WorkerOperation.Apply,
            "backup" => WorkerOperation.Backup,
            "restore" => WorkerOperation.Restore,
            _ => null,
        };
}
