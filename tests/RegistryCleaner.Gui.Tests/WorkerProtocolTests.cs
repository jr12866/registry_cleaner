using System.IO;
using RegistryCleaner.Gui.Infrastructure;

namespace RegistryCleaner.Gui.Tests;

/// <summary>
/// The contract between the window and the elevated worker.
/// </summary>
/// <remarks>
/// The window starts the same executable again with the "runas" verb, and the two
/// processes talk through a command line and a result file. If either end reads
/// the other wrongly the tool fails in the worst possible place — halfway through
/// a removal — so the contract is pinned down here.
/// </remarks>
public sealed class WorkerProtocolTests
{
    [Fact]
    public void TryParse_ReadsAnApplyRequest()
    {
        var arguments = new[]
        {
            "--worker", "apply",
            "--input", @"C:\plan.json",
            "--result", @"C:\result.json",
        };

        Assert.True(WorkerProtocol.TryParse(arguments, out var request));

        Assert.NotNull(request);
        Assert.Equal(WorkerOperation.Apply, request!.Operation);
        Assert.Equal(@"C:\plan.json", request.InputPath);
        Assert.Equal(@"C:\result.json", request.ResultPath);
        Assert.False(request.AcceptModerate);
        Assert.False(request.AcceptHigh);
        Assert.False(request.DryRun);
    }

    [Fact]
    public void TryParse_ReadsARestoreRequest()
    {
        var arguments = new[]
        {
            "--worker", "restore",
            "--input", @"C:\backups\backup-42",
            "--result", @"C:\result.json",
        };

        Assert.True(WorkerProtocol.TryParse(arguments, out var request));

        Assert.Equal(WorkerOperation.Restore, request!.Operation);
    }

    [Fact]
    public void TryParse_ReadsTheAcknowledgments()
    {
        var arguments = new[]
        {
            "--worker", "apply",
            "--input", @"C:\plan.json",
            "--result", @"C:\result.json",
            "--accept-moderate",
            "--accept-high",
        };

        Assert.True(WorkerProtocol.TryParse(arguments, out var request));

        Assert.True(request!.AcceptModerate);
        Assert.True(request.AcceptHigh);
    }

    [Fact]
    public void TryParse_ReadsADryRun()
    {
        var arguments = new[]
        {
            "--worker", "backup",
            "--input", @"C:\plan.json",
            "--result", @"C:\result.json",
            "--dry-run",
        };

        Assert.True(WorkerProtocol.TryParse(arguments, out var request));

        Assert.True(request!.DryRun);
    }

    [Theory]
    [InlineData("--worker")]
    [InlineData("--worker", "apply")]
    [InlineData("--worker", "apply", "--input", @"C:\plan.json")]
    [InlineData("--worker", "nonsense", "--input", @"C:\plan.json", "--result", @"C:\result.json")]
    [InlineData("--input", @"C:\plan.json", "--result", @"C:\result.json")]
    public void TryParse_SaysNoWhenTheCommandLineDoesNotNameAWorker(params string[] arguments)
    {
        Assert.False(WorkerProtocol.TryParse(arguments, out var request));

        Assert.Null(request);
    }

    /// <summary>
    /// The window writes the command line and the elevated process reads it. If the
    /// two disagreed about the acknowledgments, an S4 removal would be refused in
    /// the middle of the step that is meant to perform it.
    /// </summary>
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, true, false)]
    [InlineData(false, false, true)]
    [InlineData(true, true, true)]
    public void BuildArguments_RoundTripsThroughTryParse(
        bool acceptModerate,
        bool acceptHigh,
        bool dryRun)
    {
        var request = new WorkerRequest(
            WorkerOperation.Apply,
            @"C:\plan with spaces.json",
            @"C:\result.json",
            acceptModerate,
            acceptHigh,
            dryRun);

        var arguments = WorkerProtocol.BuildArguments(request);

        Assert.True(WorkerProtocol.TryParse(arguments, out var parsed));

        Assert.NotNull(parsed);
        Assert.Equal(request.Operation, parsed!.Operation);
        Assert.Equal(request.InputPath, parsed.InputPath);
        Assert.Equal(request.ResultPath, parsed.ResultPath);
        Assert.Equal(request.AcceptModerate, parsed.AcceptModerate);
        Assert.Equal(request.AcceptHigh, parsed.AcceptHigh);
        Assert.Equal(request.DryRun, parsed.DryRun);
    }

    [Fact]
    public void BuildArguments_LeavesOutTheFlagsThatWereNotGiven()
    {
        var request = new WorkerRequest(
            WorkerOperation.Apply,
            @"C:\plan.json",
            @"C:\result.json",
            AcceptModerate: false,
            AcceptHigh: false,
            DryRun: false);

        var arguments = WorkerProtocol.BuildArguments(request);

        Assert.DoesNotContain("--accept-moderate", arguments);
        Assert.DoesNotContain("--accept-high", arguments);
        Assert.DoesNotContain("--dry-run", arguments);
    }

    [Fact]
    public void Write_AndRead_RoundTripTheResult()
    {
        var path = Path.Combine(Path.GetTempPath(), $"rc-result-{Guid.NewGuid():N}.json");

        var envelope = new WorkerEnvelope(
            true,
            "apply",
            "backup-42",
            @"C:\backups\backup-42",
            @"C:\backups\backup-42\backup.reg",
            false,
            3,
            1,
            0,
            0,
            [new WorkerItem("F-1", "R-019", @"HKCU\Software\X", "S1", "Removed", "It was gone.")],
            null);

        try
        {
            WorkerProtocol.Write(envelope, path);

            var read = WorkerProtocol.Read(path);

            Assert.NotNull(read);
            Assert.True(read!.Succeeded);
            Assert.Equal("apply", read.Operation);
            Assert.Equal("backup-42", read.BackupId);
            Assert.Equal(3, read.Removed);
            Assert.Equal(1, read.Skipped);
            Assert.Equal("F-1", Assert.Single(read.Items).Id);
            Assert.Equal("Removed", read.Items[0].Outcome);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Read_SaysNothingWhenTheResultFileIsMissing()
    {
        var path = Path.Combine(Path.GetTempPath(), $"rc-missing-{Guid.NewGuid():N}.json");

        Assert.Null(WorkerProtocol.Read(path));
    }

    [Fact]
    public void Read_SaysNothingWhenTheResultFileIsRubbish()
    {
        var path = Path.Combine(Path.GetTempPath(), $"rc-rubbish-{Guid.NewGuid():N}.json");

        File.WriteAllText(path, "this is not json");

        try
        {
            Assert.Null(WorkerProtocol.Read(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Failure_SaysWhatFailedAndWhy()
    {
        var envelope = WorkerEnvelope.Failure("apply", "Nothing was removed.");

        Assert.False(envelope.Succeeded);
        Assert.Equal("apply", envelope.Operation);
        Assert.Equal("Nothing was removed.", envelope.Error);
        Assert.Equal(0, envelope.Removed);
        Assert.Null(envelope.BackupId);
    }
}
