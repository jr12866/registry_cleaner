using System.IO;
using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using RegistryCleaner.Core.Safety;
using RegistryCleaner.Gui.Resources;

namespace RegistryCleaner.Gui.Infrastructure;

/// <summary>
/// Runs an operation that needs administrator rights.
/// </summary>
/// <remarks>
/// <para>
/// The window asks for elevation only where it is needed. A scan needs no
/// administrator rights at all, so the application starts with the privileges the
/// user already has; the removal and the restore are the steps that write to
/// <c>HKLM</c>, and those are the steps that ask Windows for them.
/// </para>
/// <para>
/// The elevated step is the same executable, started again with the <c>runas</c>
/// verb. It takes no window, does the work, writes what happened to a file, and
/// exits. The window waits for it and reads the answer back, which is why the
/// user sees the result in the window they started from rather than in a second
/// one.
/// </para>
/// </remarks>
internal sealed class ElevatedRunner : IWorkerRunner
{
    /// <summary>
    /// Whether this process is already elevated.
    /// </summary>
    public bool IsElevated => ElevationGuard.IsElevated();

    /// <summary>
    /// Carries out a request, elevating if it has to.
    /// </summary>
    /// <param name="request">What to do.</param>
    /// <param name="cancellation">Stops the wait when signalled.</param>
    /// <returns>What happened.</returns>
    public async Task<WorkerEnvelope> RunAsync(WorkerRequest request, CancellationToken cancellation)
    {
        if (IsElevated)
        {
            // The process already has the rights the step needs, so there is nothing
            // to ask the user about and no reason to start a second process.
            return await Task.Run(() => WorkerRunner.Execute(request), cancellation);
        }

        TryDelete(request.ResultPath);

        var (fileName, prefix) = SelfInvocation();

        var arguments = new List<string>();

        if (prefix.Length > 0)
        {
            arguments.Add(prefix);
        }

        arguments.AddRange(WorkerProtocol.BuildArguments(request));

        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = string.Join(' ', arguments.Select(Quote)),
            Verb = "runas",
            UseShellExecute = true,
            WorkingDirectory = Environment.CurrentDirectory,
        };

        Process? process;

        try
        {
            process = Process.Start(startInfo);
        }
        catch (Win32Exception)
        {
            // The user declined the prompt, or the launch was blocked.
            return WorkerEnvelope.Failure(request.Operation.ToString(), Strings.ElevationDeclined);
        }
        catch (InvalidOperationException ex)
        {
            return WorkerEnvelope.Failure(request.Operation.ToString(), ex.Message);
        }

        if (process is null)
        {
            return WorkerEnvelope.Failure(request.Operation.ToString(), Strings.ElevationRequired);
        }

        using (process)
        {
            await process.WaitForExitAsync(cancellation);
        }

        var envelope = WorkerProtocol.Read(request.ResultPath);

        return envelope ?? WorkerEnvelope.Failure(
            request.Operation.ToString(),
            "The elevated step finished without reporting a result. Nothing was changed.");
    }

    /// <summary>
    /// Works out how to start this application again.
    /// </summary>
    /// <returns>The executable and the arguments that precede the worker's own.</returns>
    /// <remarks>
    /// <para>
    /// A published build is its own executable, so the process path is the program
    /// and nothing precedes the worker's arguments.
    /// </para>
    /// <para>
    /// A build started through <c>dotnet run</c> is the muxer, and the application
    /// is a library beside it. In that case the library has to be named on the
    /// command line, or the muxer would start with no application at all.
    /// </para>
    /// </remarks>
    private static (string FileName, string Prefix) SelfInvocation()
    {
        var processPath = Environment.ProcessPath;

        if (string.IsNullOrEmpty(processPath))
        {
            throw new InvalidOperationException("The application could not work out its own path.");
        }

        if (string.Equals(
                Path.GetFileNameWithoutExtension(processPath),
                "dotnet",
                StringComparison.OrdinalIgnoreCase))
        {
            // The assembly's own path is worked out from the directory and its
            // name rather than from Assembly.Location, because that property is
            // empty in a single-file application — and a single-file application
            // is never started by the muxer, so this is the only place the
            // question arises.
            var name = Assembly.GetEntryAssembly()?.GetName().Name;

            if (!string.IsNullOrEmpty(name))
            {
                var assembly = Path.Combine(AppContext.BaseDirectory, $"{name}.dll");

                if (File.Exists(assembly))
                {
                    return (processPath, Quote(assembly));
                }
            }
        }

        return (processPath, string.Empty);
    }

    /// <summary>
    /// Quotes one command-line argument.
    /// </summary>
    private static string Quote(string argument) =>
        argument.Contains(' ', StringComparison.Ordinal)
            ? $"\"{argument.Replace("\"", "\\\"", StringComparison.Ordinal)}\""
            : argument;

    /// <summary>
    /// Removes a file, ignoring a failure to do so.
    /// </summary>
    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A stale result file would be overwritten by the worker anyway.
        }
    }
}
