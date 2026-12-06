using System.IO;
using System.Windows;
using System.Windows.Threading;
using RegistryCleaner.Gui.Infrastructure;
using RegistryCleaner.Gui.Services;

namespace RegistryCleaner.Gui;

/// <summary>
/// The application itself.
/// </summary>
/// <remarks>
/// <para>
/// The application starts in one of two modes. Normally it opens a window and
/// waits. But when it is started again with the <c>--worker</c> switch — which is
/// what the elevated step does — it takes no window at all: it carries out the
/// operation, writes what happened to a file, and exits.
/// </para>
/// <para>
/// Keeping both in one executable is deliberate. The elevated step runs exactly the
/// code the window would have run, so there is no second implementation of the
/// apply that could behave differently from the first.
/// </para>
/// </remarks>
public partial class App : Application
{
    /// <summary>
    /// The failures that have already been shown, so the same one is not shown twice.
    /// </summary>
    private readonly HashSet<string> _shownFailures = new(StringComparer.Ordinal);

    /// <summary>
    /// Starts the application.
    /// </summary>
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += OnUnhandledException;

        if (WorkerProtocol.TryParse(e.Args, out var request) && request is not null)
        {
            Shutdown(RunWorker(request));
            return;
        }

        ThemeManager.Apply();

        var window = new MainWindow();

        MainWindow = window;
        window.Show();
    }

    /// <summary>
    /// Carries out an elevated operation and writes down what happened.
    /// </summary>
    /// <param name="request">What to do.</param>
    /// <returns>The exit code.</returns>
    private static int RunWorker(WorkerRequest request)
    {
        WorkerEnvelope envelope;

        try
        {
            envelope = WorkerRunner.Execute(request);
        }
        catch (Exception ex)
        {
            envelope = WorkerEnvelope.Failure(request.Operation.ToString(), ex.Message);
        }

        try
        {
            WorkerProtocol.Write(envelope, request.ResultPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The result cannot be written, so the window that asked for the work
            // will report that the step finished without an answer. That is the
            // honest outcome: it does not know what happened.
            return 2;
        }

        return envelope.Succeeded ? 0 : 2;
    }

    /// <summary>
    /// Shows an unexpected failure rather than closing without a word, and writes
    /// the detail down so that it can be reported.
    /// </summary>
    /// <remarks>
    /// A single fault can arrive many times over — one row of the table going
    /// wrong once per row, for instance — and a dialog for each of them would bury
    /// the window in pop-ups. So the first of a kind is shown and the rest are
    /// only written to the log.
    /// </remarks>
    private void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        var log = WriteCrashLog(e.Exception);

        if (_shownFailures.Add(e.Exception.GetType().FullName + "|" + e.Exception.Message))
        {
            MessageBox.Show(
                $"{e.Exception.Message}{Environment.NewLine}{Environment.NewLine}{e.Exception}" +
                (log is null ? string.Empty : $"{Environment.NewLine}{Environment.NewLine}{log}"),
                "Registry Cleaner",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }

        e.Handled = true;
    }

    /// <summary>
    /// Writes an unexpected failure to the log.
    /// </summary>
    /// <param name="exception">The failure.</param>
    /// <returns>The path of the log, or null when it could not be written.</returns>
    private static string? WriteCrashLog(Exception exception)
    {
        try
        {
            var directory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "RegistryCleaner");

            Directory.CreateDirectory(directory);

            var path = Path.Combine(directory, "crash.log");

            File.AppendAllText(
                path,
                $"[{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}] {exception}{Environment.NewLine}{Environment.NewLine}");

            return path;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
