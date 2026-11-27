using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules.Catalog;

/// <summary>
/// R-016 — a stale font registration.
/// </summary>
/// <remarks>
/// <para>
/// Windows keeps a list of the fonts it knows about, and every entry maps a font's
/// display name to the file that carries the glyphs. When the program that installed
/// a font is uninstalled, the file usually goes first and the registration stays
/// behind.
/// </para>
/// <para>
/// The symptom is quiet: Windows substitutes a fallback font for a missing one, so
/// an application that asks for the font by name renders slightly wrong text
/// instead of failing. That is the kind of problem that gets misattributed for
/// months.
/// </para>
/// <para>
/// The rule refuses to touch the Windows font directory
/// (<c>docs/SAFETY.md</c> §4.3). A font whose file lives there belongs to Windows
/// itself, and a missing file there is a Windows problem, not registry residue.
/// </para>
/// </remarks>
public sealed class StaleFontRegistrationRule : IRegistryRule
{
    /// <summary>
    /// The key that holds the font registrations.
    /// </summary>
    private const string FontsPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts";

    /// <summary>
    /// The views the font registrations are read from.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The Windows NT key is shared by the WOW64 redirector: the 64-bit and the
    /// 32-bit view hold the same registrations. Reading both views therefore finds
    /// each registration twice, and the rule reports each one once.
    /// </para>
    /// </remarks>
    private static readonly RegistryViewScope[] Views =
    [
        RegistryViewScope.Registry64,
        RegistryViewScope.Registry32,
    ];

    /// <inheritdoc />
    public string Id => "R-016";

    /// <inheritdoc />
    public string Name => "Stale font registration";

    /// <inheritdoc />
    public string Description =>
        "A registered font whose font file is no longer installed.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.SystemResidue;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Moderate;

    /// <inheritdoc />
    public int ConfidenceBaseline => 80;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        // The same registration is visible through both views, so it is reported
        // once.
        var reported = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var view in Views)
        {
            var key = new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, FontsPath, null, view);

            if (!context.Reader.KeyExists(key))
            {
                continue;
            }

            foreach (var valueName in context.Reader.GetValueNames(key))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                var finding = Evaluate(key, valueName, view, reported, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one font registration.
    /// </summary>
    private Finding? Evaluate(
        RegistryLocation key,
        string valueName,
        RegistryViewScope view,
        HashSet<string> reported,
        ScanContext context)
    {
        var raw = RuleSupport.GetText(context, key, valueName);

        if (raw is null)
        {
            return null;
        }

        var file = ExecutablePath.AsPath(raw);

        if (file is null)
        {
            return null;
        }

        // The value is usually a bare file name — "arial.ttf" — and the font then
        // lives in the Windows font directory. An absolute path is taken as it
        // stands.
        var target = Path.IsPathRooted(file) ? file : Path.Combine(WindowsFontDirectory, file);

        if (!reported.Add($"{valueName}\u0000{target}"))
        {
            // The same registration, seen through the other view.
            return null;
        }

        if (IsWindowsFontFile(target))
        {
            // The Windows font directory belongs to Windows: never reported
            // (docs/SAFETY.md §4.3).
            return null;
        }

        var outcome = RuleSupport.Probe(context, target, view);

        if (outcome.Result == FileProbeResult.Exists)
        {
            return null;
        }

        if (outcome.IsUnverifiable)
        {
            // The file could not be reached: a share that is not mounted, or a drive
            // that is not present. That is a question, not a fact.
            return new Finding(
                Id,
                Id,
                key.WithValue(valueName),
                $"Font '{valueName}' could not be verified",
                "This font is still registered with Windows, but the file that carries its glyphs " +
                "could not be checked. It may be on a network share or a drive that is not currently " +
                "connected, so this is reported without confidence.",
                $"Font registration '{valueName}' points at '{target}', which could not be verified.",
                InherentRisk,
                ConfidenceScorer.UnverifiableCap,
                Category,
                valueName);
        }

        return new Finding(
            Id,
            Id,
            key.WithValue(valueName),
            $"Font '{valueName}' points at a file that is gone",
            "Windows still has this font registered, but the file that carries its glyphs is no " +
            "longer on the disk. An application that asks for the font by name is silently given a " +
            "substitute instead, which is why this shows up as slightly wrong text rather than as an " +
            "error. The registration is the residue of a program that was uninstalled.",
            $"Font registration '{valueName}' points at '{target}', which does not exist.",
            InherentRisk,
            ConfidenceBaseline,
            Category,
            valueName);
    }

    /// <summary>
    /// The Windows font directory.
    /// </summary>
    private static string WindowsFontDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Fonts");

    /// <summary>
    /// Returns whether a font file lives in the Windows font directory.
    /// </summary>
    private static bool IsWindowsFontFile(string path)
    {
        var directory = WindowsFontDirectory;

        if (directory.Length == 0)
        {
            return false;
        }

        var root = directory.EndsWith(Path.DirectorySeparatorChar)
            ? directory
            : directory + Path.DirectorySeparatorChar;

        return path.StartsWith(root, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>
/// R-017 — a stale printer registration.
/// </summary>
/// <remarks>
/// <para>
/// The print spooler keeps a registration for every printer it knows about, and a
/// separate registration for every driver those printers use. When a printer or a
/// driver is uninstalled, the registration is often left behind.
/// </para>
/// <para>
/// Two signals are independent of each other, and they are not equally strong:
/// </para>
/// <list type="bullet">
///   <item><description>
///     The <em>driver</em> is the strong signal. The printer names a driver, the
///     driver is registered as a sibling key, and that registration points at a
///     driver file. A printer whose driver file is gone cannot print at all.
///   </description></item>
///   <item><description>
///     The <em>port</em> is the weak signal. A printer whose port is no longer
///     registered may simply be waiting for the port to be re-created — a network
///     printer whose share has moved, for instance — so a missing port is reported
///     with less confidence than a missing driver.
///   </description></item>
/// </list>
/// <para>
/// This is the only rule family in the catalog that reads under
/// <c>HKLM\SYSTEM</c>. The spooler holds handles to these keys and can recreate or
/// conflict with them, which is why the tier is <c>S4</c> and typed confirmation is
/// required. The <c>Ports</c> subtree is never a target: only the printer is.
/// </para>
/// </remarks>
public sealed class StalePrinterRegistrationRule : IRegistryRule
{
    /// <summary>
    /// The key that holds the printer and driver registrations.
    /// </summary>
    private const string PrintPath = @"SYSTEM\CurrentControlSet\Control\Print";

    /// <summary>
    /// The subkeys of the print key that hold registrations of their own.
    /// </summary>
    /// <remarks>
    /// <c>Printers</c> holds one key per printer. <c>Monitors</c> holds one key
    /// per port monitor — the component that talks to the device. Both are read.
    /// </remarks>
    private static readonly string[] RegistrationRoots =
    [
        $"{PrintPath}\\Printers",
        $"{PrintPath}\\Monitors",
    ];

    /// <summary>
    /// The view the print registrations are read from.
    /// </summary>
    /// <remarks>
    /// <c>HKLM\SYSTEM</c> is not redirected by the WOW64 redirector, so the 32-bit
    /// view holds the same keys as the 64-bit one and reading both would report
    /// every printer twice.
    /// </remarks>
    private const RegistryViewScope View = RegistryViewScope.Registry64;

    /// <inheritdoc />
    public string Id => "R-017";

    /// <inheritdoc />
    public string Name => "Stale printer registration";

    /// <inheritdoc />
    public string Description =>
        "A printer or monitor registration whose driver or port is gone. This is the only rule " +
        "family in the catalog that reads under HKLM\\SYSTEM.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.SystemResidue;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.High;

    /// <inheritdoc />
    public int ConfidenceBaseline => 85;

    /// <summary>
    /// The confidence a printer whose port is gone is reported at.
    /// </summary>
    /// <remarks>
    /// The port is the weak signal: a printer whose port is not registered may be
    /// waiting for the port to come back rather than being residue.
    /// </remarks>
    private const int MissingPortConfidence = 70;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var rootPath in RegistrationRoots)
        {
            var root = new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, rootPath, null, View);

            if (!context.Reader.KeyExists(root))
            {
                continue;
            }

            var subject = rootPath.EndsWith("Monitors", StringComparison.Ordinal) ? "Monitor" : "Printer";

            foreach (var name in context.Reader.GetSubKeyNames(root))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                var key = new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, $"{rootPath}\\{name}", null, View);
                var finding = Evaluate(key, name, subject, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one printer or monitor registration.
    /// </summary>
    private Finding? Evaluate(RegistryLocation key, string name, string subject, ScanContext context)
    {
        var driverFinding = EvaluateDriver(key, name, subject, context);

        if (driverFinding is not null)
        {
            return driverFinding;
        }

        return EvaluatePort(key, name, subject, context);
    }

    /// <summary>
    /// Evaluates the driver a registration names.
    /// </summary>
    /// <returns>
    /// A finding when the driver is gone, and <see langword="null"/> when the driver
    /// is fine — or when there is nothing to say about it.
    /// </returns>
    private Finding? EvaluateDriver(RegistryLocation key, string name, string subject, ScanContext context)
    {
        var driverName = RuleSupport.GetText(context, key, "Printer Driver");

        if (driverName is null)
        {
            // A port monitor names its driver in the 'Driver' value, and the value
            // is usually a bare file name that the driver store resolves. There is
            // nothing on disk that can be probed, so there is no evidence.
            var monitorDriver = RuleSupport.GetText(context, key, "Driver");

            if (monitorDriver is null)
            {
                return null;
            }

            return ProbeDriverFile(key, name, subject, null, monitorDriver, context);
        }

        var driverKey = new RegistryLocation(
            RegistryHive.HKEY_LOCAL_MACHINE,
            $"{PrintPath}\\{driverName}\\Driver",
            null,
            View);

        if (!context.Reader.KeyExists(driverKey))
        {
            // The driver may still be registered where the spooler really keeps its
            // driver registrations — under the print environments, one key per
            // driver model version. A driver that is registered there is installed,
            // and the missing key says nothing about it.
            if (IsDriverRegistered(driverName, context))
            {
                return null;
            }

            // The driver is not registered at all. That is the same stale condition
            // as a driver file that is gone: the printer has nothing to load.
            return new Finding(
                Id,
                Id,
                key,
                $"{subject} '{name}' has no driver registration",
                $"This {subject.ToLowerInvariant()} is registered with the print spooler, but the driver " +
                "it names is not registered at all — there is no driver key for it any more. It cannot " +
                "work, and the registration is the residue of a printer driver that was uninstalled.",
                $"{subject} '{name}' names driver '{driverName}', but no driver registration exists at " +
                $"HKLM\\{PrintPath}\\{driverName}\\Driver.",
                InherentRisk,
                ConfidenceBaseline,
                Category,
                name);
        }

        var driverFile = RuleSupport.GetText(context, driverKey, "Driver");

        if (driverFile is null)
        {
            // The driver key exists but does not say which file implements the
            // driver. The registration is incomplete, which is as good as absent.
            return new Finding(
                Id,
                Id,
                key,
                $"{subject} '{name}' has no driver registration",
                $"This {subject.ToLowerInvariant()} is registered with the print spooler, but the driver " +
                "it names has a registration that names no driver file. It cannot work, and the " +
                "registration is the residue of a printer driver that was uninstalled.",
                $"{subject} '{name}' names driver '{driverName}', but the driver registration at " +
                $"HKLM\\{PrintPath}\\{driverName}\\Driver has no 'Driver' value.",
                InherentRisk,
                ConfidenceBaseline,
                Category,
                name);
        }

        return ProbeDriverFile(key, name, subject, driverName, driverFile, context);
    }

    /// <summary>
    /// Returns whether the spooler has a registration for a driver.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The spooler keeps its driver registrations under the print environments,
    /// one key per driver model version:
    /// <c>Print\Environments\&lt;platform&gt;\Drivers\Version-&lt;n&gt;\&lt;driver name&gt;</c>.
    /// That is where a driver lives on a running machine, so a driver that is
    /// registered there is installed — and its absence there is what says that a
    /// driver was uninstalled.
    /// </para>
    /// <para>
    /// This is a check that can only ever suppress a finding. A driver that is
    /// found here says nothing about whether its file is on the disk: the
    /// registration names the driver by bare file name, which the driver store
    /// resolves, and there is nothing to probe.
    /// </para>
    /// </remarks>
    private static bool IsDriverRegistered(string driverName, ScanContext context)
    {
        var environments = new RegistryLocation(
            RegistryHive.HKEY_LOCAL_MACHINE,
            $"{PrintPath}\\Environments",
            null,
            View);

        foreach (var platform in context.Reader.GetSubKeyNames(environments))
        {
            var drivers = new RegistryLocation(
                RegistryHive.HKEY_LOCAL_MACHINE,
                $"{PrintPath}\\Environments\\{platform}\\Drivers",
                null,
                View);

            var direct = new RegistryLocation(
                RegistryHive.HKEY_LOCAL_MACHINE,
                $"{PrintPath}\\Environments\\{platform}\\Drivers\\{driverName}",
                null,
                View);

            if (context.Reader.KeyExists(direct))
            {
                return true;
            }

            foreach (var version in context.Reader.GetSubKeyNames(drivers))
            {
                var registration = new RegistryLocation(
                    RegistryHive.HKEY_LOCAL_MACHINE,
                    $"{PrintPath}\\Environments\\{platform}\\Drivers\\{version}\\{driverName}",
                    null,
                    View);

                if (context.Reader.KeyExists(registration))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Probes the file that implements a driver.
    /// </summary>
    /// <param name="driverLabel">
    /// The name of the driver registration, or <see langword="null"/> when the
    /// registration names the file itself.
    /// </param>
    private Finding? ProbeDriverFile(
        RegistryLocation key,
        string name,
        string subject,
        string? driverLabel,
        string driverFile,
        ScanContext context)
    {
        var path = ExecutablePath.AsPath(driverFile);

        if (path is null)
        {
            return null;
        }

        if (!Path.IsPathRooted(path))
        {
            // A bare file name: the driver store resolves it, so there is nothing
            // on disk that can be missing.
            return null;
        }

        var outcome = RuleSupport.Probe(context, path, View);

        if (outcome.Result == FileProbeResult.Exists)
        {
            return null;
        }

        var described = driverLabel is null
            ? $"{subject} '{name}' names driver file '{path}'"
            : $"{subject} '{name}' names driver '{driverLabel}', whose driver file '{path}'";

        if (outcome.IsUnverifiable)
        {
            // The file could not be reached. That is a question, not a fact.
            return new Finding(
                Id,
                Id,
                key,
                $"{subject} '{name}' driver could not be verified",
                $"This {subject.ToLowerInvariant()} is registered with the print spooler, but the driver " +
                "file it names could not be checked. It may be on a drive that is not currently " +
                "connected, so this is reported without confidence.",
                $"{described} could not be verified.",
                InherentRisk,
                ConfidenceScorer.UnverifiableCap,
                Category,
                name);
        }

        return new Finding(
            Id,
            Id,
            key,
            $"{subject} '{name}' has no driver file",
            $"This {subject.ToLowerInvariant()} is registered with the print spooler, but the driver file " +
            "it names is no longer on the disk. It cannot work, and the registration is the residue of a " +
            "printer driver that was uninstalled.",
            $"{described} does not exist.",
            InherentRisk,
            ConfidenceBaseline,
            Category,
            name);
    }

    /// <summary>
    /// Evaluates the port a printer uses.
    /// </summary>
    private Finding? EvaluatePort(RegistryLocation key, string name, string subject, ScanContext context)
    {
        var port = RuleSupport.GetText(context, key, "Port");

        if (port is null)
        {
            return null;
        }

        if (IsBuiltInPort(port))
        {
            // The spooler provides these itself; they are never registered under
            // the Ports key.
            return null;
        }

        var ports = new RegistryLocation(
            RegistryHive.HKEY_LOCAL_MACHINE,
            $"{PrintPath}\\Ports",
            null,
            View);

        if (!context.Reader.KeyExists(ports))
        {
            // The spooler keeps no port registrations at all. The modern print
            // stack does not use this subtree, so a port key that is not there
            // says nothing about this printer: the port is registered somewhere
            // else. There is no evidence, so there is no finding.
            return null;
        }

        var portKey = new RegistryLocation(
            RegistryHive.HKEY_LOCAL_MACHINE,
            $"{PrintPath}\\Ports\\{port}",
            null,
            View);

        if (context.Reader.KeyExists(portKey))
        {
            return null;
        }

        return new Finding(
            Id,
            Id,
            key,
            $"{subject} '{name}' has no port",
            $"This {subject.ToLowerInvariant()} is registered with the print spooler, but the port it " +
            "uses is not registered either. A port can be missing for an innocent reason — a network " +
            "printer whose share has moved, for instance — so this is reported with less confidence " +
            "than a missing driver. Only the registration itself is reported: the Ports subtree is " +
            "never removed.",
            $"{subject} '{name}' uses port '{port}', which is not registered under " +
            $"HKLM\\{PrintPath}\\Ports.",
            InherentRisk,
            MissingPortConfidence,
            Category,
            name);
    }

    /// <summary>
    /// Returns whether a port is one of the forms the spooler provides itself.
    /// </summary>
    /// <remarks>
    /// These ports are created by the spooler on demand and are never registered
    /// under the Ports key: files, the parallel and serial ports, the prompt for
    /// a file name, and the <c>Ne00</c>–<c>Ne09</c> pseudo-ports.
    /// </remarks>
    private static bool IsBuiltInPort(string port)
    {
        var form = port.Trim();

        var colon = form.IndexOf(':');
        if (colon > 0)
        {
            form = form[..colon];
        }

        form = form.ToUpperInvariant();

        if (form is "FILE" or "PORTPROMPT")
        {
            return true;
        }

        if (form.Length == 4 &&
            (form.StartsWith("LPT", StringComparison.Ordinal) ||
             form.StartsWith("COM", StringComparison.Ordinal)))
        {
            return char.IsDigit(form[3]);
        }

        return form.Length == 4 &&
               form.StartsWith("NE", StringComparison.Ordinal) &&
               char.IsDigit(form[2]) &&
               char.IsDigit(form[3]);
    }
}

/// <summary>
/// R-018 — a stale ODBC data source name.
/// </summary>
/// <remarks>
/// <para>
/// A data source name is a registered connection: it says which driver to use, and
/// where the database is. When the driver is uninstalled, the data source is left
/// behind, and every application that opens the connection fails at runtime
/// rather than at launch.
/// </para>
/// <para>
/// The driver a data source names is registered under
/// <c>HKLM\SOFTWARE\ODBC\ODBCINST.INI</c>, and the registration is per view: a
/// 32-bit data source needs the 32-bit driver, because that is the only one the
/// 32-bit driver manager can load.
/// </para>
/// <para>
/// A data source whose <c>Driver</c> value names a file rather than a driver is
/// checked against that file instead. Both shapes exist on real machines, and the
/// file is the thing that is actually missing when the driver is gone.
/// </para>
/// </remarks>
public sealed class StaleOdbcDsnRule : IRegistryRule
{
    /// <summary>
    /// The key that holds the machine-wide data sources.
    /// </summary>
    private const string MachineDsnPath = @"SOFTWARE\ODBC\ODBC.INI";

    /// <summary>
    /// The key that holds the per-user data sources.
    /// </summary>
    private const string UserDsnPath = @"Software\ODBC\ODBC.INI";

    /// <summary>
    /// The key that holds the driver registrations.
    /// </summary>
    private const string DriverRoot = @"SOFTWARE\ODBC\ODBCINST.INI";

    /// <summary>
    /// The key that lists the registered drivers.
    /// </summary>
    private const string DriverListPath = $"{DriverRoot}\\ODBC Drivers";

    /// <summary>
    /// The hives and views the data sources are read from.
    /// </summary>
    /// <remarks>
    /// The machine-wide tree is redirected, so it is read in both views. The
    /// per-user tree is not redirected, so reading it once is enough — and a
    /// per-user data source does not say which view its driver belongs to, so its
    /// driver is looked for in both.
    /// </remarks>
    private static readonly (RegistryHive Hive, RegistryViewScope View, bool MachineWide)[] Targets =
    [
        (RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry64, true),
        (RegistryHive.HKEY_LOCAL_MACHINE, RegistryViewScope.Registry32, true),
        (RegistryHive.HKEY_CURRENT_USER, RegistryViewScope.Registry64, false),
    ];

    /// <inheritdoc />
    public string Id => "R-018";

    /// <inheritdoc />
    public string Name => "Stale ODBC data source name";

    /// <inheritdoc />
    public string Description =>
        "A registered ODBC data source whose driver is no longer installed.";

    /// <inheritdoc />
    public FindingCategory Category => FindingCategory.DataSource;

    /// <inheritdoc />
    public RiskTier InherentRisk => RiskTier.Moderate;

    /// <inheritdoc />
    public int ConfidenceBaseline => 85;

    /// <summary>
    /// The confidence a data source is reported at when its driver is registered
    /// but the driver's own file is gone.
    /// </summary>
    /// <remarks>
    /// The registration is there, so one supporting signal is missing, and the
    /// score is lowered rather than kept at the baseline.
    /// </remarks>
    private const int MissingDriverFileConfidence = 75;

    /// <inheritdoc />
    public IEnumerable<Finding> Scan(ScanContext context)
    {
        foreach (var (hive, view, machineWide) in Targets)
        {
            var rootPath = machineWide ? MachineDsnPath : UserDsnPath;
            var root = new RegistryLocation(hive, rootPath, null, view);

            if (!context.Reader.KeyExists(root))
            {
                continue;
            }

            foreach (var dsn in context.Reader.GetSubKeyNames(root))
            {
                context.Cancellation.ThrowIfCancellationRequested();

                var key = new RegistryLocation(hive, $"{rootPath}\\{dsn}", null, view);
                var finding = Evaluate(key, dsn, machineWide, context);

                if (finding is not null)
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Evaluates one data source.
    /// </summary>
    private Finding? Evaluate(
        RegistryLocation key,
        string dsn,
        bool machineWide,
        ScanContext context)
    {
        var driver = RuleSupport.GetText(context, key, "Driver");

        if (driver is null)
        {
            // The data source names no driver. There is nothing to check it
            // against, so there is no evidence (ADR-015).
            return null;
        }

        if (Path.IsPathRooted(driver))
        {
            return EvaluateDriverFile(key, dsn, driver, context);
        }

        var views = machineWide
            ? [key.View]
            : new[] { RegistryViewScope.Registry64, RegistryViewScope.Registry32 };

        var driverKey = FindDriverKey(driver, views, context);

        if (driverKey is not { } registered)
        {
            return new Finding(
                Id,
                Id,
                key,
                $"ODBC data source '{dsn}' has no driver",
                "This data source still names a driver that is not installed, so anything that opens " +
                "the connection fails at run time rather than at launch. It is the residue of a " +
                "database driver that was uninstalled.",
                $"ODBC data source '{dsn}' requires driver '{driver}', which is not registered under " +
                $"HKLM\\{DriverListPath}.",
                InherentRisk,
                ConfidenceBaseline,
                Category,
                dsn);
        }

        // The driver is registered, but the file that implements it may still be
        // gone. The registration is there, so one supporting signal is missing and
        // the confidence is lowered.
        var driverFile = RuleSupport.GetText(context, registered, "Driver") ??
                         RuleSupport.GetText(context, registered, "Setup");

        if (driverFile is null)
        {
            return null;
        }

        var path = ExecutablePath.AsPath(driverFile);

        if (path is null || !Path.IsPathRooted(path))
        {
            return null;
        }

        var outcome = RuleSupport.Probe(context, path, key.View);

        if (!outcome.IsMissing)
        {
            return null;
        }

        return new Finding(
            Id,
            Id,
            key,
            $"ODBC data source '{dsn}' has no driver file",
            "The driver this data source names is still registered, but the file that implements it is " +
            "not on the disk. Anything that opens the connection fails at run time. It is the residue " +
            "of a database driver that was uninstalled.",
            $"ODBC data source '{dsn}' requires driver '{driver}', whose driver file '{path}' does not " +
            "exist.",
            InherentRisk,
            MissingDriverFileConfidence,
            Category,
            dsn);
    }

    /// <summary>
    /// Evaluates a data source whose driver is named by a file.
    /// </summary>
    private Finding? EvaluateDriverFile(RegistryLocation key, string dsn, string path, ScanContext context)
    {
        var outcome = RuleSupport.Probe(context, path, key.View);

        if (outcome.Result == FileProbeResult.Exists)
        {
            return null;
        }

        if (outcome.IsUnverifiable)
        {
            return new Finding(
                Id,
                Id,
                key,
                $"ODBC data source '{dsn}' could not be verified",
                "This data source names a driver file that could not be checked. It may be on a network " +
                "share or a drive that is not currently connected, so this is reported without " +
                "confidence.",
                $"ODBC data source '{dsn}' requires driver file '{path}', which could not be verified.",
                InherentRisk,
                ConfidenceScorer.UnverifiableCap,
                Category,
                dsn);
        }

        return new Finding(
            Id,
            Id,
            key,
            $"ODBC data source '{dsn}' has no driver",
            "This data source still names a driver file that is not on the disk, so anything that opens " +
            "the connection fails at run time rather than at launch. It is the residue of a database " +
            "driver that was uninstalled.",
            $"ODBC data source '{dsn}' requires driver file '{path}', which does not exist.",
            InherentRisk,
            ConfidenceBaseline,
            Category,
            dsn);
    }

    /// <summary>
    /// Finds the registration of a driver.
    /// </summary>
    /// <remarks>
    /// The registration is a key per driver under the list of drivers. Driver
    /// managers also write the driver's own settings as a sibling key, and some
    /// only record the driver as a value of the list; all three are registrations,
    /// and a driver that is registered in any of them is installed.
    /// </remarks>
    /// <returns>The registration key, or <see langword="null"/> when the driver is not registered.</returns>
    private static RegistryLocation? FindDriverKey(
        string driver,
        IEnumerable<RegistryViewScope> views,
        ScanContext context)
    {
        foreach (var view in views)
        {
            var listed = new RegistryLocation(
                RegistryHive.HKEY_LOCAL_MACHINE,
                $"{DriverListPath}\\{driver}",
                null,
                view);

            if (context.Reader.KeyExists(listed))
            {
                return listed;
            }

            var sibling = new RegistryLocation(
                RegistryHive.HKEY_LOCAL_MACHINE,
                $"{DriverRoot}\\{driver}",
                null,
                view);

            if (context.Reader.KeyExists(sibling))
            {
                return sibling;
            }

            var list = new RegistryLocation(RegistryHive.HKEY_LOCAL_MACHINE, DriverListPath, null, view);

            if (context.Reader.GetValue(list.WithValue(driver)) is not null)
            {
                return list;
            }
        }

        return null;
    }
}
