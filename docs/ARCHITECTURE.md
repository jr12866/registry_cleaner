# Architecture

## 1. Solution layout

```
C:\git\registry_cleaner\
├── RegistryCleaner.slnx             # XML solution format (the .NET 11 SDK default)
├── global.json                      # pinned SDK — required for reproducible builds
├── Directory.Build.props            # shared TFM, nullable, analyzers, version stamping
├── Directory.Packages.props         # central package management
├── .github\workflows\ci.yml         # build, test, single-file publish, reproducibility check
├── README.md
├── docs\
│   ├── PLAN.md
│   ├── DECISIONS.md
│   ├── HOW-IT-WORKS.md
│   ├── ARCHITECTURE.md
│   ├── SAFETY.md
│   ├── RULES.md
│   ├── UI.md
│   └── SIGNING.md
├── src\
│   ├── RegistryCleaner.Core\        # net11.0-windows, library — no UI, no direct registry writes
│   │   ├── Registry\
│   │   │   ├── IRegistryReader.cs
│   │   │   ├── WindowsRegistryReader.cs        # M1
│   │   │   ├── IRegistryTreeWalker.cs          # M1 — one-pass subtree walk
│   │   │   ├── PhysicalFileSystemProbe.cs      # M1
│   │   │   ├── ExecutablePath.cs               # M1 — path out of a command line
│   │   │   ├── ViewEnvironment.cs              # M1 — expansion per registry view
│   │   │   ├── RegistryLocation.cs
│   │   │   ├── RegistryValue.cs
│   │   │   ├── RegistryValueKind.cs
│   │   │   ├── RegistryHive.cs
│   │   │   ├── RegistryViewScope.cs
│   │   │   └── IFileSystemProbe.cs
│   │   ├── Analysis\
│   │   │   ├── ReferenceIndex.cs
│   │   │   ├── ReferenceIndexBuilder.cs
│   │   │   ├── InstallerProductCode.cs         # M1 — squished product codes
│   │   │   ├── ConfidenceScorer.cs
│   │   │   ├── RiskTierer.cs
│   │   │   ├── FindingFilters.cs               # M4 — the filters the CLI and the GUI share
│   │   │   └── ScanResult.cs                   # M1
│   │   ├── Findings\
│   │   │   ├── Finding.cs
│   │   │   ├── RiskTier.cs
│   │   │   ├── FindingKind.cs
│   │   │   ├── FindingCategory.cs
│   │   │   └── FindingLabels.cs                # M4 — the tier and category labels
│   │   ├── Logging\
│   │   │   ├── IScanLogger.cs                  # M1
│   │   │   └── IScanProgress.cs                # M4 — scan progress for the GUI
│   │   ├── Rules\
│   │   │   ├── IRegistryRule.cs
│   │   │   ├── ScanContext.cs
│   │   │   ├── RuleCatalog.cs
│   │   │   ├── RuleSupport.cs                  # M1 — shared rule helpers
│   │   │   ├── ComClassInspector.cs            # M1 — is a class still there
│   │   │   ├── ComServerResolver.cs            # M1 — which file implements a class
│   │   │   ├── StartupEntries.cs               # M2 — where the startup entries live
│   │   │   ├── InstallerProducts.cs            # M2 — where the installer products live
│   │   │   └── Catalog\
│   │   │       ├── UninstallRules.cs          # R-001 .. R-003
│   │   │       ├── AppPathRules.cs            # R-004
│   │   │       ├── ComRules.cs                # R-005
│   │   │       ├── ProgIdRules.cs             # R-006
│   │   │       ├── TypeLibRules.cs            # R-007
│   │   │       ├── AppIdRules.cs              # R-008
│   │   │       ├── ShellExtensionRules.cs     # R-009 .. R-011
│   │   │       ├── StartupRules.cs            # R-012
│   │   │       ├── StartupApprovedRules.cs    # R-013
│   │   │       ├── InstallerRules.cs          # R-014, R-015
│   │   │       ├── SystemResidueRules.cs      # R-016 .. R-018
│   │   │       ├── ShellHistoryRules.cs       # R-019
│   │   │       ├── PolicyStartupRules.cs      # R-020
│   │   │       └── ClutterRules.cs            # R-021 .. R-023
│   │   ├── Scanning\
│   │   │   └── RegistryScanner.cs              # M1 — runs the catalog
│   │   ├── Safety\
│   │   │   ├── ProtectedPathGuard.cs
│   │   │   ├── ProtectedPath.cs
│   │   │   ├── ProtectedPaths.cs
│   │   │   ├── GuardResult.cs
│   │   │   ├── ElevationGuard.cs
│   │   │   ├── SystemStateGuard.cs            # M3 — the SAFETY §7 conditions
│   │   │   ├── ConfirmationPolicy.cs          # M3 — (planned; the rules live in ApplyPolicy today)
│   │   │   └── PathNormalization\
│   │   │       ├── RegistryPathNormalizer.cs
│   │   │       ├── IPathAliasResolver.cs
│   │   │       └── Win32PathAliasResolver.cs
│   │   ├── Remediation\
│   │   │   ├── PlanDocument.cs                # M2 — the immutable plan and its state capture
│   │   │   ├── PlanWriter.cs                  # M2 — plan file I/O
│   │   │   ├── PlanReader.cs                  # M3 — reads a plan back
│   │   │   ├── IRegistryWriter.cs
│   │   │   ├── RegistryWriter.cs
│   │   │   ├── IBackupWriter.cs               # M3 — the seam the apply engine depends on
│   │   │   ├── BackupWriter.cs                # M3 — captures the targets and writes the backup
│   │   │   ├── BackupManifest.cs              # M3 — what the backup holds
│   │   │   ├── BackupManifestSerializer.cs    # M3 — manifest file I/O
│   │   │   ├── BackupVerifier.cs              # M3 — the SAFETY §6.2 checks
│   │   │   ├── RegFileContent.cs              # M3 — the .reg file's shape
│   │   │   ├── RegFileExporter.cs             # M3 — writes the .reg file
│   │   │   ├── RegFileReader.cs               # M3 — reads it back, independently
│   │   │   ├── RestoreService.cs                # M3 — puts back what a backup holds
│   │   │   └── ApplyEngine.cs                 # M3 — removes what a plan names
│   │   ├── Reporting\
│   │   │   ├── JsonReportWriter.cs
│   │   │   └── HtmlReportWriter.cs            # M2 — the self-contained HTML report
│   │   ├── Journaling\
│   │   │   ├── IAuditJournal.cs                # M3 — the seam the apply engine depends on
│   │   │   ├── AuditJournal.cs                # M3 — the append-only JSONL journal
│   │   │   └── JournalEntry.cs                # M3 — one recorded action
│   │   ├── Registry\
│   │   │   ├── RegistryValueHash.cs           # M3 — one canonical hash for a value
│   │   │   └── RegistryStores.cs              # M3 — which physical keys a logical key occupies
│   │   └── Configuration\
│   │       ├── CleanerOptions.cs
│   │       └── RegistryCleanerPaths.cs        # M3 — where the tool keeps its files
│   ├── RegistryCleaner.Cli\         # net11.0-windows, exe — System.CommandLine
│   │   ├── Program.cs
│   │   ├── Commands\{Scan,Plan,Apply,Restore,Verify,Rules,Export}.cs
│   │   ├── Commands\{Backup,Backups}.cs      # M3 — the backup commands
│   │   ├── Commands\ActionJournal.cs          # M3 — the journal a command writes to
│   │   ├── Commands\RuleSelection.cs          # M2 — the rules a command runs
│   │   └── Formatting\{ConsoleTable,ColorOutput}.cs
│   └── RegistryCleaner.Gui\         # net11.0-windows, WinExe, UseWPF
│       ├── App.xaml / App.xaml.cs
│       ├── app.manifest               # asInvoker — the elevated steps elevate themselves
│       ├── MainWindow.xaml / MainWindow.xaml.cs
│       ├── ViewModels\
│       │   └── MainViewModel.cs        # every decision the window makes
│       ├── Models\
│       │   ├── FindingRow.cs           # one finding, as the table shows it
│       │   ├── FilterNode.cs           # one node of the filter tree
│       │   └── RowCollection.cs
│       ├── Services\
│       │   ├── IDialogService.cs       # the seam for the windows
│       │   ├── WpfDialogService.cs
│       │   ├── IScanService.cs         # the seam for the scan
│       │   ├── ScanService.cs
│       │   ├── IPlanService.cs         # the seam for the plan hand-off
│       │   ├── PlanService.cs
│       │   ├── PlanFileService.cs
│       │   ├── BackupHistoryService.cs
│       │   ├── RegeditLauncher.cs
│       │   ├── ThemeManager.cs
│       │   └── GuiAuditJournal.cs
│       ├── Infrastructure\
│       │   ├── IWorkerRunner.cs        # the seam for the elevated step
│       │   ├── ElevatedRunner.cs       # starts the same exe again with "runas"
│       │   ├── WorkerProtocol.cs       # the command line and the result file
│       │   └── WorkerRunner.cs         # what the elevated process runs
│       ├── Windows\
│       │   ├── ConfirmationWindow.xaml
│       │   ├── ResultWindow.xaml
│       │   ├── BackupHistoryWindow.xaml
│       │   └── RuleCatalogWindow.xaml
│       ├── Converters\Converters.cs
│       └── Resources\
│           ├── Strings.resx / Strings.cs   # every string in the interface
│           ├── Theme.xaml
│           └── Themes\{Light,Dark}.xaml
└── tests\
    ├── RegistryCleaner.TestHarness\  # in-memory registry + fixture loader
    │   ├── FakeRegistryReader.cs
    │   ├── FakeFileSystemProbe.cs
    │   └── Fixtures\
    ├── RegistryCleaner.Core.Tests\    # xUnit
    └── RegistryCleaner.Gui.Tests\     # xUnit — the view model, without a screen
        ├── Fakes\
        │   ├── FakeDialogService.cs
        │   ├── FakeScanService.cs
        │   ├── FakeWorkerRunner.cs
        │   ├── FakePlanService.cs
        │   └── TestFindings.cs
        ├── MainViewModelScanTests.cs
        ├── MainViewModelDialogTests.cs
        ├── MainViewModelElevationTests.cs
        ├── WorkerProtocolTests.cs
        └── WorkerRunnerTests.cs
```

`Core` has **no reference to WPF or the CLI**, and contains **all** rule logic, scoring, safety
enforcement, and remediation. Both front-ends are thin.

### The seams the GUI is tested through

The view model reaches everything outside itself through four interfaces, and each one
exists so that the decision can be tested without the thing it decides about:

| Seam | What it stands for | Why it is an interface |
|---|---|---|
| `IDialogService` | The windows | The view model decides *what* to ask; the service decides *how* to ask it. |
| `IScanService` | The registry scan | The real scan takes half a minute and reads the whole registry. |
| `IPlanService` | Writing the plan file | Writing a plan reads the registry to record what each target looked like. |
| `IWorkerRunner` | The elevated step | The real one starts a second process and puts a UAC prompt on the screen. |

## 2. Core types

### RegistryLocation

```csharp
public enum RegistryHive { HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, HKEY_CLASSES_ROOT,
                            HKEY_USERS, HKEY_CURRENT_CONFIG }

public enum RegistryViewScope { Default, Registry64, Registry32 }

public readonly record struct RegistryLocation(
    RegistryHive Hive,
    string KeyPath,
    string? ValueName,          // null = the key itself
    RegistryViewScope View)
{
    // Kind is derived, never stored: a location with a value name targets that value,
    // a location without one targets the key. Storing both would allow the two to
    // disagree.
    public bool IsValueTarget => ValueName is not null;

    public string DisplayPath => $"{Hive}\\{KeyPath}" +
        (ValueName is null ? "" : $" :: {ValueName}") +
        (View == RegistryViewScope.Default ? "" : $" [{View}]");
}
```

`ValueName` being `null` means the target is the *key*; a non-null name means the target is that
*value* inside the key. This distinction matters for deletion: deleting a value must not delete
the key, and vice versa.

### Finding and RiskTier

```csharp
public enum RiskTier { Safe = 1, Low = 2, Moderate = 3, High = 4, Critical = 5 }

public enum FindingKind { Key, Value }

public sealed record Finding(
    string Id, string RuleId, RegistryLocation Location,
    string Summary, string Explanation, string Evidence,
    RiskTier Risk, int Confidence, FindingCategory Category,
    string? SoftwareName = null, long EstimatedBytes = 0)
{
    // Whether the target is a key or a value follows from the location.
    public FindingKind Kind => Location.IsValueTarget ? FindingKind.Value : FindingKind.Key;

    // Defaults to selectable, and is cleared by the guard for protected paths.
    public bool Selectable { get; init; } = Risk is not RiskTier.Critical;

    public string SoftwareNameOrLocation => SoftwareName ?? Location.DisplayPath;
}
```

`Finding` is immutable. Nothing downstream mutates a finding; corrections are new findings.

### IRegistryReader

```csharp
public interface IRegistryReader
{
    bool KeyExists(RegistryLocation location);
    IReadOnlyList<string> GetSubKeyNames(RegistryLocation key);
    IReadOnlyList<string> GetValueNames(RegistryLocation key);
    RegistryValue? GetValue(RegistryLocation location);
    IReadOnlyList<RegistryLocation> EnumerateSubKeys(RegistryLocation root);
}

public readonly record struct RegistryValue(string Name, RegistryValueKind Kind, object Data,
                                            long ByteSize);
```

`EnumerateSubKeys` is **recursive** — it returns every descendant of the root, not just the
immediate children. The reference index builder needs the whole subtree in one pass; rules that
only need direct children use `GetSubKeyNames`.

`RegistryValueKind` maps 1:1 onto the native `REG_*` types, including `REG_EXPAND_SZ` and
`REG_MULTI_SZ` so the backup writer can restore them exactly.

### IRegistryRule

```csharp
public interface IRegistryRule
{
    string Id { get; }                 // "R-001"
    string Name { get; }               // "Stale uninstall record (64-bit)"
    string Description { get; }        // shown in the rule reference and in the finding detail
    FindingCategory Category { get; }
    RiskTier InherentRisk { get; }     // baseline; may be adjusted per finding
    IEnumerable<Finding> Scan(ScanContext context);
}
```

`ScanContext` provides:

```csharp
public sealed class ScanContext
{
    public IRegistryReader Reader { get; }
    public ReferenceIndex References { get; }
    public IFileSystemProbe FileSystem { get; }
    public IClock Clock { get; }
    public ILogger Logger { get; }
    public CancellationToken Cancellation { get; }
}
```

`IFileSystemProbe` is an interface precisely so rules are unit-testable without touching the disk:

```csharp
public interface IFileSystemProbe
{
    FileProbeResult Probe(string path);   // Exists | Missing | Unverifiable
    bool TryResolveEnvironment(string rawPath, out string expanded);
}

public enum FileProbeResult { Exists, Missing, Unverifiable }
```

`Unverifiable` (disconnected network share, access denied, malformed path) is a first-class
outcome. A rule that receives `Unverifiable` must lower confidence and must not assert the file is
missing — this is the mechanism that prevents the classic network-drive false positive.

## 3. Scan pipeline

```
 ┌──────────────────────────────────────────────────────────────────┐
 │ 1. RegistrySnapshot                                             │
 │    WindowsRegistryReader with a per-key-path cache              │
 │    Reads: HKLM, HKCU, HKCR (merged), both 64-bit and 32-bit    │
 └───────────────────────────────┬──────────────────────────────────┘
                                 ▼
 ┌──────────────────────────────────────────────────────────────────┐
 │ 2. ReferenceIndex                                               │
 │    Walks both class stores — HKLM\SOFTWARE\Classes and           │
 │    HKCU\Software\Classes, in the 64-bit and the 32-bit view      │
 │    Records every GUID reference and its referencing location     │
 │    (extension → ProgID → CLSID → server, TypeLib, AppID, …)      │
 └───────────────────────────────┬──────────────────────────────────┘
                                 ▼
 ┌──────────────────────────────────────────────────────────────────┐
 │ 3. Rule execution (parallel, read-only, shared cache)           │
 │    Each rule yields raw findings with evidence                   │
 └───────────────────────────────┬──────────────────────────────────┘
                                 ▼
 ┌──────────────────────────────────────────────────────────────────┐
 │ 4. Scoring                                                      │
 │    RiskTierer:   context-aware tier adjustment (path-based)     │
 │    ConfidenceScorer: evidence quality → 0..100                   │
 │    ProtectedPathGuard: downgrades anything intersecting deny-list │
 └───────────────────────────────┬──────────────────────────────────┘
                                 ▼
 ┌──────────────────────────────────────────────────────────────────┐
 │ 5. ScanResult { Findings, ScanStartedAt, RuleVersions, Stats }  │
 └──────────────────────────────────────────────────────────────────┘
```

### Parallelism

Rules run in parallel over a shared, thread-safe, read-only cache. The cache is keyed by
`(hive, keyPath, view)`. Because rules only read, there is no locking on the registry itself, and
the scan is CPU-bound on enumeration and file probing rather than on registry I/O.

A scan is **point-in-time per hive**, not globally atomic. The scan timestamp is recorded, and
`apply` re-verifies each target (ADR-014), so a mid-scan change is caught rather than acted upon.

### Performance budget

Measured on the reference machine (Windows 11, a class store with 8,801 machine-wide
class registrations and 6,654 in the 32-bit store):

| Phase | Budget | Measured | Notes |
|-------|--------|----------|-------|
| Reference index | ≤ 12 s | **25.0 s** | Dominant cost — a full walk of both class stores |
| Rule execution | ≤ 20 s | **3.6 s** | The rules are cheap; the file probes are cached by path |
| Scoring | < 1 s | < 0.1 s | In-memory |
| **Total** | **≤ 40 s** | **28.6 s** | `rc scan` on the reference machine, 13 rules |

The reference index is over its budget, and it was left there deliberately. The index
is what makes an "orphan" claim provable, so it is walked in full; the alternatives
are a lazy index, which costs a second pass, and a shallower walk, which risks missing
a reference and reporting a live registration as an orphan. The total is still well
inside the 40 s the product promises.

Three things dominate the index build, and all were found by measurement rather than
by guessing:

- **Opening every key by its full path.** The reader opens each key relative to its
  parent — one registry operation instead of one per path segment — through
  `IRegistryTreeWalker`, and keeps what it read so the rules do not read it again.
  This halved the index build time, from 37.2 s to 20.4 s.
- **The merged `HKCR` view.** `HKEY_CLASSES_ROOT` is not a real key: it is the union
  of `HKLM\SOFTWARE\Classes` and `HKCU\Software\Classes`, with the per-user store
  winning for values that exist in both. The reader merges the two deliberately rather
  than going through `Registry.ClassesRoot`, whose view handling does not do what the
  32-bit store needs.
- **Both class stores.** The 32-bit class store holds 6,654 class registrations of its
  own, and a reference in it says nothing about the 64-bit store — and the other way
  round. An index that read only the 64-bit store made every orphan claim about the
  32-bit store unsound. Walking both costs about 5 s.

If the full index proves too slow on large machines, the fallback is a **lazy reference index**:
build the index only for GUIDs that candidate rules actually produce, on demand, then cache. This
trades a second pass for a much smaller first pass.

## 4. Apply pipeline

```
 plan.json (or ad-hoc selectors)
        │
        ▼
 ┌────────────────────────────────────────────┐
 │ ElevationGuard — refuse if not elevated   │
 │ SystemStateGuard — safe mode? pending     │
 │   reboot? update in progress? → refuse    │
 └────────────────────┬───────────────────────┘
                      ▼
 ┌────────────────────────────────────────────┐
 │ Pre-flight: re-read each target, compare  │
 │   to the expected state in the plan       │
 │   → mismatch ⇒ skip + report, never delete│
 └────────────────────┬───────────────────────┘
                      ▼
 ┌────────────────────────────────────────────┐
 │ BackupWriter                               │
 │   backup.reg  (regedit-compatible)        │
 │   manifest.json (targets, types, evidence) │
 │   sha256 recorded                          │
 └────────────────────┬───────────────────────┘
                      ▼
 ┌────────────────────────────────────────────┐
 │ VERIFY the backup — read it back, compare │
 │   target count and byte hashes             │
 │   failure ⇒ ABORT, zero removals          │
 └────────────────────┬───────────────────────┘
                      ▼
 ┌────────────────────────────────────────────┐
 │ ApplyEngine — one target at a time        │
 │   ProtectedPathGuard check (again)        │
 │   journal entry written BEFORE and AFTER  │
 │   item failure ⇒ record, continue         │
 └────────────────────┬───────────────────────┘
                      ▼
 ┌────────────────────────────────────────────┐
 │ Summary: removed / skipped / failed       │
 │ Undo hint: restore command with backup id │
 └────────────────────────────────────────────┘
```

`ProtectedPathGuard` is invoked a second time at apply time, even though findings were already
filtered at scan time. This is belt-and-braces: the guard is the last thing between a rule bug and
a broken machine.

## 5. CLI surface

Full reference in `UI.md`. Summary of commands and their safety defaults:

| Command | Writes registry? | Default behavior |
|---------|------------------|------------------|
| `scan` | No | Read-only; prints findings |
| `plan` | No | Writes `plan.json` only |
| `apply --plan <file>` | **Yes** | Requires elevation + confirmation |
| `apply --severity <tier>` | **Yes** | Requires elevation + confirmation |
| `restore <backupId>` | **Yes** | Requires elevation + confirmation |
| `verify` | No | Integrity check of backups and journals |
| `rules` | No | Lists the rule catalog |
| `export` | No | Writes an HTML/JSON report |

Exit codes:

| Code | Meaning |
|------|---------|
| 0 | Success, nothing to do |
| 1 | Scan completed, findings exist |
| 2 | Error |
| 3 | Elevation required |
| 4 | Nothing selected / empty plan / no such backup |
| 5 | System state prevents apply (safe mode, pending reboot, update in progress) |
| 6 | Apply or restore partially completed — see journal |

## 6. GUI architecture

MVVM with `CommunityToolkit.Mvvm` (source generators, no runtime reflection cost).

```
MainWindow
 ├── ViewModel: MainViewModel
 │     ├── ObservableCollection<FindingNode> FilteredFindings
 │     ├── ScanCommand / RescanCommand / CleanCommand / ExportCommand / RestoreCommand
 │     └── SelectionSummary
 ├── Left pane:  Severity → Category → Rule tree with counts
 ├── Center:      DataGrid of findings (sortable, filterable, searchable)
 ├── Right pane:  FindingDetailViewModel (explanation, evidence, impact, restore note)
 └── Bottom bar:  counts per tier, selected count, buttons
```

The GUI **never** runs a rule. It consumes `ScanResult` from the Core and calls `ApplyEngine` with
a plan it constructs from the user's selection. Both front-ends therefore have identical cleanup
behavior — the GUI is a different view, not a different implementation.

## 7. Testing strategy

| Layer | Tool | What it covers |
|-------|------|----------------|
| Rule unit tests | xUnit + `FakeRegistryReader` | Each rule: a "must find" fixture and a "must not find" fixture |
| Path resolution | xUnit + `FakeFileSystemProbe` | Env-var expansion, quotes, arguments, network paths → `Unverifiable` |
| Reference index | xUnit | GUID chains; shared-COM false-positive regression fixture |
| Scoring | xUnit | Tier boundaries, confidence clamping, protected-path downgrade |
| Guard | xUnit | Adversarial bypass attempts: case variants, trailing `\` and `/`, 8.3 paths, `..` segments |
| Backup/restore | xUnit round-trip | Synthetic tree → backup → mutate → restore → deep-equal. The round trip runs against the **live** registry: the fake registry has no delete, so the middle of the trip — the part where the key is gone and has to come back — can only be proved there |
| Apply engine | xUnit | TOCTOU skip behavior, partial-failure journaling, fail-closed on backup error |
| CLI | xUnit + `System.CommandLine` test harness | Exit codes, argument parsing, output formats |
| Integration | Manual + scripted | Live read-only scan on the target machine; snapshot-compare across runs |

The **round-trip test** is the single most important test in the project: it proves that
scan → backup → delete → restore returns the registry to a byte-identical state.

## 8. Repository notes

The project is a **standalone Git repository** at `C:\git\registry_cleaner`, initialized
independently of the surrounding `C:\git` workspace (which holds unrelated projects and was left
untouched). Published at <https://github.com/jr12866/registry_cleaner>, public, MIT (ADR-022).

| Item | Value |
|------|-------|
| Default branch | `main` |
| Solution file | `RegistryCleaner.slnx` — the XML solution format, which is the .NET 11 SDK default |
| SDK pin | `global.json` pins 11.0.100 with `rollForward: latestFeature` |
| Package versions | `Directory.Packages.props` — central package management; every `PackageReference` must omit its version |
| Build | `dotnet build RegistryCleaner.slnx -c Release` |
| Tests | `dotnet test RegistryCleaner.slnx -c Release` |

The `.slnx` format requires the .NET 9.0.200 SDK or later, and Visual Studio 17.13 or later.
Since the project already requires the .NET 11 SDK, this costs nothing.

