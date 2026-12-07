# Registry Cleaner — Master Plan

**Status:** Planning (no code written yet)
**Target:** Windows 11 (Home and Pro), 64-bit
**Stack:** .NET 11 / C#
**Interfaces:** CLI (primary) + WPF desktop GUI
**Last updated:** 2026-11-20

---

## 1. What this program is

A registry cleanup tool for Windows 11 that **scans** the registry for stale, orphaned, and
leftover entries, **ranks every finding by severity**, and lets the **user choose** exactly what
gets removed.

It is not a "one-click deep clean" tool. The central design commitment is:

> The program never decides what is safe to delete. It produces an evidence-backed, severity-ordered
> list, and the user picks.

Three properties make that commitment real:

1. **Every finding carries evidence** — the missing file path, the missing GUID reference, the
   specific string that failed to resolve. No finding exists without a stated reason.
2. **Every removal is reversible** — a full backup is written and verified *before* the first
   byte of the registry is touched, and `restore` puts it back.
3. **The dangerous tiers are hard to reach** — high-risk categories are collapsed, never
   pre-selected, and require escalating confirmation.

## 2. Goals and non-goals

### Goals

| # | Goal | How it is measured |
|---|------|--------------------|
| G1 | Detect genuinely stale registry entries across the common categories (dead uninstall records, orphaned COM registration, broken shell integrations, stale startup entries) | Each category has a rule with a fixture test proving a known-stale key is found and a known-good key is not |
| G2 | Present findings in severity order with plain-English reasoning | Every finding has `Risk`, `Confidence`, `Reason`, and `Evidence`; the GUI shows all four |
| G3 | Make the user the decision-maker | Zero items are removed without explicit selection; the default selection set is empty except for the `Safe` tier, and even that requires a confirm click |
| G4 | Make every change reversible | A backup exists for 100% of applied removals; `restore` round-trips a fixture registry exactly |
| G5 | Ship as one file with no runtime prerequisite | `dotnet publish` produces one `.exe`; verified by a release script. Measured: 61.8 MB self-contained + compressed, 55.8 MB zipped. The desktop application is one `.exe` plus three small DLLs, because of [dotnet/wpf#11842](https://github.com/dotnet/wpf/issues/11842) — see §7 |
| G6 | Never damage the machine | The protected-path denylist is enforced in code, not just in rule authoring, and is covered by tests that try to bypass it |

### Non-goals (explicitly out of scope)

- **Debloating Windows.** Removing system components and features is categorically more dangerous
  than removing stale records, and the failure modes are unrecoverable without a restore point. Out
  of scope permanently.
- **Registry compaction / "reclaim disk space".** The popular claim that cleaners free gigabytes
  comes from hive compaction after deletion. That requires either `defrag.exe` with special flags
  or filesystem-level work, and the benefit is negligible on modern NTFS. The UI will not
  promise disk space; see §8.
- **Anything under `HKLM\SYSTEM` write-wise**, except a narrowly scoped, heavily gated printer
  cleanup (see `RULES.md`).
- **Deleting user data** — documents, credentials, browser profiles, MRU history beyond shell
  navigation residue.
- **Network calls, telemetry, or "community rules" download.** Fully offline and auditable.
- **Scheduled/unattended cleaning.** Cleaning without a human in the loop contradicts G3.

## 3. Severity model (the core of the user's requirement)

Every finding carries two independent scores, because "how bad is it" and "how sure am I" are
different questions and conflating them is how cleaners cause damage.

**Risk tier** — the consequence if the judgment turns out to be wrong:

| Tier | Name | Meaning | Example |
|------|------|---------|---------|
| S1 | Safe | Removing it cannot plausibly affect running software | Shell navigation residue pointing at a deleted file |
| S2 | Low | Cosmetic or administrative residue | A `Run` entry whose target executable no longer exists |
| S3 | Moderate | Could affect an application that is still installed but partially broken | An orphaned `CLSID` registration whose server DLL is gone |
| S4 | High | Could affect system or driver behavior | A stale printer driver registration under `HKLM\SYSTEM` |
| S5 | Critical | Not offered for removal at all — reported for awareness only | `PendingFileRenameOperations`, `HKLM\SAM`, boot configuration |

**Confidence** — 0–100, how strongly the evidence supports the finding:

| Range | Meaning |
|-------|---------|
| 90–100 | Verified: the referenced file is confirmed absent on disk, and cross-reference proves no other key depends on it |
| 70–89 | Strong: the referenced file is absent, but one supporting signal is missing |
| 40–69 | Speculative: pattern-based inference. Shown only with `--include-speculative`, never pre-selected, requires the highest confirmation level |
| 0–39 | Suppressed entirely — below the value of showing a user |

**Ordering.** Findings are grouped by risk tier in **ascending** risk order (safest first) and
sorted by reclaimed size descending within each tier. Rationale: the top of the list is the
obvious win set, and the riskier tiers stay visible but visually distinct and never pre-selected.
A sort toggle switches to descending risk for "audit the dangerous stuff first" workflows. See
`DECISIONS.md` ADR-006.

**Selection defaults.** On launch, only `S1` findings are pre-selected, and even those require an
explicit confirm click. `S2`–`S4` are unselected by default. `S5` is not selectable at all.

## 4. Architecture at a glance

```
                  ┌──────────────────────────┐
                  │   RegistryCleaner.Gui    │  WPF / MVVM
                  │   (WinExe, admin)        │
                  └────────────┬─────────────┘
                               │
                  ┌────────────▼─────────────┐
                  │   RegistryCleaner.Core   │  net11.0-windows library
                  │                           │
                  │  Rules  ──►  Analysis     │  reference index, confidence,
                  │              (confidence, │  risk tiering
                  │               risk tier)  │
                  │  Safety ──►  Denylist,    │  protected paths, elevation
                  │               Elevation   │
                  │  Remediation ─► Backup,  │  .reg + manifest, restore
                  │               Journal,    │
                  │               Apply       │
                  └────────────┬─────────────┘
                               │
                  ┌────────────▼─────────────┐
                  │   RegistryCleaner.Cli    │  System.CommandLine
                  │   scan / plan / apply /  │
                  │   restore / export       │
                  └──────────────────────────┘
```

The Core library has **no UI dependencies** and no direct registry writes outside the
remediation layer. This is what makes the rule engine unit-testable against a fake registry.

Detailed design: `ARCHITECTURE.md`. Safety model: `SAFETY.md`. Rules: `RULES.md`. Interfaces:
`UI.md`.

## 5. Execution flow

```
scan
 ├─ Read registry through a cached, read-only provider (both 64-bit and WOW6432Node views)
 ├─ Build the reference index (CLSID / ProgID / AppID / TypeLib GUID usage across scanned hives)
 ├─ Run every enabled rule → findings
 ├─ Score each finding: risk tier, confidence, evidence, estimated size
 └─ Emit: console table | JSON | HTML report

plan
 ├─ Select findings (by id, tier, rule, or search)
 └─ Write plan.json (immutable list of exact targets)

apply
 ├─ Verify elevation, refuse otherwise
 ├─ Re-verify each target still matches the expected state (no TOCTOU surprises)
 ├─ Write backup: backup.reg (regedit-compatible) + manifest.json + SHA-256
 ├─ Verify the backup is readable and complete
 ├─ Apply removals one at a time, journalling each outcome
 └─ Print undo instructions

restore
 ├─ Read manifest.json
 ├─ Recreate keys/values exactly (original types, binary data, multi-string ordering)
 └─ Offer to archive the restore point rather than delete it
```

The `plan` → `apply` split is deliberate: it lets the GUI and CLI share one execution engine, and
it makes an applied change always traceable to a reviewed, hash-verified plan file.

## 6. Safety model — summary

The full specification is in `SAFETY.md`. The non-negotiable rules:

1. **Dry run is the default.** `apply` requires an explicit `--apply` / confirm dialog.
2. **Backup before mutation, always.** No removal happens without a verified backup on disk.
3. **Protected paths are enforced in code.** A `ProtectedPathGuard` sits between the rule engine
   and the writer. Rules cannot opt out of it; it is not a rule-authoring convention.
4. **Reference counting, not guessing.** "Orphan" is only claimed when a cross-hive reference
   index proves nothing else points at the target.
5. **Escalating confirmation.** S1–S2: single confirm. S3: checkbox acknowledgment. S4: typed
   confirmation phrase.
6. **Everything is journalled.** Every action writes an audit entry: what, why, when, by which
   rule, with the evidence string.
7. **Fail closed.** Any error during backup or verification aborts the entire apply. A partial
   apply is never an acceptable outcome.

## 7. Milestones

Estimates assume one developer with AI assistance and a Windows 11 test machine.

| Milestone | Contents | Estimate | Status |
|-----------|----------|----------|--------|
| **M0 — Foundation** | Solution scaffold (`Core`, `Cli`, `Gui`, `Core.Tests`, `TestHarness`), CI, `IRegistryReader` abstraction + in-memory fake, protected-path guard with tests, decision log frozen | 1 day | ✅ **Complete** |
| **M1 — Read + first rules** | Real registry provider with caching and dual-view support, reference index, CLI `scan` with table + JSON output, rules R-001…R-005 | 2 days | ✅ **Complete** |
| **M2 — Rule catalog** | Full catalog through R-023, confidence scoring, risk tiering, evidence strings, HTML export | 3 days | ✅ **Complete** |
| **M3 — Apply + restore** | Backup writer (`.reg` + manifest), verification, journal, apply engine, `restore` command, round-trip fixture test | 3 days | ✅ **Complete** |
| **M4 — WPF GUI** | Scan → filter → review → select → clean → undo flow, detail pane, confirmation dialogs, elevation handling | 3 days | ✅ **Complete** |
| **M5 — Hardening + ship** | Test coverage (the GUI layer has its suite now; this widens it), performance pass on large hives, single-file publish profiles, installer/bundle, user documentation | 2 days | 🔶 **In progress** |

Total ≈ **2 weeks**. Milestones M0–M2 deliver a fully usable CLI. The GUI is the last piece, so the
product is valuable well before the schedule ends.

### What M0 delivered

| Item | Detail |
|------|--------|
| Solution | `RegistryCleaner.slnx` with 5 projects, all on `net11.0-windows` (ADR-011) |
| Build config | `global.json` pins the SDK; `Directory.Build.props` centralizes TFM, nullable, analyzers, version stamping; `Directory.Packages.props` centralizes package versions |
| Core abstractions | `IRegistryReader`, `RegistryLocation`, `RegistryValue`, `IFileSystemProbe`, `Finding`, `RiskTier`, `FindingCategory` |
| Safety | `ProtectedPathGuard` with the full `docs/SAFETY.md` §4.1 deny-list, §4.2 protected value names, `HKCR` expansion, path canonicalization, 8.3 alias resolution, and file-path protection |
| Test harness | `FakeRegistryReader`, `RegFileFixtureParser` (a readable `.reg`-style fixture format), `FakeFileSystemProbe` |
| Tests | **84 passing** — guard bypass attempts, path normalization, fixture parsing |
| CI | Build, test, coverage, CLI smoke test, single-file publish, and a reproducible-build check |
| Verified | Release build with 0 warnings; `rc --version` and `rc --help` run; single-file GUI publish produces a **64.4 MB** executable |

### What M1 delivered

| Item | Detail |
|------|--------|
| Registry access | `WindowsRegistryReader` over `Microsoft.Win32.Registry`: both views, a merged `HKCR`, a per-key cache, and no throwing on an unreadable key |
| Filesystem access | `PhysicalFileSystemProbe` — `Exists` / `Missing` / `Unverifiable`, with the network and removable-media cases kept distinct from "missing" |
| Reference index | `ReferenceIndex` / `ReferenceIndexBuilder`: 40,913 class definitions and 6,416 referenced GUIDs on the reference machine, built in ~20 s |
| Rules | R-001 … R-005, each with a "must find" and a "must not find" fixture, including the shared-COM regression |
| CLI | `rc scan` with the console table and `--json`, `rc rules` |
| Tests | **121 passing** (84 from M0, 37 new) |
| Measured | A live scan of the reference machine: **22 s**, 253 findings, all `S3`, no `S1`/`S2` |

The 253 findings are genuine residue: 247 of them are Edge and Chrome updater
registrations whose versioned folders were deleted by an update, and the rest are
empty class registrations and a handful of uninstalled applications.

### What M2 delivered

| Item | Detail |
|------|--------|
| Rules | R-006 … R-023: orphaned ProgID, orphaned TypeLib, orphaned AppID grouping, broken browser helper object, broken shell extension handler, broken context menu handler, stale startup entry, stale StartupApproved entry, orphaned Installer product record, orphaned Installer component record, stale font registration, stale printer registration, stale ODBC DSN, shell navigation residue, stale policy startup entry, large registry value, empty key, pending file operations — each with a "must find" and a "must not find" fixture |
| Shared logic | `ComServerResolver` (which file implements a class), `ComClassInspector` (whether a class still works), `RuleSupport.IsReferencedOutside` (a registration does not vouch for itself), `StartupEntries` (where the startup entries live), `InstallerProducts` (where the installer products live, and whether one is still registered) |
| Scoring | `RiskTierer` implemented and wired into the scanner; `ConfidenceScorer` covered by tests |
| Reference index | Now walks **both** class stores. The 32-bit store holds 6,654 class registrations of its own, and an index that read only the 64-bit store made every orphan claim about the 32-bit store unsound |
| Reports | `rc export --out report.html` writes a self-contained HTML report — no stylesheet, no script, no network reference — and `rc export --out report.json` writes the same data as JSON |
| Plan | `rc plan --out plan.json` writes the immutable list of selected targets, each with the state it had when it was reviewed, so that a later apply can refuse to act on anything that has changed |
| Tests | **241 passing** (121 from M1, 120 new) |
| Measured | A live scan of the reference machine: **29.0 s**, 297 findings over 21 rules — 253 orphaned CLSID registrations, 19 orphaned ProgIDs, 12 shell-history entries, 8 stale startup approval records, 3 stale ODBC DSNs and 2 orphaned AppID groupings |

Two rules are **opt-in**, and asking for them by name is the opt-in: `R-022` (empty keys) is
noise with a poor ratio, and `R-021` (large values) is an informational survey that costs about
half a minute and reports nothing that can be removed. A normal scan does not pay for either.

Three of the rules found the live registry disagrees with the specification, and the
implementation follows the registry rather than the document: the print spooler registers
drivers under `Print\Environments\…` and not under `Print\<driver>\Driver` (following the
document reported all nine live printers as stale); ODBC drivers register in three different
shapes, not the one the document names; and the installer's product record lives in the install
database with its cached package, while the class store's copy of the same product carries no
path at all. `docs/RULES.md` records each divergence under its rule.



### What M3 delivered

| Item | Detail |
|------|--------|
| Backup writer | `rc backup --plan <file>` captures the plan's targets **as they are now** and writes `backup.reg` + `manifest.json` under `%ProgramData%\RegistryCleaner\Backups\<id>`. A key target is captured whole, with its subtree, because restoring a deleted key means restoring its subtree |
| The manifest | The authoritative record: every target, its view, its risk, its evidence, the values it held, and whether it was `Captured`, `Missing`, or `Changed` since the plan was written. Format version 2 also records **the physical store of every captured key** and that store's own values, so a restore puts a class registration back in the store it came from instead of the first one the hive plan names (ADR-028) |
| The `.reg` writer | UTF-16 LE with a byte-order mark, `hex(2)` for expand-strings, `hex(7)` for multi-strings, `hex(b)` for 64-bit integers, `dword:` for 32-bit ones, `@` for the default value. The forms were checked against the **real** Registry Editor importer, because the format has near-misses (`qword:`, `hex(q):`) that the importer drops without a word of complaint |
| The `.reg` reader | An **independent** parser — not a mirror of the writer — so the verifier proves something about the file rather than about the writer's assumptions |
| The verifier | The four `SAFETY.md` §6.2 checks, plus a content round trip: the file still parses and still holds the values the manifest describes. A backup that fails is **deleted**, never kept |
| The journal | Append-only JSON Lines, flushed to disk on every entry, damaged-line-tolerant on read. Fatal for the commands that change something, a warning for the ones that do not (ADR-018) |
| The plan reader | A plan file can be loaded back — the apply step will need exactly that |
| One canonical hash | The plan and the backup hash a value the same way (`RegistryValueHash`), so the two can be compared |
| The registry writer | `IRegistryWriter` / `RegistryWriter` — the first code that writes to the registry. It resolves a location to the physical places it covers, opens each with the least access the operation needs, and reports what happened, including the parts that did not happen. A merged `HKCR` location is more than one place, so a removal reaches both class stores |
| The apply engine | `ApplyEngine` — authorize, write and verify the backup, consult the guard **again**, compare the target with the state the plan recorded, remove one exact location at a time, and journal every outcome. A target that changed since the review is skipped, not removed (ADR-014) |
| The system state guard | The six conditions in `SAFETY.md` §7, each one a separate reason to stop: Safe Mode, a pending reboot, an update that wants a reboot, an installation in progress, free space, and elevation |
| The restore | `RestoreService` and `rc restore <backupId>` — verifies the backup first, recreates the keys, and puts each value back with its exact type. Only what the backup captured is put back; the backup is archived, not deleted (ADR-027) |
| CLI | `rc backup`, `rc backups`, `rc verify`, `rc apply`, `rc restore` |
| Tests | **366 passing** (297 from M2, 69 new) |
| Measured | A backup of the live 297-target plan: 231 KB of `.reg`, a 579 KB manifest, verified. The round trip — apply, then restore, then compare — is proved against the real registry, not the fake: the fake has no delete, so the middle of the trip could only be proved there |

Two limits of the format are worth stating plainly. **The `.reg` file covers the native registry view
only** — the format has no way to say which view a key belongs to, and importing a 32-bit key into
the native view would put it back in the wrong place. Those targets are recorded in the manifest,
which is what the restore reads. And **the backup holds the state of the machine now**, not the state
the plan described: a target that changed in between is captured as it is and marked `Changed`, and
the apply step skips it rather than removing something the user never saw.

**An apply is no longer a one-way door.** The backup it writes is a way back, and the way back is
tested: the round-trip test applies a plan to a scratch key under
`HKCU\Software\RegistryCleanerRestoreTests\`, restores it from the manifest the apply wrote, and
compares the registry before and after.



### What M4 delivered

| Item | Detail |
|------|--------|
| The window | Three panes: the filter tree (severity → category → rule, each with a count), the findings table, and the detail pane. Resizable splitters, a search box, a speculative-band toggle and a risk-order toggle |
| The scan | Runs off the user-interface thread, reports the phase and the rule that just finished, and can be cancelled. The phase and the per-rule progress come from a new `IScanProgress` hook in the Core |
| The table | Tier badge, confidence bar and percentage, rule, category, summary, location, software, and the **registry view** — the last of which is what tells two findings apart when the same key path exists in both the 64-bit and the 32-bit store |
| The detail pane | Summary, what it is, why it is flagged, the evidence in a selectable monospace box, what removing it would do, the tier and the confidence with the reason for the tier, the full path with *Copy path* and *Open in regedit*, and which backup holds the entry |
| Selection | The `Safe` tier is pre-selected after a scan; `S2`–`S4` are not; `S5` cannot be ticked at all. The tick box is the selection, so what the user ticked is what the apply removes |
| The confirmation | Escalates with the highest tier in the selection: a plain question for `S1`–`S2`, an acknowledgment for `S3`, the word `REMOVE` typed out for `S4`. It also says where the backup will be written and shows the undo command |
| Elevation | The window starts **unelevated** — a scan needs no administrator rights, so Windows never prompts at launch. The removal and the restore are the steps that elevate: the tool starts itself again with the `runas` verb, that process does the work and reports back through a file, and the window that asked for it shows the answer |
| Undo | The result window offers *Undo this removal*, and the *Restore…* window lists every backup on the machine with whether it still verifies — a backup that does not verify cannot be restored from, and says so |
| One implementation | The filters, the tier labels and the apply engine moved into the Core, so the CLI and the GUI cannot disagree about what a scan found or what a removal would do |
| Localization | Every string in the interface is a resource in `Resources\Strings.resx`, generated into a typed accessor by `tools\Generate-Strings.ps1`, so XAML refers to it as `{x:Static}` and the compiler checks the name |
| Theme | The palette follows the system light/dark setting, read from the registry through the same reader the rest of the tool uses |
| Dependency | `CommunityToolkit.Mvvm` 8.4.2 — MIT, offline, no telemetry. The only dependency the project has that the framework does not ship |
| Tests | **474 passing** — 403 in the Core (375 from M3, 28 new for the filters and the labels, which had none) and **71 for the GUI**. The view model reaches everything outside itself through four interfaces, so every decision it makes is tested without a screen, a registry, or a UAC prompt |

The GUI calls the same `ApplyEngine`, `BackupWriter` and `RestoreService` the CLI calls, so the undo
button and `rc restore` cannot behave differently: the button *is* a restore, run by the same code.


### What M5 has delivered

| Item | Detail |
|------|--------|
| Publish profiles | Four of them, two per project: `win-x64-self-contained` and `win-x64-framework-dependent` for the desktop application and for the command line. Each carries the reason it is configured the way it is |
| The release script | `tools\Build-Release.ps1` — restore, build, test, publish, **run every published file**, hash, zip, and write the `winget` manifest. It fails the build if there is even one warning |
| The published files are executed | Both the release script and CI start the published desktop application in worker mode with a plan that does not exist, and require exit code 2 and a result envelope. A crash has no envelope, so it fails |
| The bundling bug | The single-file publish that the plan had documented as the default **crashed on startup**. The cause is upstream: .NET 11 ships `DirectWriteForwarder.dll` and `System.Printing.dll` as C++/CLI mixed-mode assemblies, the single-file bundler treats anything with a CLR header as managed code, and WPF then cannot load them as native images ([dotnet/wpf#11842](https://github.com/dotnet/wpf/issues/11842)). Fixed by keeping the three affected files beside the executable |
| Checksums | A `SHA256SUMS.txt` for the archives and for every file inside them, plus a `release-manifest.json` recording the version, the commit, the SDK and every hash |
| The `winget` manifest | Generated from the build, so its `InstallerSha256` cannot drift from the archive it describes. `packaging\winget\README.md` has the submission procedure |
| CI runs the artefact | The workflow publishes the desktop application and the command line and then executes them. Before this, CI published the broken profile and never ran it, which is why the crash went unnoticed |
| User documentation | `CHANGELOG.md`, a rewritten `README.md` with the download sizes and the known issues, the publish-profile table corrected, and the release procedure documented |
| Dependencies | The public channel's package and action versions were carried into this branch as content: `Microsoft.NET.Test.Sdk` 18.12.0, `xunit.runner.visualstudio` 4.0.1, `coverlet.collector` 10.1.1, `actions/checkout@v7`, `actions/setup-dotnet@v6`, `actions/upload-artifact@v7` |
| Tests | **474 passing** — 403 in the Core and 71 for the desktop application — with 0 warnings |

**Still open in M5:** the maintainer's full legal name, which has to reach the `LICENSE`, the
`README` copyright line and the assembly metadata before the release is published; and the signing
roadmap, which the release itself does not depend on.



### Open source release engineering (spans M0–M5)
Because the project ships as open source under MIT (ADR-022), the following are requirements, not
extras:

| Requirement | Why | Milestone |
|-------------|-----|-----------|
| **GitHub Actions CI** — build + test on every push and PR | SignPath requires a *verifiable build origin*; a broken main branch is a broken project | M0 |
| **Reproducible release build** — pinned SDK via `global.json`, locked NuGet versions | A release that cannot be rebuilt from source cannot be verified | M0 |
| **Signed commits or at least signed release tags** | Lets users confirm the release came from this repository | M5 (deferred — GPG is not installed on the reference machine; the checksums carry the trust instead) |
| **Release artifacts with published SHA-256 checksums** | Independent of any certificate; the strongest trust signal for a tool that asks for admin rights | M5 (done) |
| **`SECURITY.md` with a private reporting channel** | Required by the SignPath Foundation's terms, and correct regardless | M0 (done) |
| **Documentation of every rule with its risk tier** | Lets users audit what the tool will do before running it | M2 (done — `RULES.md`) |
| **`winget` manifest** | The natural discovery channel for a developer/power-user Windows utility | M5 (done) |

### Publish profiles

Both profiles differ in what the user must already have installed. Measured on the reference
machine, with the v0.1.0 release build.

| Profile | Command | Size | Requirement on the target machine |
|---------|---------|------|-----------------------------------|
| Self-contained + compressed | `dotnet publish -c Release -p:PublishProfile=win-x64-self-contained -p:DebugType=none` | **61.8 MB** unpacked, 55.8 MB zipped | None |
| Framework-dependent | `dotnet publish -c Release -p:PublishProfile=win-x64-framework-dependent -p:DebugType=none` | **0.8 MB** unpacked, 0.3 MB zipped | .NET 11 Desktop Runtime |

The self-contained profile is the default for distribution. The framework-dependent profile is
offered for managed corporate environments that already standardize on the runtime. WPF is not
trimmable, so the self-contained floor is high — a framework constraint, not a project choice.

**The self-contained desktop build is one executable and three small DLLs, not one file.** .NET 11
ships `DirectWriteForwarder.dll` and `System.Printing.dll` as C++/CLI mixed-mode assemblies; the
single-file bundler classifies an assembly by looking for a CLR header, so it puts them inside the
bundle as managed code, and WPF then cannot load them as native images. The application dies at
startup with a `BadImageFormatException`. This is upstream bug
[dotnet/wpf#11842](https://github.com/dotnet/wpf/issues/11842), still open in 11.0.0, and it is not
specific to this project: an empty WPF application fails the same way.

The `KeepIjwAssembliesOutOfBundle` target in `RegistryCleaner.Gui.csproj` keeps the three affected
files beside the executable instead. The alternative — `IncludeAllContentForSelfExtract=true` —
also works, and also produces one file, but it opts into a legacy compatibility mode that
Microsoft documents as "not recommended" and that "might be removed in a future release", and it
extracts about 256 MB to disk on the first run. The command line does not use WPF and so has
neither problem: its self-contained build is genuinely one file.

**The published files are executed by the release script and by CI.** A publish that succeeds is
not proof that the artefact works; the crash above was invisible until something ran the file.


## 8. Honest framing of the value proposition

Registry cleaners have a deserved reputation for risk and a partly deserved reputation for
uselessness. This project takes a clear position:

- **What it actually does:** removes entries that point at things that no longer exist. That
  genuinely helps — phantom uninstall entries clutter Apps & Features, orphaned COM registrations
  slow Settings and Explorer, stale startup entries produce error dialogs.
- **What it does not do:** meaningfully free disk space. A few megabytes of registry data at most.
  The GUI and reports will not use "space recovered" as a headline metric; they show entry counts
  and estimated registry bytes instead.
- **How it avoids the usual failure:** by refusing to guess. A conservative cleaner with evidence,
  severity tiers, and a working undo is genuinely useful. An aggressive one is a liability.

## 9. Risks and mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| A rule removes something an application still needs | Application breaks; user trust lost | Reference index + evidence + severity tiers + mandatory backup + tested restore |
| TOCTOU: registry changes between scan and apply | Wrong thing deleted | Apply re-verifies every target's current value against the scan snapshot; mismatch → skip and report |
| User runs the tool on a machine that is already unstable | Confounded diagnosis | Detect pending reboots, Safe Mode, and in-progress updates; refuse to apply and explain why |
| Accidentally deleting `PendingFileRenameOperations` | Breaks queued boot-time file operations | `S5`, structurally non-selectable |
| Windows Update mid-scan | Inconsistent snapshot | Snapshot is point-in-time per hive with a scan timestamp; apply re-verifies |
| AV flags the single-file exe | Users cannot run it | Signed binary before release; document the signing roadmap in M5 |
| 32-bit apps on 64-bit Windows | Missed or double-counted entries | Every rule explicitly declares which registry views it inspects; the reader exposes view as part of the key identity |
| Perf on huge hives | Scan takes minutes | Per-rule lazy evaluation, cached reads, parallel rule execution with a shared read-only cache |
| Scope creep toward debloating | Catastrophic failure potential | Non-goals in §2 are binding; debloat rules are explicitly refused in code review |

## 10. Open items for the user

1. **Signing certificate** — resolved in principle; the purchase itself is deferred to M5.
   Now that the project is open source under MIT (ADR-022), the cheapest route is **Certum Open
   Source Code Signing at €49/yr** (~$58 via their USD store), which issues to an individual and
   renders the publisher as "Open Source Developer, *name*". **SignPath Foundation** ($0) is the
   better long-term option once the repository has public traction, but the publisher shows
   "SignPath Foundation" rather than you. **EV is not worth buying** — Microsoft states it has had
   no SmartScreen advantage over OV since 2024. The **Microsoft Store route is closed to us**
   (ADR-021): the Store does not accept apps that require elevation, and this tool does by
   definition. **Recommendation: buy nothing yet** and revisit at M5, when there is an actual
   release to distribute.
2. **Installer vs. portable** — resolved by ADR-021: a **portable, self-contained EXE**, plus
   `winget` manifests for discovery. No installer.
3. **Scope of the first release** — the whole catalog is now implemented: S1–S4 rules that can be
   removed, and S5 rules that are reported only. If there is a specific stale category you have
   personally been bitten by, it should be prioritized into a later milestone — and if a rule is
   missing a category entirely, that is the thing to add first.
4. **Git repository** — resolved. `C:\git\registry_cleaner` is now its own repository on branch
   `main`, initialized independently of the surrounding `C:\git` workspace. The parent directory
   still holds unrelated projects and no commits; it was left untouched.
5. **Public or closed source** — resolved: public, MIT (ADR-022).
6. **GitHub organization / repository name** — resolved. The repository is published at
   <https://github.com/jr12866/registry_cleaner>, public, on branch `main`.
7. **The maintainer's full legal name** — **resolved.** The `LICENSE`, the `README` copyright line and
   the assembly metadata all name **Registry Cleaner contributors** rather than an individual, so
   no personal name is published anywhere in the release. A signing certificate bought later can
   still be issued to a person — Certum renders it as "Open Source Developer, *name*" — without
   the release having to name one.

## 11. Companion documents

| Document | Purpose |
|----------|---------|
| `HOW-IT-WORKS.md` | Primer: registry mechanics, why junk accumulates, the three detection primitives, how apply and restore work |
| `DECISIONS.md` | Every design decision with rationale, alternatives considered, and consequences |
| `ARCHITECTURE.md` | Project layout, core types, rule API, scan and apply pipelines, CLI surface |
| `SAFETY.md` | Risk tiers, confidence bands, protected paths, backup/restore format, journal |
| `RULES.md` | The planned rule catalog with severity and confidence strategy |
| `UI.md` | CLI command reference and WPF GUI specification |
| `SIGNING.md` | Code signing options, current costs, and the recommendation for this project |
