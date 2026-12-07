# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-12-06

The first public release. Everything below has been built and measured on a
Windows 11 Home machine (10.0.26300); see the "Verified" table at the bottom
for what was actually run.

### Added — the scan engine

- **23 detection rules** (`R-001` … `R-023`) covering stale application
  registrations, orphaned COM class and ProgID registrations, orphaned TypeLib
  and AppID registrations, broken browser helper objects, broken shell extension
  and context menu handlers, stale startup and `StartupApproved` entries,
  orphaned installer product and component records, stale font registrations,
  stale printer registrations, stale ODBC DSNs, shell navigation residue, stale
  policy startup entries, large registry values, empty keys and pending file
  operations. Every rule is documented in [`docs/RULES.md`](docs/RULES.md) with
  its detection logic, its tier and its confidence baseline.
- **Both registry views.** The 32-bit store holds thousands of class
  registrations of its own, so the reference index walks both the 64-bit and
  the `WOW6432Node` view. An orphan claim about one store is never made from
  the other.
- **Five risk tiers** (`S1` Safe → `S5` Critical) and an independent **0–100
  confidence** score, so "how risky" and "how sure" are never conflated.
- **Evidence on every finding**: the missing path, the unreferenced GUID, the
  string that failed to resolve — in plain English and with the raw data.
- A **protected-path guard** enforced in code rather than in rule authoring:
  the deny-list, the protected value names, `HKCR` expansion, path
  canonicalization, 8.3 alias resolution and file-path protection, with tests
  that try to bypass it.

### Added — the command line

`rc`, with nine commands:

| Command | What it does |
|---------|--------------|
| `rc scan` | Read-only. Lists the findings, as a table or as JSON |
| `rc plan` | Writes a plan file: the immutable list of selected targets |
| `rc backup` | Writes a verified backup of a plan. Changes nothing |
| `rc apply` | Removes the targets of a plan, after the confirmations it asks for |
| `rc restore` | Reverses a completed apply |
| `rc backups` | Lists the backups on the machine |
| `rc verify` | Integrity-checks backups and journals |
| `rc rules` | Lists the rule catalog |
| `rc export` | Writes an HTML or JSON report, with no network reference in it |

### Added — the desktop application

- A **WPF desktop application** over the same core: filter tree with counts, a
  findings table, a detail pane with the evidence, and a search box.
- **Escalating confirmation.** `S1` and `S2` ask a question, `S3` asks for an
  acknowledgment, `S4` asks for the word `REMOVE` typed out, and `S5` cannot be
  selected at all.
- **Elevation only where it is needed.** The window starts with the privileges
  you already have, so scanning never asks for administrator rights. The
  removal and the restore are the steps that need them, and those are the
  steps where Windows asks.
- **Undo.** The confirmation dialog shows the backup that will be written and
  the command that reverses it.

### Added — backup and restore

- A **`.reg` file written in the format the Registry Editor actually
  imports**, with an independent parser on the read side so the verifier proves
  something about the file rather than about the writer's assumptions.
- A **manifest** recording every target, its view, its risk, its evidence, the
  values it held, and the **physical store** of every captured key — so a
  restore puts a class registration back in the store it came from.
- **Verification before trust.** A backup that does not parse, does not match
  its hash, or does not round-trip is deleted, never kept.
- An **append-only journal**, flushed per entry and tolerant of a truncated
  last line.

### Added — the release

- **Publish profiles** for the self-contained and the framework-dependent
  build, of the desktop application and of the command line.
- **`tools/Build-Release.ps1`**, which restores, builds, tests, publishes,
  **runs every published file**, hashes it, and zips it. The validation step
  is the point: a publish that succeeds is not proof that the artefact works.
- **SHA-256 checksums** for every archive, published beside the downloads.
- A **winget manifest**, generated from the build so that its checksum cannot
  drift from the archive.
- **CI that runs the published files.** The workflow publishes the desktop
  application and the command line and then executes them, so a build that
  cannot start is a red build.

### Fixed

- The desktop application's **tick box did not write back**, so what the table
  showed and what the apply would remove could disagree. There is a test that
  fails without the fix.
- The **Clean button stayed greyed out** after a scan finished, because the
  command was never re-evaluated when the scan completed.
- The elevated worker **could not find itself** in a single-file build, where
  `Assembly.GetEntryAssembly().Location` is empty.

### Known issues

- **The release is unsigned.** Windows SmartScreen will warn on the first run
  of a downloaded executable, and there is no publisher name on the file
  properties. The SHA-256 checksums are the trust signal instead. Code signing
  is the next milestone; the options and their costs are in
  [`docs/SIGNING.md`](docs/SIGNING.md).
- **The self-contained desktop build is one executable and three small DLLs**,
  not one file. .NET 11 ships two of WPF's assemblies as C++/CLI mixed-mode
  binaries, and the single-file bundler puts anything with a CLR header inside
  the bundle as managed code, which stops WPF from starting
  ([dotnet/wpf#11842](https://github.com/dotnet/wpf/issues/11842)). The three
  files are `DirectWriteForwarder.dll`, `System.Printing.dll` and
  `ijwhost.dll`, together under a megabyte, and they have to stay next to the
  executable. The framework-dependent build is a single file.

### Verified

| Item | Result |
|------|--------|
| Build | 0 warnings, 0 errors |
| Tests | **474 passing** — 403 in the core, 71 for the desktop application |
| Published desktop application | Starts, and refuses a plan that does not exist with exit code 2 and a result envelope |
| Published command line | Reports its version and exits 0 |
| Scan on the reference machine | 113 findings in about 9 seconds |
| Reproducible build | Two publishes of the same commit produce identical hashes for every file |

[0.1.0]: https://github.com/jr12866/registry_cleaner/releases/tag/v0.1.0
