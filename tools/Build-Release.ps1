<#
.SYNOPSIS
    Builds, validates and packages the release artefacts.

.DESCRIPTION
    Everything a release needs, in the order it has to happen: restore, build,
    test, publish, **run the published files**, hash them, and zip them.

    The validation step is the point of this script. A publish that succeeds is
    not proof that the artefact works — the .NET 11 single-file bundler has a
    bug that produces an executable which publishes cleanly and then dies on
    startup (dotnet/wpf#11842), and the only thing that catches that is running
    the file that was actually published.

    Four artefacts are produced:

        gui-self-contained       the desktop application, runtime inside
        gui-framework-dependent  the desktop application, runtime required
        cli-self-contained       the command line, runtime inside
        cli-framework-dependent  the command line, runtime required

    Each is validated by execution, hashed, and zipped. A SHA256SUMS.txt and a
    release-manifest.json are written beside the archives.

.PARAMETER OutputDirectory
    Where the artefacts are written. Default: artifacts\release under the
    repository root.

.PARAMETER Configuration
    The build configuration. Default: Release.

.PARAMETER SkipTests
    Do not run the test suite. The build and the artefact validation still run.

.PARAMETER SkipArchive
    Do not zip the artefacts. Useful when only the published files are wanted.

.EXAMPLE
    .\tools\Build-Release.ps1
    Builds, tests, publishes, validates, hashes and zips everything.

.EXAMPLE
    .\tools\Build-Release.ps1 -SkipTests -OutputDirectory C:\temp\rel
    The same, without the test suite and into another folder.
#>
[CmdletBinding()]
param(
    [string] $OutputDirectory = (Join-Path $PSScriptRoot '..\artifacts\release'),
    [string] $Configuration = 'Release',
    [switch] $SkipTests,
    [switch] $SkipArchive
)

$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $repoRoot

try {
    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    function Write-Section {
        param([string] $Title)
        Write-Host ''
        Write-Host "== $Title ==" -ForegroundColor Cyan
    }

    # Runs a native command, letting the exit code decide whether it worked.
    # A command that writes to stderr is not a failure, so the error
    # preference is lowered for the call.
    #
    # The arguments arrive as an array on purpose. A parameter like
    # -Command would swallow the "-c" of "dotnet build -c Release".
    function Invoke-Native {
        param(
            [Parameter(Mandatory = $true)][string] $Program,
            [Parameter(Mandatory = $true)][string[]] $Arguments
        )

        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $output = & $Program @Arguments 2>&1
            $code = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $previous
        }

        $text = @($output | ForEach-Object { $_.ToString() })
        if ($code -ne 0) {
            throw "$Program $($Arguments -join ' ') failed with exit code $code.`n$($text -join [Environment]::NewLine)"
        }

        return $text
    }

    # Counts the compiler warnings in a build log. The release gate is zero
    # warnings, and the exit code alone does not tell us that.
    function Measure-Warnings {
        param([string[]] $Log)

        return @($Log | Where-Object { $_ -match ':\s+warning\s+' }).Count
    }

    # Starts the published GUI in worker mode with a plan file that does not
    # exist, and checks that it refuses rather than crashes. Exit code 2 with
    # an envelope on disk is the correct answer: the worker ran, read no plan,
    # and removed nothing. A crash has no envelope at all.
    function Test-PublishedGui {
        param([string] $Exe)

        # The probe writes outside the artefact folder, so that what the
        # validation produced never ends up in the archive or the checksums.
        $probeDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ('registry-cleaner-probe-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $probeDirectory -Force | Out-Null

        try {
            $missingPlan = Join-Path $probeDirectory 'there-is-no-plan.json'
            $resultFile = Join-Path $probeDirectory 'worker-result.json'

            $arguments = @(
                '--worker', 'apply',
                '--input', ('"{0}"' -f $missingPlan),
                '--result', ('"{0}"' -f $resultFile)
            )

            $process = Start-Process -FilePath $Exe -ArgumentList $arguments -PassThru -Wait -NoNewWindow

            if ($process.ExitCode -ne 2) {
                throw "The published GUI exited with $($process.ExitCode) instead of 2. A published artefact that cannot read a plan is not shippable."
            }

            if (-not (Test-Path $resultFile)) {
                throw 'The published GUI wrote no result envelope. It crashed rather than refusing.'
            }

            $envelope = Get-Content $resultFile -Raw | ConvertFrom-Json

            if ($envelope.succeeded -ne $false) {
                throw 'The published GUI reported success for a plan that does not exist.'
            }

            if ($envelope.removed -ne 0) {
                throw "The published GUI removed $($envelope.removed) items from a plan that does not exist."
            }

            Write-Host '  refused cleanly: exit 2, no items removed' -ForegroundColor Green
        }
        finally {
            Remove-Item $probeDirectory -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # Starts the published command line and checks that it reports its version.
    function Test-PublishedCli {
        param([string] $Exe)

        $process = Start-Process -FilePath $Exe -ArgumentList @('--version') -PassThru -Wait -NoNewWindow

        if ($process.ExitCode -ne 0) {
            throw "The published CLI exited with $($process.ExitCode) instead of 0."
        }

        Write-Host '  reported its version and exited 0' -ForegroundColor Green
    }

    function Get-Sha256 {
        param([string] $Path)
        return (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    }

    # ------------------------------------------------------------------
    # Preflight
    # ------------------------------------------------------------------

    Write-Section 'Preflight'

    $status = @(Invoke-Native -Program 'git' -Arguments @('status', '--porcelain'))
    if ($status.Count -gt 0) {
        Write-Host '  WARNING: the working tree has uncommitted changes:' -ForegroundColor Yellow
        foreach ($line in $status) { Write-Host "    $line" -ForegroundColor Yellow }
        Write-Host '  The artefacts will not correspond to any commit.' -ForegroundColor Yellow
    }

    $sdk = (Get-Content (Join-Path $repoRoot 'global.json') -Raw | ConvertFrom-Json).sdk.version
    $runningSdk = @(Invoke-Native -Program 'dotnet' -Arguments @('--version'))[0]
    Write-Host "  pinned SDK $sdk, running $runningSdk"

    $version = ([xml](Get-Content (Join-Path $repoRoot 'Directory.Build.props') -Raw)).Project.PropertyGroup |
        Where-Object { $_.Version } | Select-Object -First 1 -ExpandProperty Version
    $commit = @(Invoke-Native -Program 'git' -Arguments @('rev-parse', 'HEAD'))[0].Trim()
    $commitDate = @(Invoke-Native -Program 'git' -Arguments @('log', '-1', '--format=%cI'))[0].Trim()

    Write-Host "  version $version, commit $($commit.Substring(0, 7))"

    if ([System.IO.Path]::IsPathRooted($OutputDirectory)) {
        $outputRoot = [System.IO.Path]::GetFullPath($OutputDirectory)
    }
    else {
        $outputRoot = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $OutputDirectory))
    }
    if (Test-Path $outputRoot) {
        try {
            Remove-Item $outputRoot -Recurse -Force
        }
        catch {
            throw "Could not clear $outputRoot. A stale file there would end up in the release, so the script stops rather than publish over it."
        }
    }
    New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null
    Write-Host "  output $outputRoot"

    # ------------------------------------------------------------------
    # Build and test
    # ------------------------------------------------------------------

    Write-Section 'Restore, build and test'

    Invoke-Native -Program 'dotnet' -Arguments @('restore', 'RegistryCleaner.slnx') | Out-Null
    Write-Host '  restored'

    $buildLog = Invoke-Native -Program 'dotnet' -Arguments @('build', 'RegistryCleaner.slnx', '-c', $Configuration, '--no-restore')
    $warningCount = Measure-Warnings $buildLog
    Write-Host "  built with $warningCount warnings"

    if ($warningCount -ne 0) {
        $buildLog | Where-Object { $_ -match ':\s+warning\s+' } | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow }
        throw "The release build produced $warningCount warnings. The release gate is zero."
    }

    if (-not $SkipTests) {
        $testLog = Invoke-Native -Program 'dotnet' -Arguments @('test', 'RegistryCleaner.slnx', '-c', $Configuration, '--no-build')
        $summary = @($testLog | Where-Object { $_ -match 'Passed!|Failed!|error' })
        $summary | ForEach-Object { Write-Host "  $_" }
        if ($summary -match 'Failed!') {
            throw 'The test suite failed. Nothing is being released from a failing tree.'
        }
    }
    else {
        Write-Host '  tests skipped by request' -ForegroundColor Yellow
    }

    # ------------------------------------------------------------------
    # Publish
    # ------------------------------------------------------------------

    Write-Section 'Publishing'

    $artefacts = @(
        @{ Name = 'gui-self-contained';      Project = 'src\RegistryCleaner.Gui\RegistryCleaner.Gui.csproj'; Profile = 'win-x64-self-contained';      Exe = 'RegistryCleaner.exe' }
        @{ Name = 'gui-framework-dependent'; Project = 'src\RegistryCleaner.Gui\RegistryCleaner.Gui.csproj'; Profile = 'win-x64-framework-dependent'; Exe = 'RegistryCleaner.exe' }
        @{ Name = 'cli-self-contained';      Project = 'src\RegistryCleaner.Cli\RegistryCleaner.Cli.csproj'; Profile = 'win-x64-self-contained';      Exe = 'rc.exe' }
        @{ Name = 'cli-framework-dependent'; Project = 'src\RegistryCleaner.Cli\RegistryCleaner.Cli.csproj'; Profile = 'win-x64-framework-dependent'; Exe = 'rc.exe' }
    )

    $published = @()

    foreach ($artefact in $artefacts) {
        $directory = Join-Path $outputRoot $artefact.Name

        Write-Host "  $($artefact.Name)"

        $publishLog = Invoke-Native -Program 'dotnet' -Arguments @(
            'publish', $artefact.Project,
            '-c', $Configuration,
            "-p:PublishProfile=$($artefact.Profile)",
            # A global property, so it reaches the referenced project too.
            # Without it the symbol file of RegistryCleaner.Core lands in the
            # published folder, and a release carries no symbol files.
            '-p:DebugType=none',
            '-o', $directory
        )

        $publishWarnings = Measure-Warnings $publishLog
        if ($publishWarnings -ne 0) {
            $publishLog | Where-Object { $_ -match ':\s+warning\s+' } | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow }
            throw "The publish of $($artefact.Name) produced $publishWarnings warnings."
        }

        $exe = Join-Path $directory $artefact.Exe
        if (-not (Test-Path $exe)) {
            throw "The publish of $($artefact.Name) produced no $($artefact.Exe)."
        }

        $files = @(Get-ChildItem $directory -File | Sort-Object Name)
        $bytes = ($files | Measure-Object Length -Sum).Sum

        Write-Host ("    {0} files, {1:N1} MB" -f $files.Count, ($bytes / 1MB))

        $published += [pscustomobject]@{
            name      = $artefact.Name
            profile   = $artefact.Profile
            exe       = $artefact.Exe
            directory = $directory
            files     = $files
            bytes     = $bytes
        }
    }

    # ------------------------------------------------------------------
    # Validate by running
    # ------------------------------------------------------------------

    Write-Section 'Validating the published artefacts'

    foreach ($artefact in $published) {
        $exe = Join-Path $artefact.directory $artefact.exe
        Write-Host "  $($artefact.name)"

        if ($artefact.name -like 'gui-*') {
            Test-PublishedGui -Exe $exe
        }
        else {
            Test-PublishedCli -Exe $exe
        }
    }

    # ------------------------------------------------------------------
    # Hash and package
    # ------------------------------------------------------------------

    Write-Section 'Hashing and packaging'

    $manifestArtefacts = @()

    foreach ($artefact in $published) {
        $entries = @()

        foreach ($file in $artefact.files) {
            $entries += [pscustomobject]@{
                name   = $file.Name
                bytes  = $file.Length
                sha256 = Get-Sha256 $file.FullName
            }
        }

        $sumsPath = Join-Path $artefact.directory 'SHA256SUMS.txt'
        $sums = $entries | ForEach-Object { "$($_.sha256)  $($_.name)" }
        Set-Content -Path $sumsPath -Value $sums -Encoding utf8

        $archiveName = switch ($artefact.name) {
            'gui-self-contained'      { "RegistryCleaner-$version-win-x64.zip" }
            'gui-framework-dependent' { "RegistryCleaner-$version-win-x64-fd.zip" }
            'cli-self-contained'      { "rc-$version-win-x64.zip" }
            'cli-framework-dependent' { "rc-$version-win-x64-fd.zip" }
        }

        $archivePath = Join-Path $outputRoot $archiveName

        if (-not $SkipArchive) {
            Compress-Archive -Path (Join-Path $artefact.directory '*') -DestinationPath $archivePath -Force
        }

        $archiveHash = if (Test-Path $archivePath) { Get-Sha256 $archivePath } else { $null }
        $archiveBytes = if (Test-Path $archivePath) { (Get-Item $archivePath).Length } else { $null }

        Write-Host ('  {0,-44} {1}' -f $archiveName, $(if ($archiveBytes) { '{0:N1} MB' -f ($archiveBytes / 1MB) } else { 'not archived' }))

        $manifestArtefacts += [pscustomobject]@{
            name            = $artefact.name
            profile         = $artefact.profile
            executable      = $artefact.exe
            archive         = $archiveName
            archiveBytes    = $archiveBytes
            archiveSha256   = $archiveHash
            unpackedBytes   = $artefact.bytes
            files           = $entries
        }
    }

    # One checksum file for the archives themselves, which is what a user
    # verifies after downloading.
    $archiveSums = $manifestArtefacts |
        Where-Object { $_.archiveSha256 } |
        ForEach-Object { "$($_.archiveSha256)  $($_.archive)" }
    Set-Content -Path (Join-Path $outputRoot 'SHA256SUMS.txt') -Value $archiveSums -Encoding utf8

    $manifest = [pscustomobject]@{
        name       = 'Registry Cleaner'
        version    = $version
        commit     = $commit
        commitDate = $commitDate
        sdk        = $sdk
        runtime    = 'win-x64'
        built      = (Get-Date).ToUniversalTime().ToString('o')
        artefacts  = $manifestArtefacts
    }

    $manifest | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $outputRoot 'release-manifest.json') -Encoding utf8

    # ------------------------------------------------------------------
    # The winget manifest
    # ------------------------------------------------------------------

    Write-Section 'The winget manifest'

    $wingetTemplate = Join-Path $repoRoot 'packaging\winget\jr12866.registry-cleaner.yaml.template'
    $guiArchive = $manifestArtefacts | Where-Object { $_.name -eq 'gui-self-contained' } | Select-Object -First 1

    if ((Test-Path $wingetTemplate) -and $guiArchive -and $guiArchive.archiveSha256) {
        $wingetDirectory = Join-Path $outputRoot 'winget'
        New-Item -ItemType Directory -Path $wingetDirectory -Force | Out-Null

        # The author and the publisher come from the build metadata, so the
        # manifest cannot disagree with the binary it describes.
        $buildProps = [xml](Get-Content (Join-Path $repoRoot 'Directory.Build.props') -Raw)
        $author = ($buildProps.Project.PropertyGroup | Where-Object { $_.Authors } | Select-Object -First 1).Authors
        $company = ($buildProps.Project.PropertyGroup | Where-Object { $_.Company } | Select-Object -First 1).Company
        $publisher = if ($company) { $company } else { $author }

        $template = Get-Content $wingetTemplate -Raw
        $template = $template.Replace('__PACKAGE_VERSION__', $version)
        $template = $template.Replace('__INSTALLER_SHA256__', $guiArchive.archiveSha256)
        $template = $template.Replace('__RELEASE_NOTES_URL__', "https://github.com/jr12866/registry_cleaner/releases/tag/v$version")
        $template = $template.Replace('__RELEASE_DATE__', (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd'))
        $template = $template.Replace('__PUBLISHER__', $publisher)
        $template = $template.Replace('__AUTHOR__', $author)

        $wingetPath = Join-Path $wingetDirectory 'jr12866.registry-cleaner.yaml'
        Set-Content -Path $wingetPath -Value $template -Encoding utf8

        Write-Host "  $wingetPath"
        Write-Host "  sha256 $($guiArchive.archiveSha256)"
    }
    else {
        Write-Host '  skipped: the template or the self-contained archive is missing' -ForegroundColor Yellow
    }

    Write-Section 'Done'
    Write-Host "  artefacts in $outputRoot"
    Write-Host '  release-manifest.json and SHA256SUMS.txt are beside the archives'
}
finally {
    Pop-Location
}
