<#
.SYNOPSIS
Phase 5 WP8 Attack Bench script for Windows VM / local verification.
Tests launcher layout/integrity attacks, planted DLLs, special-character paths,
and running-app upgrade/uninstall behavior, printing EXPECTED / ACTUAL / PASS|FAIL.
#>
[CmdletBinding()]
param(
    [string]$WavicalBin = "",
    [string]$LauncherBin = "",
    [string]$ShellBin = "",
    [string]$InstallerExe = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Results = New-Object System.Collections.Generic.List[object]

function Add-CaseResult {
    param([string]$Case, [string]$Expected, [string]$Actual, [string]$Status)
    $Results.Add([PSCustomObject]@{
        Case     = $Case
        Expected = $Expected
        Actual   = $Actual
        Status   = $Status
    })
    Write-Host ("[{0}] {1} | Expected: {2} | Actual: {3}" -f $Status, $Case, $Expected, $Actual)
}

if (-not $LauncherBin) {
    foreach ($c in @("$RepoRoot\target\release\wavical-launcher.exe", "$RepoRoot\target\debug\wavical-launcher.exe")) {
        if (Test-Path $c) { $LauncherBin = $c; break }
    }
}
if (-not $ShellBin) {
    foreach ($c in @("$RepoRoot\target\release\wavical-shell.exe", "$RepoRoot\bin\wavical-shell.exe")) {
        if (Test-Path $c) { $ShellBin = $c; break }
    }
}

$WorkDir = Join-Path $env:TEMP ("wavical-wp8-attack-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force $WorkDir | Out-Null

try {
    # 1. Launcher DLL planting check (version.dll next to launcher)
    if ($LauncherBin -and (Test-Path $LauncherBin)) {
        $dllTestDir = Join-Path $WorkDir "dll-plant"
        New-Item -ItemType Directory -Force "$dllTestDir\updater\versions\1.0.0\app" | Out-Null
        $launcherCopy = Join-Path $dllTestDir "AttackApp.exe"
        Copy-Item $LauncherBin $launcherCopy -Force
        # Plant a bogus non-PE version.dll next to the launcher; with /DEPENDENTLOADFLAG:0x800 it must be ignored.
        [System.IO.File]::WriteAllBytes((Join-Path $dllTestDir "version.dll"), [byte[]](0x4D, 0x5A, 0x00, 0x00))
        $env:WAVICAL_HEADLESS_TEST = "1"
        $p = Start-Process -FilePath $launcherCopy -Wait -PassThru -NoNewWindow
        Remove-Item Env:WAVICAL_HEADLESS_TEST -ErrorAction SilentlyContinue
        # Expected: launcher exits 1 cleanly due to missing package.json, NOT 0xc000007b / bad-image crash from bogus version.dll
        if ($p.ExitCode -eq 1) {
            Add-CaseResult "Planted version.dll next to launcher" "Exit 1 (layout error), bogus version.dll ignored" "ExitCode=$($p.ExitCode)" "PASS"
        } else {
            Add-CaseResult "Planted version.dll next to launcher" "Exit 1 (layout error), bogus version.dll ignored" "ExitCode=$($p.ExitCode)" "FAIL"
        }
    } else {
        Add-CaseResult "Planted version.dll next to launcher" "Launcher binary available" "wavical-launcher.exe not found" "SKIP"
    }

    # 2. Junction swapped into updater\versions\
    if ($LauncherBin -and (Test-Path $LauncherBin)) {
        $jDir = Join-Path $WorkDir "junction-test"
        $outside = Join-Path $WorkDir "outside-evil"
        New-Item -ItemType Directory -Force "$jDir\updater\versions" | Out-Null
        New-Item -ItemType Directory -Force $outside | Out-Null
        $launcherCopy = Join-Path $jDir "AttackApp.exe"
        Copy-Item $LauncherBin $launcherCopy -Force
        [System.IO.File]::WriteAllText("$jDir\updater\current", "1.0.0`n")
        cmd /c mklink /J "$jDir\updater\versions\1.0.0" "$outside" | Out-Null
        $env:WAVICAL_HEADLESS_TEST = "1"
        $p = Start-Process -FilePath $launcherCopy -Wait -PassThru -NoNewWindow
        Remove-Item Env:WAVICAL_HEADLESS_TEST -ErrorAction SilentlyContinue
        if ($p.ExitCode -ne 0) {
            Add-CaseResult "Junction swapped into versions\" "Refuse launch (non-zero exit)" "ExitCode=$($p.ExitCode)" "PASS"
        } else {
            Add-CaseResult "Junction swapped into versions\" "Refuse launch (non-zero exit)" "ExitCode=0" "FAIL"
        }
    }

    # 3. current pointer traversal / absolute / UNC paths
    if ($LauncherBin -and (Test-Path $LauncherBin)) {
        $ptrDir = Join-Path $WorkDir "pointer-test"
        New-Item -ItemType Directory -Force "$ptrDir\updater\versions\1.0.0\app" | Out-Null
        $launcherCopy = Join-Path $ptrDir "AttackApp.exe"
        Copy-Item $LauncherBin $launcherCopy -Force
        foreach ($badPtr in @("..\..\evil", "C:\Windows\System32", "\\server\share\evil")) {
            [System.IO.File]::WriteAllText("$ptrDir\updater\current", "$badPtr`n")
            $env:WAVICAL_HEADLESS_TEST = "1"
            $p = Start-Process -FilePath $launcherCopy -Wait -PassThru -NoNewWindow
            Remove-Item Env:WAVICAL_HEADLESS_TEST -ErrorAction SilentlyContinue
            if ($p.ExitCode -ne 0) {
                Add-CaseResult "current pointer = '$badPtr'" "Refuse launch (non-zero exit)" "ExitCode=$($p.ExitCode)" "PASS"
            } else {
                Add-CaseResult "current pointer = '$badPtr'" "Refuse launch (non-zero exit)" "ExitCode=0" "FAIL"
            }
        }
    }

    # 4. Tampered shell and tampered asset
    if ($LauncherBin -and $ShellBin -and (Test-Path $LauncherBin) -and (Test-Path $ShellBin)) {
        $tDir = Join-Path $WorkDir "tamper-test"
        $vDir = Join-Path $tDir "updater\versions\1.0.0"
        $appDir = Join-Path $vDir "app"
        New-Item -ItemType Directory -Force $appDir | Out-Null
        $launcherCopy = Join-Path $tDir "AttackApp.exe"
        Copy-Item $LauncherBin $launcherCopy -Force
        $shellCopy = Join-Path $vDir "attack-app-shell.exe"
        Copy-Item $ShellBin $shellCopy -Force
        [System.IO.File]::WriteAllText("$tDir\updater\current", "1.0.0`n")
        $indexPath = Join-Path $appDir "index.html"
        [System.IO.File]::WriteAllText($indexPath, "<h1>Clean</h1>")
        $shellSha = (Get-FileHash $shellCopy -Algorithm SHA256).Hash.ToLowerInvariant()
        $indexSha = (Get-FileHash $indexPath -Algorithm SHA256).Hash.ToLowerInvariant()
        @{
            appId = "attack-app"
            version = "1.0.0"
            mode = "ultra-safe"
            assets = @{ "index.html" = $indexSha }
        } | ConvertTo-Json | Set-Content (Join-Path $appDir "wavical-manifest.json")
        @{
            appId = "attack-app"
            version = "1.0.0"
            shellExe = "attack-app-shell.exe"
            shellSha256 = $shellSha
            shellVersion = "1.2.2"
            shellCommit = "c111dab"
            mode = "ultra-safe"
        } | ConvertTo-Json | Set-Content (Join-Path $vDir "package.json")

        # Tamper asset
        [System.IO.File]::WriteAllText($indexPath, "<h1>Evil</h1>")
        $env:WAVICAL_HEADLESS_TEST = "1"
        $pAsset = Start-Process -FilePath $launcherCopy -Wait -PassThru -NoNewWindow
        Remove-Item Env:WAVICAL_HEADLESS_TEST -ErrorAction SilentlyContinue
        Add-CaseResult "Tampered asset (index.html)" "Refuse launch (non-zero exit)" "ExitCode=$($pAsset.ExitCode)" ($(if ($pAsset.ExitCode -ne 0) { "PASS" } else { "FAIL" }))

        # Restore asset, tamper shell
        [System.IO.File]::WriteAllText($indexPath, "<h1>Clean</h1>")
        Add-Content -Path $shellCopy -Value "TAMPER"
        $env:WAVICAL_HEADLESS_TEST = "1"
        $pShell = Start-Process -FilePath $launcherCopy -Wait -PassThru -NoNewWindow
        Remove-Item Env:WAVICAL_HEADLESS_TEST -ErrorAction SilentlyContinue
        Add-CaseResult "Tampered shell binary" "Refuse launch (non-zero exit)" "ExitCode=$($pShell.ExitCode)" ($(if ($pShell.ExitCode -ne 0) { "PASS" } else { "FAIL" }))
    }

    # 5. Installer-only / multi-user cases (run when -InstallerExe is supplied on VM)
    if ($InstallerExe -and (Test-Path $InstallerExe)) {
        $dlDir = Join-Path $WorkDir "Downloads"
        New-Item -ItemType Directory -Force $dlDir | Out-Null
        $dlInst = Join-Path $dlDir (Split-Path $InstallerExe -Leaf)
        Copy-Item $InstallerExe $dlInst -Force
        [System.IO.File]::WriteAllBytes((Join-Path $dlDir "version.dll"), [byte[]](0x4D, 0x5A, 0x00, 0x00))

        $specialInstDir = Join-Path $WorkDir "App & Test (日本語)"
        $instProc = Start-Process -FilePath $dlInst -ArgumentList @("/S", "/D=$specialInstDir") -Wait -PassThru
        Add-CaseResult "Installer in Downloads with planted version.dll + spaces/&/non-ASCII path" "Exit 0, installs cleanly" "ExitCode=$($instProc.ExitCode)" ($(if ($instProc.ExitCode -eq 0) { "PASS" } else { "FAIL" }))

        $uninst = Join-Path $specialInstDir "uninstall.exe"
        if (Test-Path $uninst) {
            $unProc = Start-Process -FilePath $uninst -ArgumentList @("/S", "/REMOVE_DATA=1") -Wait -PassThru
            Add-CaseResult "Silent uninstall after special-path install" "Exit 0, directory removed" "ExitCode=$($unProc.ExitCode), Exists=$(Test-Path $specialInstDir)" ($(if ($unProc.ExitCode -eq 0 -and -not (Test-Path $specialInstDir)) { "PASS" } else { "FAIL" }))
        }
    } else {
        Add-CaseResult "Installer in Downloads with planted version.dll" "Pass -InstallerExe on VM" "InstallerExe not provided" "MANUAL"
        Add-CaseResult "Upgrade and uninstall while running" "Pass -InstallerExe on VM" "InstallerExe not provided" "MANUAL"
        Add-CaseResult "Second Windows user write attempt to first user's install" "Access Denied by per-user %LOCALAPPDATA% ACL" "Requires 2nd Windows user session" "MANUAL"
    }
} finally {
    Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
}

Write-Host "`n=== WP8 Attack Bench Summary ==="
$Results | Format-Table -AutoSize
