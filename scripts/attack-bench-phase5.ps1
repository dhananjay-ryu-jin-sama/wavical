<#
.SYNOPSIS
Phase 5 WP8 Attack Bench script for Windows VM / local verification.

.DESCRIPTION
Tests launcher layout/integrity attacks, planted DLLs, junction escape, pointer traversal,
tampered shell and asset detection, and (when -InstallerExe is supplied) installer DLL planting,
special-character install paths, and running-app upgrade & uninstall behavior.

Prints EXPECTED / ACTUAL / PASS|FAIL|SKIP|MANUAL per case.
MANUAL and SKIP rows NEVER count as passes; any FAIL or SKIP exits non-zero.
#>
[CmdletBinding()]
param(
    [string]$LauncherBin = "",
    [string]$ShellBin = "",
    [string]$InstallerExe = "",
    [string]$UpgradeInstallerExe = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Results = New-Object System.Collections.Generic.List[object]

function Add-CaseResult {
    param(
        [string]$Case,
        [string]$Expected,
        [string]$Actual,
        [ValidateSet("PASS", "FAIL", "SKIP", "MANUAL")]
        [string]$Status
    )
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
    foreach ($c in @("$RepoRoot\target\release\wavical-shell.exe", "$RepoRoot\target\debug\wavical-shell.exe", "$RepoRoot\bin\wavical-shell.exe")) {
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
        $mkProc = Start-Process -FilePath "cmd.exe" -ArgumentList @("/c", "mklink", "/J", "`"$jDir\updater\versions\1.0.0`"", "`"$outside`"") -Wait -PassThru -NoNewWindow
        if ($mkProc.ExitCode -ne 0 -or -not (Test-Path "$jDir\updater\versions\1.0.0")) {
            Add-CaseResult "Junction swapped into versions\" "Refuse launch (non-zero exit)" "mklink /J failed (ExitCode=$($mkProc.ExitCode))" "SKIP"
        } else {
            $env:WAVICAL_HEADLESS_TEST = "1"
            $p = Start-Process -FilePath $launcherCopy -Wait -PassThru -NoNewWindow
            Remove-Item Env:WAVICAL_HEADLESS_TEST -ErrorAction SilentlyContinue
            if ($p.ExitCode -ne 0) {
                Add-CaseResult "Junction swapped into versions\" "Refuse launch (non-zero exit)" "ExitCode=$($p.ExitCode)" "PASS"
            } else {
                Add-CaseResult "Junction swapped into versions\" "Refuse launch (non-zero exit)" "ExitCode=0" "FAIL"
            }
        }
    } else {
        Add-CaseResult "Junction swapped into versions\" "Launcher binary available" "wavical-launcher.exe not found" "SKIP"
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
    } else {
        Add-CaseResult "current pointer traversal / absolute / UNC" "Launcher binary available" "wavical-launcher.exe not found" "SKIP"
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
            shellVersion = "1.3.0"
            shellCommit = "e2e"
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
    } else {
        Add-CaseResult "Tampered asset (index.html)" "Launcher and shell binaries available" "wavical-launcher.exe or wavical-shell.exe not found" "SKIP"
        Add-CaseResult "Tampered shell binary" "Launcher and shell binaries available" "wavical-launcher.exe or wavical-shell.exe not found" "SKIP"
    }

    # 5. Installer-only / running-app cases (run when -InstallerExe is supplied on VM)
    if ($InstallerExe -and (Test-Path $InstallerExe)) {
        $dlDir = Join-Path $WorkDir "Downloads"
        New-Item -ItemType Directory -Force $dlDir | Out-Null
        $dlInst = Join-Path $dlDir (Split-Path $InstallerExe -Leaf)
        Copy-Item $InstallerExe $dlInst -Force
        [System.IO.File]::WriteAllBytes((Join-Path $dlDir "version.dll"), [byte[]](0x4D, 0x5A, 0x00, 0x00))

        $specialInstDir = Join-Path $WorkDir "App & Test (日本語)"
        $instProc = Start-Process -FilePath $dlInst -ArgumentList @("/S", "/D=$specialInstDir") -Wait -PassThru
        Add-CaseResult "Installer in Downloads with planted version.dll + spaces/&/non-ASCII path" "Exit 0, installs cleanly" "ExitCode=$($instProc.ExitCode)" ($(if ($instProc.ExitCode -eq 0) { "PASS" } else { "FAIL" }))

        # Upgrade while running (if -UpgradeInstallerExe supplied; otherwise re-install same installer while running)
        $launcherInstalled = Get-ChildItem -Path $specialInstDir -Filter "*.exe" -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "uninstall.exe" } | Select-Object -First 1
        if ($instProc.ExitCode -eq 0 -and $launcherInstalled) {
            $null = Start-Process -FilePath $launcherInstalled.FullName -PassThru
            Start-Sleep -Seconds 2
            $upExe = if ($UpgradeInstallerExe -and (Test-Path $UpgradeInstallerExe)) { $UpgradeInstallerExe } else { $dlInst }
            $upProc = Start-Process -FilePath $upExe -ArgumentList @("/S", "/D=$specialInstDir") -Wait -PassThru
            Add-CaseResult "Upgrade while app is running" "Exit 0, closes running app and completes upgrade" "ExitCode=$($upProc.ExitCode)" ($(if ($upProc.ExitCode -eq 0) { "PASS" } else { "FAIL" }))
        } else {
            Add-CaseResult "Upgrade while app is running" "Installed launcher available" "Install failed or launcher missing" "SKIP"
        }

        # Uninstall while running
        $uninst = Join-Path $specialInstDir "uninstall.exe"
        if (Test-Path $uninst) {
            if ($launcherInstalled -and (Test-Path $launcherInstalled.FullName)) {
                $null = Start-Process -FilePath $launcherInstalled.FullName -PassThru
                Start-Sleep -Seconds 2
            }
            $unProc = Start-Process -FilePath $uninst -ArgumentList @("/S", "/REMOVE_DATA=1") -Wait -PassThru
            Start-Sleep -Seconds 2
            $removed = -not (Test-Path $specialInstDir)
            Add-CaseResult "Silent uninstall while app is running" "Exit 0, directory removed" "ExitCode=$($unProc.ExitCode), Removed=$removed" ($(if ($unProc.ExitCode -eq 0 -and $removed) { "PASS" } else { "FAIL" }))
        } else {
            Add-CaseResult "Silent uninstall while app is running" "uninstall.exe present" "uninstall.exe not found" "SKIP"
        }
    } else {
        Add-CaseResult "Installer in Downloads with planted version.dll + special path" "Pass -InstallerExe on VM" "InstallerExe not provided" "MANUAL"
        Add-CaseResult "Upgrade while app is running" "Pass -InstallerExe on VM" "InstallerExe not provided" "MANUAL"
        Add-CaseResult "Silent uninstall while app is running" "Pass -InstallerExe on VM" "InstallerExe not provided" "MANUAL"
    }

    # Always manual (requires 2nd Windows user account)
    Add-CaseResult "Second Windows user write attempt to first user's install" "Access Denied by per-user %LOCALAPPDATA% ACL" "Requires 2nd Windows user session" "MANUAL"
} finally {
    Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
}

$passCount   = @($Results | Where-Object { $_.Status -eq "PASS" }).Count
$failCount   = @($Results | Where-Object { $_.Status -eq "FAIL" }).Count
$skipCount   = @($Results | Where-Object { $_.Status -eq "SKIP" }).Count
$manualCount = @($Results | Where-Object { $_.Status -eq "MANUAL" }).Count

Write-Host "`n=== WP8 Attack Bench Summary ==="
$Results | Format-Table -AutoSize
Write-Host ("Counts: {0} PASS, {1} FAIL, {2} SKIP (not passed), {3} MANUAL (not passed)" -f $passCount, $failCount, $skipCount, $manualCount)

if ($failCount -gt 0 -or $skipCount -gt 0) {
    exit 1
}
exit 0
