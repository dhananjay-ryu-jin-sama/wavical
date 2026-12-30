<#
.SYNOPSIS
  Phase 5 / 5.5 Clean-PC End-to-End VM Verification Script (Windows PowerShell 5.1 only).

.DESCRIPTION
  Runs on a clean Windows PC with ONLY Windows PowerShell 5.1 (no Rust, Node, NSIS, or Visual
  Studio) against the self-contained bundle produced by `scripts\e2e-phase5-build.ps1`.

  At startup, prints:
    - Windows version (ProductName, DisplayVersion, CurrentBuild, UBR)
    - WebView2 Runtime version (HKLM WOW6432Node / HKLM / HKCU)
    - Whether `VCRUNTIME140.dll` exists in System32

  Then:
    1. Verifies bundle SHA-256 checksums (`SHA256SUMS.txt`) and starts a fixed-port PowerShell
       HTTP update server on `127.0.0.1:<Port>` (failing clearly if the port is already taken).
    2. Pre-install clean-state snapshot (`%LOCALAPPDATA%\Programs\<appId>`, Start Menu, HKCU).
    3. Local updater & rollback suite using the bundled launcher + test-hooks shell against the
       PowerShell HTTP server (1.0.0 boot, capability enforcement, signed 1.0.1 update + 4 extra
       starts, 1-byte tampered 1.0.2 refusal, wrong-key 1.0.2 refusal, crashing 1.0.3 2-strike
       rollback to 1.0.1, real launcher self-update 1.0.4 + `.exe.old` cleanup, portable in-place
       update + `data\` isolation).
    4. Production installer lifecycle using the REAL unmodified app with a REAL visible window:
       - Silent install 1.0.0, launch real app window (fail if window never appears), wait for
         `updater\health.json` to report `1.0.0` with `ready=true`.
       - Upgrade 1.0.0 -> 1.0.5 silently WHILE 1.0.0 is running; verify `current=1.0.5`,
         `previous=1.0.0`, and user data preserved.
       - Start upgraded 1.0.5 with a real window (fail if window never appears), wait for
         `health.json` `ready=true`, then close and start it 4 more times confirming the window
         appears every time and it stays on `1.0.5`.
       - Uninstall 1.0.5 silently while running (`/S /REMOVE_DATA=1`) and diff files, Start Menu
         shortcut, and HKCU Uninstall registry before vs. after.

  Every unexecuted step prints `[NOT RUN]` and causes a non-zero exit code.

.PARAMETER BundleDir
  Path to the folder created by `e2e-phase5-build.ps1`. Defaults to `$PSScriptRoot` when
  `bundle-meta.json` sits next to this script, or `<repo>\out\e2e-phase5-bundle`.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\e2e-phase5-vm.ps1
#>
param(
    [string]$BundleDir = ""
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

# ==============================================================================
# 0. Print target machine environment (Windows, WebView2, VCRUNTIME140.dll)
# ==============================================================================
function Write-MachineDiagnostics {
    Write-Host "=== Target Machine Diagnostics ===" -ForegroundColor Cyan
    Write-Host ("PowerShell Version: {0} ({1})" -f $PSVersionTable.PSVersion.ToString(), $PSVersionTable.PSEdition)

    try {
        $cv = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop
        $prodName = $cv.ProductName
        $buildNum = $cv.CurrentBuild
        if (-not $buildNum) { $buildNum = $cv.CurrentBuildNumber }
        $ubr = $cv.UBR
        $dispVer = $cv.DisplayVersion
        if (-not $dispVer) { $dispVer = $cv.ReleaseId }
        $buildInt = 0
        [void][int]::TryParse([string]$buildNum, [ref]$buildInt)
        $osHint = if ($buildInt -ge 22000 -and $prodName -like "*Windows 10*") { " (Windows 11 build $buildInt)" } else { "" }
        Write-Host ("Windows Version:    {0}{1} {2} (Build {3}.{4}; CLR={5})" -f $prodName, $osHint, $dispVer, $buildNum, $ubr, [System.Environment]::OSVersion.VersionString)
    } catch {
        Write-Host ("Windows Version:    {0} (registry lookup failed: {1})" -f [System.Environment]::OSVersion.VersionString, $_.Exception.Message)
    }

    $wv2Guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    $wv2Locations = @(
        @{ Label = "HKLM WOW6432Node"; Path = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$wv2Guid" },
        @{ Label = "HKLM Native";      Path = "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$wv2Guid" },
        @{ Label = "HKCU";             Path = "HKCU:\Software\Microsoft\EdgeUpdate\Clients\$wv2Guid" }
    )
    $wv2Found = $null
    foreach ($loc in $wv2Locations) {
        try {
            $props = Get-ItemProperty -Path $loc.Path -ErrorAction Stop
            $pv = [string]$props.pv
            if ($pv -and $pv.Trim() -ne "" -and $pv.Trim() -ne "0.0.0.0") {
                $wv2Found = ("{0} ({1})" -f $pv.Trim(), $loc.Label)
                break
            }
        } catch {
            # Not in this hive
        }
    }
    if ($wv2Found) {
        Write-Host ("WebView2 Version:   {0}" -f $wv2Found)
    } else {
        Write-Host "WebView2 Version:   NOT INSTALLED" -ForegroundColor Yellow
    }

    $sys32 = Join-Path $env:SystemRoot "System32"
    $vc140 = Join-Path $sys32 "VCRUNTIME140.dll"
    $vc140_1 = Join-Path $sys32 "VCRUNTIME140_1.dll"
    $hasVc140 = Test-Path -LiteralPath $vc140
    $hasVc140_1 = Test-Path -LiteralPath $vc140_1
    $vcStatus = if ($hasVc140) { "YES ($vc140)" } else { "NO (missing in System32)" }
    $vc1Status = if ($hasVc140_1) { "YES" } else { "NO" }
    Write-Host ("VCRUNTIME140.dll:   {0} [VCRUNTIME140_1.dll: {1}]" -f $vcStatus, $vc1Status)
    Write-Host ""
}

Write-MachineDiagnostics

# ==============================================================================
# Step registry (strict PASS / FAIL / NOT RUN tracking)
# ==============================================================================
$script:ExpectedSteps = @(
    "Verify bundle SHA-256 checksums and start PowerShell HTTP update server",
    "Pre-install clean state snapshot",
    "Install 1.0.0 and start via real launcher",
    "Installed app enforces granted (core.ping) and denied (core.echo) capabilities",
    "Serve signed 1.0.1 update, apply, restart via launcher, confirm running version 1.0.1",
    "Start 1.0.1 four more times and confirm it stays on 1.0.1",
    "Refuse 1-byte tampered 1.0.2 payload while 1.0.1 keeps running",
    "Refuse wrong-key 1.0.2 manifest while 1.0.1 keeps running",
    "Install crashing 1.0.3 and confirm automatic rollback to 1.0.1",
    "Real launcher self-update to 1.0.4 updates launcher exe and cleans .exe.old",
    "Portable in-place update 1.0.0 -> 1.0.1 and data\ isolation",
    "Silent install production 1.0.0, show real window, and wait for health.json 1.0.0 ready=true",
    "Upgrade 1.0.0 -> 1.0.5 while production app is running",
    "Start upgraded 1.0.5 with real window, wait for ready=true, then close and start 4 more times staying on 1.0.5",
    "Uninstall 1.0.5 while app is running and verify file/shortcut/HKCU diff clean"
)

$script:StepResults = [ordered]@{}
foreach ($step in $script:ExpectedSteps) {
    $script:StepResults[$step] = @{ Status = "NOT RUN"; Detail = "Step did not execute" }
}

function Set-StepResult {
    param(
        [string]$Name,
        [ValidateSet("PASS", "FAIL", "NOT RUN")]
        [string]$Status,
        [string]$Detail = ""
    )
    $script:StepResults[$Name] = @{ Status = $Status; Detail = $Detail }
    $color = switch ($Status) {
        "PASS"    { "Green" }
        "FAIL"    { "Red" }
        "NOT RUN" { "Yellow" }
    }
    $suffix = if ($Detail) { " :: $Detail" } else { "" }
    Write-Host "[$Status] $Name$suffix" -ForegroundColor $color
}

function Test-PathSafe {
    param([string]$Path)
    try {
        return (Test-Path -LiteralPath $Path -ErrorAction Stop)
    } catch {
        return $null
    }
}

function Get-FileSha256Hex {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        try {
            $hash = $sha.ComputeHash($fs)
            return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
        } finally {
            $fs.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

# ==============================================================================
# Pure Windows PowerShell 5.1 HTTP static file server (TcpListener + Runspace)
# ==============================================================================
function Start-PowerShellUpdateServer {
    param(
        [string]$RootDir,
        [int]$Port
    )
    $resolvedRoot = (Resolve-Path -LiteralPath $RootDir).Path
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $Port)
    try {
        $listener.Start()
    } catch {
        throw ("Fixed update server port {0} on 127.0.0.1 is already in use or cannot be bound ({1}). Close the process listening on port {0} (or rebuild the bundle with -Port <other>) and re-run." -f $Port, $_.Exception.Message)
    }

    $runspace = [runspacefactory]::CreateRunspace()
    $runspace.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $runspace

    [void]$ps.AddScript({
        param($Listener, $Root)
        $rootFull = [System.IO.Path]::GetFullPath($Root)
        if (-not $rootFull.EndsWith([System.IO.Path]::DirectorySeparatorChar.ToString())) {
            $rootFull = $rootFull + [System.IO.Path]::DirectorySeparatorChar
        }

        function Send-HttpResponse {
            param($Stream, [int]$Code, [string]$Reason, [string]$ContentType, [byte[]]$Body, [bool]$HeadOnly)
            $len = if ($Body) { $Body.Length } else { 0 }
            $header = "HTTP/1.1 $Code $Reason`r`nContent-Type: $ContentType`r`nContent-Length: $len`r`nConnection: close`r`n`r`n"
            $hdrBytes = [System.Text.Encoding]::ASCII.GetBytes($header)
            $Stream.Write($hdrBytes, 0, $hdrBytes.Length)
            if ((-not $HeadOnly) -and $Body -and $Body.Length -gt 0) {
                $Stream.Write($Body, 0, $Body.Length)
            }
            $Stream.Flush()
        }

        while ($true) {
            $client = $null
            try {
                $client = $Listener.AcceptTcpClient()
            } catch {
                break
            }
            try {
                $client.ReceiveTimeout = 5000
                $client.SendTimeout = 30000
                $stream = $client.GetStream()
                $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::ASCII, $false, 4096, $true)
                $reqLine = $reader.ReadLine()
                if (-not $reqLine) {
                    continue
                }
                # Drain headers until blank line
                $hdrCount = 0
                while ($hdrCount -lt 128) {
                    $line = $reader.ReadLine()
                    if ($null -eq $line -or $line -eq "") { break }
                    $hdrCount++
                }

                $parts = $reqLine.Split(' ')
                if ($parts.Length -lt 2) {
                    Send-HttpResponse -Stream $stream -Code 400 -Reason "Bad Request" -ContentType "text/plain" -Body ([byte[]]@()) -HeadOnly $false
                    continue
                }
                $method = $parts[0].ToUpperInvariant()
                $rawTarget = $parts[1]
                if ($method -ne "GET" -and $method -ne "HEAD") {
                    Send-HttpResponse -Stream $stream -Code 405 -Reason "Method Not Allowed" -ContentType "text/plain" -Body ([byte[]]@()) -HeadOnly $false
                    continue
                }
                $qIdx = $rawTarget.IndexOf('?')
                if ($qIdx -ge 0) { $rawTarget = $rawTarget.Substring(0, $qIdx) }
                $decoded = [System.Uri]::UnescapeDataString($rawTarget).TrimStart('/')
                $relPath = $decoded -replace '/', '\'
                $candidate = [System.IO.Path]::GetFullPath((Join-Path $rootFull $relPath))

                if (-not $candidate.StartsWith($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
                    Send-HttpResponse -Stream $stream -Code 403 -Reason "Forbidden" -ContentType "text/plain" -Body ([byte[]]@()) -HeadOnly ($method -eq "HEAD")
                    continue
                }
                if (-not [System.IO.File]::Exists($candidate)) {
                    Send-HttpResponse -Stream $stream -Code 404 -Reason "Not Found" -ContentType "text/plain" -Body ([byte[]]@()) -HeadOnly ($method -eq "HEAD")
                    continue
                }

                $bytes = [System.IO.File]::ReadAllBytes($candidate)
                $ctype = if ($candidate.EndsWith(".json", [System.StringComparison]::OrdinalIgnoreCase)) {
                    "application/json"
                } elseif ($candidate.EndsWith(".sig", [System.StringComparison]::OrdinalIgnoreCase)) {
                    "text/plain"
                } else {
                    "application/octet-stream"
                }
                Send-HttpResponse -Stream $stream -Code 200 -Reason "OK" -ContentType $ctype -Body $bytes -HeadOnly ($method -eq "HEAD")
            } catch {
                # Ignore transient per-client disconnect errors
            } finally {
                if ($client) {
                    try { $client.Close() } catch {}
                }
            }
        }
    }).AddArgument($listener).AddArgument($resolvedRoot)

    $asyncHandle = $ps.BeginInvoke()
    return [PSCustomObject]@{
        Listener    = $listener
        Runspace    = $runspace
        PowerShell  = $ps
        AsyncHandle = $asyncHandle
        Port        = $Port
        BaseUrl     = "http://127.0.0.1:$Port"
    }
}

function Stop-PowerShellUpdateServer {
    param($Server)
    if (-not $Server) { return }
    try { $Server.Listener.Stop() } catch {}
    try { $Server.PowerShell.Stop() } catch {}
    try { $Server.PowerShell.Dispose() } catch {}
    try { $Server.Runspace.Close() } catch {}
    try { $Server.Runspace.Dispose() } catch {}
}

# ==============================================================================
# Helper functions for local test-hooks scenarios and real production windows
# ==============================================================================
function Invoke-LauncherScenario {
    param(
        [string]$LauncherExe,
        [string]$LocalAppData,
        [string]$Scenario,
        [string]$ResultPath,
        [string]$ManifestUrlOverride = "",
        [hashtable]$ExtraEnv = @{},
        [int]$TimeoutSec = 25,
        [string]$WaitForScenario = "",
        [string]$WaitForVersion = ""
    )
    if (Test-Path -LiteralPath $ResultPath) { Remove-Item -LiteralPath $ResultPath -Force }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $LauncherExe
    $psi.WorkingDirectory = Split-Path -Path $LauncherExe -Parent
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.EnvironmentVariables["LOCALAPPDATA"] = $LocalAppData
    $psi.EnvironmentVariables["WAVICAL_HEADLESS_TEST"] = "1"
    $psi.EnvironmentVariables["WAVICAL_TEST_UPDATER_SCENARIO"] = $Scenario
    $psi.EnvironmentVariables["WAVICAL_TEST_UPDATER_RESULT"] = $ResultPath
    if ($ManifestUrlOverride) {
        $psi.EnvironmentVariables["WAVICAL_TEST_UPDATER_MANIFEST_URL_OVERRIDE"] = $ManifestUrlOverride
    }
    foreach ($k in $ExtraEnv.Keys) {
        $psi.EnvironmentVariables[$k] = [string]$ExtraEnv[$k]
    }
    $p = [System.Diagnostics.Process]::Start($psi)
    [void]$p.WaitForExit(15000)
    if ($p.ExitCode -ne 0) {
        throw "Launcher exited $($p.ExitCode) for scenario '$Scenario'"
    }

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $ResultPath) {
            try {
                $raw = Get-Content -Raw -LiteralPath $ResultPath -ErrorAction Stop
                $json = $raw | ConvertFrom-Json -ErrorAction Stop
                $matchScenario = (-not $WaitForScenario) -or ($json.scenario -eq $WaitForScenario)
                $matchVersion = (-not $WaitForVersion) -or ($json.installedVersion -eq $WaitForVersion)
                if ($matchScenario -and $matchVersion) {
                    return $json
                }
            } catch {
                # still writing
            }
        }
        Start-Sleep -Milliseconds 50
    }
    $last = if (Test-Path -LiteralPath $ResultPath) { Get-Content -Raw -LiteralPath $ResultPath -ErrorAction SilentlyContinue } else { "<missing>" }
    throw "Timed out waiting for report '$ResultPath' (scenario=$Scenario, last=$last)"
}

function Invoke-LauncherCrashRun {
    param([string]$LauncherExe, [string]$LocalAppData)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $LauncherExe
    $psi.WorkingDirectory = Split-Path -Path $LauncherExe -Parent
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.EnvironmentVariables["LOCALAPPDATA"] = $LocalAppData
    $psi.EnvironmentVariables["WAVICAL_HEADLESS_TEST"] = "1"
    $psi.EnvironmentVariables["WAVICAL_TEST_READINESS_SCENARIO"] = "crash"
    $p = [System.Diagnostics.Process]::Start($psi)
    [void]$p.WaitForExit(15000)
    Start-Sleep -Milliseconds 350
}

function Start-ProductionAppAndWaitForWindow {
    param(
        [string]$LauncherExe,
        [string]$ShellProcessName,
        [int]$WindowTimeoutSec = 25
    )
    # Launch the real unmodified app with a real GUI window (no WAVICAL_HEADLESS_TEST!)
    $null = Start-Process -FilePath $LauncherExe -WorkingDirectory (Split-Path -Path $LauncherExe -Parent) -PassThru
    $deadline = (Get-Date).AddSeconds($WindowTimeoutSec)
    $lastProc = $null
    while ((Get-Date) -lt $deadline) {
        $procs = @(Get-Process -Name $ShellProcessName -ErrorAction SilentlyContinue)
        foreach ($pr in $procs) {
            $lastProc = $pr
            try {
                $pr.Refresh()
                if ($pr.MainWindowHandle -ne [IntPtr]::Zero) {
                    return $pr
                }
            } catch {
                # Process may have exited
            }
        }
        Start-Sleep -Milliseconds 200
    }
    if ($lastProc) {
        throw "Production shell process '$ShellProcessName' (PID=$($lastProc.Id)) started, but its real window never appeared within ${WindowTimeoutSec}s (MainWindowHandle=0)"
    }
    throw "Production shell process '$ShellProcessName' never started and its real window never appeared within ${WindowTimeoutSec}s"
}

function Wait-ForHealthReady {
    param(
        [string]$HealthPath,
        [string]$ExpectedVersion,
        [int]$TimeoutSec = 30
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $lastRaw = "<missing>"
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $HealthPath) {
            try {
                $raw = Get-Content -Raw -LiteralPath $HealthPath -ErrorAction Stop
                $lastRaw = $raw.Trim()
                $h = $raw | ConvertFrom-Json -ErrorAction Stop
                if ($h.activeVersion -eq $ExpectedVersion -and $h.ready -eq $true) {
                    return $h
                }
            } catch {
                # still writing
            }
        }
        Start-Sleep -Milliseconds 250
    }
    throw "Timed out after ${TimeoutSec}s waiting for '$HealthPath' to report activeVersion='$ExpectedVersion' and ready=true (last=$lastRaw)"
}

# Registry locations where Windows itself records programs that were run. No installer or app
# code writes here, and Windows keeps them after any app is uninstalled. Keep this list narrow:
# anything not matched is treated as a leftover from Wavical and fails the test.
$script:WindowsOwnedRegPatterns = @(
    '\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache$',
    '\\Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant(\\|$)',
    '\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage(\\|$)',
    '\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist(\\|$)',
    '\\Software\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings(\\|$)',
    '\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore(\\|$)',
    '\\Software\\Microsoft\\DirectInput(\\|$)',
    '\\System\\GameConfigStore(\\|$)'
)

# Return "key" / "key :: value" entries of a .reg export that mention $AppId.
function Get-RegAppEntries {
    param([string]$RegPath, [string]$AppId)
    $needle = [regex]::Escape($AppId)
    $key = ""
    foreach ($line in [System.IO.File]::ReadLines($RegPath)) {
        if ($line.StartsWith("[")) {
            $key = $line.Trim().TrimStart("[").TrimEnd("]")
            if ($key -match $needle) { $key }
        } elseif ($line -match $needle) {
            "$key :: $line"
        }
    }
}

# Compare two .reg exports; split new entries into Windows-owned traces and real leftovers.
function Compare-RegAppEntries {
    param([string]$BeforePath, [string]$AfterPath, [string]$AppId)
    $before = @(Get-RegAppEntries -RegPath $BeforePath -AppId $AppId)
    $new = @(Get-RegAppEntries -RegPath $AfterPath -AppId $AppId | Where-Object { $before -notcontains $_ })
    $traces = @()
    $leftovers = @()
    foreach ($entry in $new) {
        $entryKey = ($entry -split ' :: ', 2)[0]
        $owned = $false
        foreach ($pattern in $script:WindowsOwnedRegPatterns) {
            if ($entryKey -match $pattern) { $owned = $true; break }
        }
        if ($owned) { $traces += $entry } else { $leftovers += $entry }
    }
    return @{ Traces = $traces; Leftovers = $leftovers }
}

function Write-ShellLogTail {
    param(
        [string]$LogPath,
        [int]$Lines = 40
    )
    Write-Host ("--- Last {0} lines of shell log ({1}) ---" -f $Lines, $LogPath) -ForegroundColor Yellow
    if ($LogPath -and (Test-Path -LiteralPath $LogPath)) {
        try {
            $tail = Get-Content -LiteralPath $LogPath -Tail $Lines -ErrorAction Stop
            foreach ($line in $tail) {
                Write-Host "  $line" -ForegroundColor DarkYellow
            }
        } catch {
            Write-Host ("  <failed to read shell log: {0}>" -f $_.Exception.Message) -ForegroundColor DarkYellow
        }
    } else {
        Write-Host "  <shell log not found>" -ForegroundColor DarkYellow
    }
    Write-Host "--- End shell log ---" -ForegroundColor Yellow
}

function Close-ProductionAppGracefully {
    param(
        [System.Diagnostics.Process]$ShellProc,
        [string]$ShellProcessName,
        [int]$CloseTimeoutMs = 10000
    )
    if ($ShellProc -and -not $ShellProc.HasExited) {
        try {
            [void]$ShellProc.CloseMainWindow()
            [void]$ShellProc.WaitForExit($CloseTimeoutMs)
        } catch {}
    }
    $remaining = @(Get-Process -Name $ShellProcessName -ErrorAction SilentlyContinue)
    foreach ($rem in $remaining) {
        try {
            [void]$rem.CloseMainWindow()
            if (-not $rem.WaitForExit(3000)) {
                Stop-Process -Id $rem.Id -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
    $waitGone = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $waitGone) {
        if (-not (Get-Process -Name $ShellProcessName -ErrorAction SilentlyContinue)) {
            break
        }
        Start-Sleep -Milliseconds 150
    }
    Start-Sleep -Milliseconds 250
}

# ==============================================================================
# Resolve bundle directory and load metadata
# ==============================================================================
if (-not $BundleDir) {
    $hereMeta = Join-Path $PSScriptRoot "bundle-meta.json"
    if (Test-Path -LiteralPath $hereMeta) {
        $BundleDir = $PSScriptRoot
    } else {
        $parentDir = Split-Path -Path $PSScriptRoot -Parent
        $BundleDir = Join-Path $parentDir "out\e2e-phase5-bundle"
    }
}
if (-not (Test-Path -LiteralPath $BundleDir)) {
    throw "E2E bundle directory not found at '$BundleDir'. Run scripts\e2e-phase5-build.ps1 on your dev PC first."
}
$BundleDir = (Resolve-Path -LiteralPath $BundleDir).Path
$metaPath = Join-Path $BundleDir "bundle-meta.json"
$sumsPath = Join-Path $BundleDir "SHA256SUMS.txt"
if (-not (Test-Path -LiteralPath $metaPath)) {
    throw "Missing bundle-meta.json in '$BundleDir'"
}
if (-not (Test-Path -LiteralPath $sumsPath)) {
    throw "Missing SHA256SUMS.txt in '$BundleDir'"
}

$meta = Get-Content -Raw -LiteralPath $metaPath | ConvertFrom-Json
$appId = [string]$meta.appId
$appName = [string]$meta.appName
$fixedPort = [int]$meta.port
$launcherV2Sha = [string]$meta.launcherV2Sha256

$bundleLauncherV1 = Join-Path $BundleDir "bins\wavical-launcher.exe"
$bundleInitialStd = Join-Path $BundleDir "initial\e2e-1.0.0"
$bundleInitialPort = Join-Path $BundleDir "initial\portable-1.0.0"
$bundleUpdatesDir = Join-Path $BundleDir "updates"
$setup100 = Join-Path $BundleDir ([string]$meta.setup100RelPath)
$setup105 = Join-Path $BundleDir ([string]$meta.setup105RelPath)

$workRoot = Join-Path $env:TEMP ("wavical-e2e-vm-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$prodInstallDir = Join-Path $env:LOCALAPPDATA ("Programs\$appId")
$startMenuLnk = Join-Path $env:APPDATA ("Microsoft\Windows\Start Menu\Programs\$appName.lnk")
$beforeReg = Join-Path $workRoot "hkcu-before.reg"
$afterReg = Join-Path $workRoot "hkcu-after.reg"
$httpServer = $null

New-Item -ItemType Directory -Force -Path $workRoot | Out-Null

try {
    Write-Host "=== Wavical Phase 5 / 5.5 Clean-PC E2E Verification ===" -ForegroundColor Cyan
    Write-Host "Bundle dir:  $BundleDir"
    Write-Host "Work dir:    $workRoot"
    Write-Host "Fixed port:  $fixedPort"
    Write-Host "Git commit:  $($meta.gitCommit) (built $($meta.builtAtUtc))"
    Write-Host ""

    # 1. Verify bundle SHA-256 checksums and start fixed-port PowerShell HTTP update server
    $hashErrors = New-Object System.Collections.Generic.List[string]
    $checkedCount = 0
    foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
        $trimmed = $line.Trim()
        if (-not $trimmed) { continue }
        if ($trimmed -match '^([0-9a-fA-F]{64})\s+(.+)$') {
            $expectedHash = $Matches[1].ToLowerInvariant()
            $relFile = $Matches[2].Trim()
            $fullFile = Join-Path $BundleDir $relFile
            if (-not (Test-Path -LiteralPath $fullFile)) {
                $hashErrors.Add("missing: $relFile")
            } else {
                $actualHash = Get-FileSha256Hex $fullFile
                if ($actualHash -ne $expectedHash) {
                    $hashErrors.Add("hash mismatch: $relFile")
                }
            }
            $checkedCount++
        }
    }
    if ($hashErrors.Count -gt 0 -or $checkedCount -eq 0) {
        $detail = if ($hashErrors.Count -gt 0) { $hashErrors -join "; " } else { "SHA256SUMS.txt was empty" }
        Set-StepResult "Verify bundle SHA-256 checksums and start PowerShell HTTP update server" "FAIL" $detail
        throw "Bundle verification failed: $detail"
    }

    try {
        $httpServer = Start-PowerShellUpdateServer -RootDir $bundleUpdatesDir -Port $fixedPort
    } catch {
        Set-StepResult "Verify bundle SHA-256 checksums and start PowerShell HTTP update server" "FAIL" $_.Exception.Message
        throw
    }

    $srvBase = $httpServer.BaseUrl
    # Smoke-check the PowerShell update server via .NET WebClient (avoids PS 5.1 Invoke-WebRequest progress-bar console crashes)
    $wc = New-Object System.Net.WebClient
    try {
        $probeBody = $wc.DownloadString("$srvBase/1.0.1/manifest.json")
    } finally {
        $wc.Dispose()
    }
    if (-not $probeBody -or $probeBody.Trim().Length -eq 0) {
        Set-StepResult "Verify bundle SHA-256 checksums and start PowerShell HTTP update server" "FAIL" "Empty probe response from $srvBase/1.0.1/manifest.json"
        throw "PowerShell update server probe failed"
    }
    Set-StepResult "Verify bundle SHA-256 checksums and start PowerShell HTTP update server" "PASS" "$checkedCount files verified; listening on $srvBase"

    # 2. Pre-install clean state snapshot
    $regBeforeOk = $true
    $regProc = Start-Process -FilePath "reg.exe" -ArgumentList @("export", "HKCU", "`"$beforeReg`"", "/y") -Wait -PassThru -NoNewWindow
    if ($regProc.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $beforeReg)) { $regBeforeOk = $false }
    $instExists = Test-PathSafe $prodInstallDir
    $lnkExists = Test-PathSafe $startMenuLnk
    if ($null -eq $instExists -or $null -eq $lnkExists) {
        Set-StepResult "Pre-install clean state snapshot" "NOT RUN" "Access denied inspecting %LOCALAPPDATA%\Programs or Start Menu"
    } elseif ((-not $instExists) -and (-not $lnkExists) -and $regBeforeOk) {
        Set-StepResult "Pre-install clean state snapshot" "PASS"
    } elseif ($instExists -or $lnkExists) {
        Set-StepResult "Pre-install clean state snapshot" "FAIL" "Existing install or Start Menu shortcut found"
    } else {
        Set-StepResult "Pre-install clean state snapshot" "FAIL" "reg export HKCU failed"
    }

    # Prepare local-server E2E install root from pre-built initial\e2e-1.0.0
    $e2eInstall = Join-Path $workRoot "e2e-install"
    $e2eAppData = Join-Path $workRoot "e2e-localappdata"
    $e2eVersionsDir = Join-Path $e2eInstall "updater\versions"
    New-Item -ItemType Directory -Force -Path $e2eVersionsDir, $e2eAppData | Out-Null
    $e2eLauncher = Join-Path $e2eInstall "$appName.exe"
    Copy-Item -LiteralPath $bundleLauncherV1 -Destination $e2eLauncher -Force
    Copy-Item -LiteralPath $bundleInitialStd -Destination (Join-Path $e2eVersionsDir "1.0.0") -Recurse -Force
    Write-Utf8NoBom -Path (Join-Path $e2eInstall "updater\current") -Text "1.0.0`n"
    Write-Utf8NoBom -Path (Join-Path $e2eInstall "updater\rollout-bucket") -Text "0`n"

    # 3. Install 1.0.0 and start via real launcher
    $r100 = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "boot-ready" -ResultPath (Join-Path $workRoot "r100.json")
    $h100 = Get-Content -Raw -LiteralPath (Join-Path $e2eInstall "updater\health.json") | ConvertFrom-Json
    if ($r100.installedVersion -eq "1.0.0" -and $h100.activeVersion -eq "1.0.0" -and $h100.ready -eq $true) {
        Set-StepResult "Install 1.0.0 and start via real launcher" "PASS" "running=1.0.0 ready=true"
    } else {
        Set-StepResult "Install 1.0.0 and start via real launcher" "FAIL" "installedVersion=$($r100.installedVersion) ready=$($h100.ready)"
    }

    # 4. Granted (core.ping) and denied (core.echo) capability check inside installed app
    $rCap = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "capability-check" -ResultPath (Join-Path $workRoot "rcap.json") -ExtraEnv @{ "WAVICAL_CAPABILITIES" = "core.echo" }
    $pingOk = ($rCap.grantedPing.ok -eq $true)
    $echoDenied = ($rCap.deniedEcho.ok -eq $false)
    if ($pingOk -and $echoDenied) {
        Set-StepResult "Installed app enforces granted (core.ping) and denied (core.echo) capabilities" "PASS" "core.ping=ok core.echo=denied even with WAVICAL_CAPABILITIES"
    } else {
        Set-StepResult "Installed app enforces granted (core.ping) and denied (core.echo) capabilities" "FAIL" "pingOk=$pingOk echoDenied=$echoDenied"
    }

    # 5. Serve signed 1.0.1 update -> apply + restart via real launcher -> confirm running version 1.0.1
    $r101 = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "apply-and-restart" -ResultPath (Join-Path $workRoot "r101.json") -ManifestUrlOverride "$srvBase/1.0.1/manifest.json" -WaitForScenario "boot-ready" -WaitForVersion "1.0.1"
    $curr101 = (Get-Content -Raw -LiteralPath (Join-Path $e2eInstall "updater\current")).Trim()
    $h101 = Get-Content -Raw -LiteralPath (Join-Path $e2eInstall "updater\health.json") | ConvertFrom-Json
    if ($r101.installedVersion -eq "1.0.1" -and $curr101 -eq "1.0.1" -and $h101.ready -eq $true) {
        Set-StepResult "Serve signed 1.0.1 update, apply, restart via launcher, confirm running version 1.0.1" "PASS" "running=1.0.1 ready=true"
    } else {
        Set-StepResult "Serve signed 1.0.1 update, apply, restart via launcher, confirm running version 1.0.1" "FAIL" "running=$($r101.installedVersion) current=$curr101 ready=$($h101.ready)"
    }

    # 6. Start 1.0.1 four more consecutive times and confirm it stays on 1.0.1
    $fourOk = $true
    $fourDetail = ""
    for ($i = 1; $i -le 4; $i++) {
        $rN = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "boot-ready" -ResultPath (Join-Path $workRoot "r101-start-$i.json")
        $cN = (Get-Content -Raw -LiteralPath (Join-Path $e2eInstall "updater\current")).Trim()
        if ($rN.installedVersion -ne "1.0.1" -or $cN -ne "1.0.1") {
            $fourOk = $false
            $fourDetail = "start #$i got running=$($rN.installedVersion) current=$cN"
            break
        }
    }
    if ($fourOk) {
        Set-StepResult "Start 1.0.1 four more times and confirm it stays on 1.0.1" "PASS" "4/4 launches stayed on 1.0.1"
    } else {
        Set-StepResult "Start 1.0.1 four more times and confirm it stays on 1.0.1" "FAIL" $fourDetail
    }

    # 7. Refuse 1-byte tampered 1.0.2 payload while 1.0.1 keeps running
    $rTamper = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "manual-check" -ResultPath (Join-Path $workRoot "rtamper.json") -ManifestUrlOverride "$srvBase/1.0.2-tampered/manifest.json"
    $rAfterTamper = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "boot-ready" -ResultPath (Join-Path $workRoot "raftertamper.json")
    if ($rTamper.response.ok -eq $false -and $rTamper.pendingExists -eq $false -and $rAfterTamper.installedVersion -eq "1.0.1") {
        Set-StepResult "Refuse 1-byte tampered 1.0.2 payload while 1.0.1 keeps running" "PASS"
    } else {
        Set-StepResult "Refuse 1-byte tampered 1.0.2 payload while 1.0.1 keeps running" "FAIL" "resp.ok=$($rTamper.response.ok) pending=$($rTamper.pendingExists) running=$($rAfterTamper.installedVersion)"
    }

    # 8. Refuse wrong-key 1.0.2 manifest while 1.0.1 keeps running
    $rWrongKey = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "manual-check" -ResultPath (Join-Path $workRoot "rwrongkey.json") -ManifestUrlOverride "$srvBase/1.0.2-wrong-key/manifest.json"
    $rAfterWrong = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "boot-ready" -ResultPath (Join-Path $workRoot "rafterwrong.json")
    if ($rWrongKey.response.ok -eq $false -and $rWrongKey.pendingExists -eq $false -and $rAfterWrong.installedVersion -eq "1.0.1") {
        Set-StepResult "Refuse wrong-key 1.0.2 manifest while 1.0.1 keeps running" "PASS"
    } else {
        Set-StepResult "Refuse wrong-key 1.0.2 manifest while 1.0.1 keeps running" "FAIL" "resp.ok=$($rWrongKey.response.ok) pending=$($rWrongKey.pendingExists) running=$($rAfterWrong.installedVersion)"
    }

    # 9. Install crashing 1.0.3 and confirm automatic rollback to 1.0.1
    $rStage103 = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "manual-check" -ResultPath (Join-Path $workRoot "rstage103.json") -ManifestUrlOverride "$srvBase/1.0.3-crash/manifest.json"
    if ($rStage103.pendingExists -ne $true) { throw "1.0.3 failed to stage" }
    Invoke-LauncherCrashRun -LauncherExe $e2eLauncher -LocalAppData $e2eAppData
    Invoke-LauncherCrashRun -LauncherExe $e2eLauncher -LocalAppData $e2eAppData
    $rRollback = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "boot-ready" -ResultPath (Join-Path $workRoot "rrollback.json")
    $currAfterRb = (Get-Content -Raw -LiteralPath (Join-Path $e2eInstall "updater\current")).Trim()
    if ($rRollback.installedVersion -eq "1.0.1" -and $currAfterRb -eq "1.0.1") {
        Set-StepResult "Install crashing 1.0.3 and confirm automatic rollback to 1.0.1" "PASS" "rolled back to 1.0.1 after 2 crashes"
    } else {
        Set-StepResult "Install crashing 1.0.3 and confirm automatic rollback to 1.0.1" "FAIL" "running=$($rRollback.installedVersion) current=$currAfterRb"
    }

    # 10. Real launcher self-update to 1.0.4 (distinct v2 launcher binary + launcherVersion=2)
    $r104 = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "apply-and-restart" -ResultPath (Join-Path $workRoot "r104.json") -ManifestUrlOverride "$srvBase/1.0.4-launcher-v2/manifest.json" -WaitForScenario "boot-ready" -WaitForVersion "1.0.4"
    $actualLauncherSha = Get-FileSha256Hex $e2eLauncher
    $oldLeftover = Test-Path -LiteralPath (Join-Path $e2eInstall "$appName.exe.old")
    $e2eLogPath = Join-Path $e2eAppData "Wavical\apps\$appId\logs\shell.log"
    $hasSelfReplacedLog = (Test-Path -LiteralPath $e2eLogPath) -and ((Get-Content -Raw -LiteralPath $e2eLogPath) -match "launcher\.self_replaced")
    if ($r104.installedVersion -eq "1.0.4" -and $actualLauncherSha -eq $launcherV2Sha -and (-not $oldLeftover) -and $hasSelfReplacedLog) {
        Set-StepResult "Real launcher self-update to 1.0.4 updates launcher exe and cleans .exe.old" "PASS" "running=1.0.4 launcher_sha=updated old_cleaned=true"
    } else {
        Set-StepResult "Real launcher self-update to 1.0.4 updates launcher exe and cleans .exe.old" "FAIL" "running=$($r104.installedVersion) shaMatch=$($actualLauncherSha -eq $launcherV2Sha) oldLeftover=$oldLeftover logFound=$hasSelfReplacedLog"
    }

    # 11. Portable in-place update 1.0.0 -> 1.0.1 + data\ isolation check
    $portRoot = Join-Path $workRoot "Portable With Spaces"
    $portIgnoredAppData = Join-Path $workRoot "portable-ignored-localappdata"
    $portVersionsDir = Join-Path $portRoot "updater\versions"
    New-Item -ItemType Directory -Force -Path $portVersionsDir | Out-Null
    $portLauncher = Join-Path $portRoot "$appName.exe"
    Copy-Item -LiteralPath $bundleLauncherV1 -Destination $portLauncher -Force
    Write-Utf8NoBom -Path (Join-Path $portRoot "portable.flag") -Text ""
    Copy-Item -LiteralPath $bundleInitialPort -Destination (Join-Path $portVersionsDir "1.0.0") -Recurse -Force
    Write-Utf8NoBom -Path (Join-Path $portRoot "updater\current") -Text "1.0.0`n"
    Write-Utf8NoBom -Path (Join-Path $portRoot "updater\rollout-bucket") -Text "0`n"

    $rPort = Invoke-LauncherScenario -LauncherExe $portLauncher -LocalAppData $portIgnoredAppData -Scenario "apply-and-restart" -ResultPath (Join-Path $workRoot "rport.json") -ManifestUrlOverride "$srvBase/portable-1.0.1/manifest.json" -WaitForScenario "boot-ready" -WaitForVersion "1.0.1"
    $portDataLog = Join-Path $portRoot "data\Wavical\apps\$appId\logs\shell.log"
    if ($rPort.installedVersion -eq "1.0.1" -and (Test-Path -LiteralPath $portDataLog) -and (-not (Test-Path -LiteralPath $portIgnoredAppData))) {
        Set-StepResult "Portable in-place update 1.0.0 -> 1.0.1 and data\ isolation" "PASS" "running=1.0.1 logs_in_portable_data=true"
    } else {
        Set-StepResult "Portable in-place update 1.0.0 -> 1.0.1 and data\ isolation" "FAIL" "running=$($rPort.installedVersion) dataLog=$(Test-Path -LiteralPath $portDataLog) leakedAppData=$(Test-Path -LiteralPath $portIgnoredAppData)"
    }

    # ==========================================================================
    # 12-15. Unmodified production NSIS installer lifecycle with REAL windows
    # ==========================================================================
    $shellProcName = "$appId-shell"
    $prodLauncher = Join-Path $prodInstallDir "$appName.exe"
    $prodHealthPath = Join-Path $prodInstallDir "updater\health.json"
    $prodCurrentPath = Join-Path $prodInstallDir "updater\current"
    $prodPreviousPath = Join-Path $prodInstallDir "updater\previous"
    $userDataDir = Join-Path $env:LOCALAPPDATA "Wavical\apps\$appId"
    $prodShellLogPath = Join-Path $userDataDir "logs\shell.log"
    $running100Proc = $null
    $running105Proc = $null

    if (-not ((Test-Path -LiteralPath $setup100) -and (Test-Path -LiteralPath $setup105))) {
        Set-StepResult "Silent install production 1.0.0, show real window, and wait for health.json 1.0.0 ready=true" "FAIL" "Missing production installer(s) in bundle ($setup100, $setup105)"
    } else {
        # 12. Silent install 1.0.0, launch real app window, wait for health.json 1.0.0 ready=true
        $step12Ok = $false
        try {
            $inst1 = Start-Process -FilePath $setup100 -ArgumentList "/S" -Wait -PassThru
            if ($inst1.ExitCode -ne 0) {
                throw "setup 1.0.0 exited $($inst1.ExitCode)"
            }
            $currProd = if (Test-Path -LiteralPath $prodCurrentPath) { (Get-Content -Raw -LiteralPath $prodCurrentPath).Trim() } else { "" }
            if ($currProd -ne "1.0.0") {
                throw "expected updater\current == 1.0.0, got '$currProd'"
            }
            if (-not (Test-Path -LiteralPath $startMenuLnk)) {
                throw "Start Menu shortcut missing at '$startMenuLnk'"
            }
            if (-not (Test-Path -LiteralPath $prodLauncher)) {
                throw "Launcher missing at '$prodLauncher'"
            }

            $running100Proc = Start-ProductionAppAndWaitForWindow -LauncherExe $prodLauncher -ShellProcessName $shellProcName -WindowTimeoutSec 25
            $winTitle100 = $running100Proc.MainWindowTitle
            $hProd100 = Wait-ForHealthReady -HealthPath $prodHealthPath -ExpectedVersion "1.0.0" -TimeoutSec 30
            $step12Ok = $true
            Set-StepResult "Silent install production 1.0.0, show real window, and wait for health.json 1.0.0 ready=true" "PASS" ("PID={0} hwnd=0x{1:X} title='{2}' health=1.0.0/ready=true" -f $running100Proc.Id, $running100Proc.MainWindowHandle.ToInt64(), $winTitle100)
        } catch {
            Write-ShellLogTail -LogPath $prodShellLogPath
            Set-StepResult "Silent install production 1.0.0, show real window, and wait for health.json 1.0.0 ready=true" "FAIL" $_.Exception.Message
        }

        # 13. Upgrade 1.0.0 -> 1.0.5 WHILE production 1.0.0 app is running
        $step13Ok = $false
        if ($step12Ok -and $running100Proc -and (-not $running100Proc.HasExited)) {
            try {
                New-Item -ItemType Directory -Force -Path $userDataDir | Out-Null
                $userDataMarker = Join-Path $userDataDir "e2e-user-data.txt"
                Write-Utf8NoBom -Path $userDataMarker -Text "keep-me"

                $old100Pid = $running100Proc.Id
                $inst2 = Start-Process -FilePath $setup105 -ArgumentList "/S" -Wait -PassThru
                if ($inst2.ExitCode -ne 0) {
                    throw "setup 1.0.5 exited $($inst2.ExitCode)"
                }
                try { $running100Proc.Refresh() } catch {}
                if (-not $running100Proc.HasExited) {
                    throw "old 1.0.0 process (PID=$old100Pid) is still running after silent upgrade"
                }
                $currUp = if (Test-Path -LiteralPath $prodCurrentPath) { (Get-Content -Raw -LiteralPath $prodCurrentPath).Trim() } else { "" }
                $prevUp = if (Test-Path -LiteralPath $prodPreviousPath) { (Get-Content -Raw -LiteralPath $prodPreviousPath).Trim() } else { "" }
                $dataKept = Test-Path -LiteralPath $userDataMarker
                if ($currUp -eq "1.0.5" -and $prevUp -eq "1.0.0" -and $dataKept) {
                    $step13Ok = $true
                    Set-StepResult "Upgrade 1.0.0 -> 1.0.5 while production app is running" "PASS" "oldPidExited=$old100Pid current=1.0.5 previous=1.0.0 userDataKept=true"
                } else {
                    Write-ShellLogTail -LogPath $prodShellLogPath
                    Set-StepResult "Upgrade 1.0.0 -> 1.0.5 while production app is running" "FAIL" "current=$currUp previous=$prevUp dataKept=$dataKept"
                }
            } catch {
                Write-ShellLogTail -LogPath $prodShellLogPath
                Set-StepResult "Upgrade 1.0.0 -> 1.0.5 while production app is running" "FAIL" $_.Exception.Message
            }
        } else {
            Set-StepResult "Upgrade 1.0.0 -> 1.0.5 while production app is running" "NOT RUN" "Production 1.0.0 app was not running"
        }

        # 14. Start upgraded 1.0.5 with real window, wait for ready=true, then close and start 4 more times staying on 1.0.5
        $step14Ok = $false
        if ($step13Ok) {
            try {
                # Initial start of 1.0.5: verify process path BEFORE waiting for health.json
                $proc105 = Start-ProductionAppAndWaitForWindow -LauncherExe $prodLauncher -ShellProcessName $shellProcName -WindowTimeoutSec 25
                $pPath0 = try { $proc105.Path } catch { "" }
                if (-not $pPath0 -or ($pPath0 -notlike "*\updater\versions\1.0.5\*")) {
                    throw "Initial 1.0.5 launch ran unexpected shell path '$pPath0' (PID=$($proc105.Id)); expected path under '\updater\versions\1.0.5\'"
                }
                $h105 = Wait-ForHealthReady -HealthPath $prodHealthPath -ExpectedVersion "1.0.5" -TimeoutSec 30

                # Close and start 4 more times; must show a real window and stay on 1.0.5 each time
                for ($n = 1; $n -le 4; $n++) {
                    Close-ProductionAppGracefully -ShellProc $proc105 -ShellProcessName $shellProcName
                    $proc105 = Start-ProductionAppAndWaitForWindow -LauncherExe $prodLauncher -ShellProcessName $shellProcName -WindowTimeoutSec 25
                    $pPathN = try { $proc105.Path } catch { "" }
                    if (-not $pPathN -or ($pPathN -notlike "*\updater\versions\1.0.5\*")) {
                        throw "Restart #$n ran unexpected shell path '$pPathN' (PID=$($proc105.Id)); expected path under '\updater\versions\1.0.5\'"
                    }
                    Start-Sleep -Milliseconds 1200
                    $currN = (Get-Content -Raw -LiteralPath $prodCurrentPath).Trim()
                    $healthN = Get-Content -Raw -LiteralPath $prodHealthPath | ConvertFrom-Json
                    if ($currN -ne "1.0.5" -or $healthN.activeVersion -ne "1.0.5" -or $healthN.ready -ne $true) {
                        throw "Restart #$n drifted: current='$currN' health.activeVersion='$($healthN.activeVersion)' ready=$($healthN.ready)"
                    }
                }
                # Leave the final 1.0.5 real window running for step 15 (uninstall while running)
                $running105Proc = $proc105
                $step14Ok = $true
                Set-StepResult "Start upgraded 1.0.5 with real window, wait for ready=true, then close and start 4 more times staying on 1.0.5" "PASS" "initial ready=true + 4/4 restarts showed real window and stayed on 1.0.5"
            } catch {
                Write-ShellLogTail -LogPath $prodShellLogPath
                Set-StepResult "Start upgraded 1.0.5 with real window, wait for ready=true, then close and start 4 more times staying on 1.0.5" "FAIL" $_.Exception.Message
            }
        } else {
            Set-StepResult "Start upgraded 1.0.5 with real window, wait for ready=true, then close and start 4 more times staying on 1.0.5" "NOT RUN" "Upgrade to 1.0.5 did not complete"
        }

        # 15. Uninstall 1.0.5 WHILE APP IS RUNNING and diff files/shortcuts/HKCU
        $uninst = Join-Path $prodInstallDir "uninstall.exe"
        if (Test-Path -LiteralPath $uninst) {
            try {
                if (-not $running105Proc -or $running105Proc.HasExited) {
                    if (Test-Path -LiteralPath $prodLauncher) {
                        $running105Proc = Start-ProductionAppAndWaitForWindow -LauncherExe $prodLauncher -ShellProcessName $shellProcName -WindowTimeoutSec 20
                    }
                }
                $uproc = Start-Process -FilePath $uninst -ArgumentList "/S", "/REMOVE_DATA=1" -Wait -PassThru
                # NSIS copies uninstall.exe to %TEMP%\Au_*.exe and runs asynchronously; wait up to 25s
                $unDeadline = (Get-Date).AddSeconds(25)
                while ((Get-Date) -lt $unDeadline) {
                    $stillCheck = Get-Process -Name $shellProcName -ErrorAction SilentlyContinue
                    if ((-not $stillCheck) -and (-not (Test-Path -LiteralPath $prodInstallDir)) -and (-not (Test-Path -LiteralPath $startMenuLnk)) -and (-not (Test-Path -LiteralPath $userDataDir)) -and (-not (Test-Path -LiteralPath "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$appId"))) {
                        break
                    }
                    Start-Sleep -Milliseconds 250
                }
                $stillRunning = Get-Process -Name $shellProcName -ErrorAction SilentlyContinue
                $installGone = -not (Test-Path -LiteralPath $prodInstallDir)
                $lnkGone = -not (Test-Path -LiteralPath $startMenuLnk)
                $dataGone = -not (Test-Path -LiteralPath $userDataDir)

                $hkcuClean = $false
                if (Test-Path -LiteralPath $beforeReg) {
                    $regAfterProc = Start-Process -FilePath "reg.exe" -ArgumentList @("export", "HKCU", "`"$afterReg`"", "/y") -Wait -PassThru -NoNewWindow
                    if ($regAfterProc.ExitCode -eq 0 -and (Test-Path -LiteralPath $afterReg)) {
                        $hkcuDiff = Compare-RegAppEntries -BeforePath $beforeReg -AfterPath $afterReg -AppId $appId
                        foreach ($entry in $hkcuDiff.Traces) { Write-Host "  [Windows history, ignored] $entry" -ForegroundColor DarkGray }
                        foreach ($entry in $hkcuDiff.Leftovers) { Write-Host "  [HKCU LEFTOVER] $entry" -ForegroundColor Red }
                        $hkcuClean = ($hkcuDiff.Leftovers.Count -eq 0)
                    }
                }

                if ($uproc.ExitCode -eq 0 -and (-not $stillRunning) -and $installGone -and $lnkGone -and $dataGone -and $hkcuClean) {
                    Set-StepResult "Uninstall 1.0.5 while app is running and verify file/shortcut/HKCU diff clean" "PASS"
                } else {
                    Write-ShellLogTail -LogPath $prodShellLogPath
                    Set-StepResult "Uninstall 1.0.5 while app is running and verify file/shortcut/HKCU diff clean" "FAIL" "exit=$($uproc.ExitCode) stillRunning=$($null -ne $stillRunning) installGone=$installGone lnkGone=$lnkGone dataGone=$dataGone hkcuClean=$hkcuClean"
                }
            } catch {
                Write-ShellLogTail -LogPath $prodShellLogPath
                Set-StepResult "Uninstall 1.0.5 while app is running and verify file/shortcut/HKCU diff clean" "FAIL" $_.Exception.Message
            }
        } else {
            Set-StepResult "Uninstall 1.0.5 while app is running and verify file/shortcut/HKCU diff clean" "NOT RUN" "uninstall.exe not found"
        }
    }
} finally {
    if ($script:StepResults.Values | Where-Object { $_.Status -eq "FAIL" }) {
        $e2eShellLog = Join-Path $workRoot "e2e-localappdata\Wavical\apps\$appId\logs\shell.log"
        if (Test-Path -LiteralPath $e2eShellLog) {
            Write-ShellLogTail -LogPath $e2eShellLog
        }
        $prodShellLog = Join-Path $env:LOCALAPPDATA "Wavical\apps\$appId\logs\shell.log"
        if (Test-Path -LiteralPath $prodShellLog) {
            Write-ShellLogTail -LogPath $prodShellLog
        }
    }
    Stop-PowerShellUpdateServer -Server $httpServer
    Get-Process -Name "$appId-shell" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# Print final summary and exit non-zero if any step FAILED or was NOT RUN
$passed = 0
$failed = 0
$notRun = 0
Write-Host ""
Write-Host "=== Final E2E Summary ===" -ForegroundColor Cyan
foreach ($step in $script:ExpectedSteps) {
    $entry = $script:StepResults[$step]
    switch ($entry.Status) {
        "PASS"    { $passed++ }
        "FAIL"    { $failed++ }
        "NOT RUN" {
            $notRun++
            Write-Host "[NOT RUN] $step :: $($entry.Detail)" -ForegroundColor Yellow
        }
    }
}
Write-Host "Summary: $passed passed, $failed failed, $notRun NOT RUN (total $($script:ExpectedSteps.Count))" -ForegroundColor Cyan
if ($failed -gt 0 -or $notRun -gt 0) {
    exit 1
}
exit 0
