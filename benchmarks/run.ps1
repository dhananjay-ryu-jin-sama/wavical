<#
.SYNOPSIS
Runs the Phase 5 WP7 reference-app benchmark across Wavical, Electron, and Tauri.
Measures installer size, installed size, idle Working Set & Private Bytes after 60 s,
cold start to first paint, and time to interactive over >= 10 runs each.
#>
[CmdletBinding()]
param(
    [int]$Runs = 10,
    [int]$IdleSeconds = 60,
    [int]$MarkTimeoutSeconds = 30,
    [int]$CacheSettleSeconds = 3,
    [string]$OutputPath = "",
    [string]$EmptyStandbyListPath = "",
    [switch]$InstallApps,
    [switch]$SkipWavical,
    [switch]$SkipElectron,
    [switch]$SkipTauri
)

$ErrorActionPreference = "Stop"
if ($Runs -lt 10) {
    throw "WP7 requires at least 10 runs per metric (got -Runs $Runs)."
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RefRoot = Join-Path $PSScriptRoot "reference-app"
if (-not $OutputPath) {
    $OutputPath = Join-Path $PSScriptRoot "results.json"
}

$ApiPort = 18420
$ApiBase = "http://127.0.0.1:$ApiPort"

function Get-Stats {
    param([double[]]$Values)
    if (-not $Values -or $Values.Count -eq 0) {
        return [ordered]@{ median = $null; min = $null; max = $null; raw = @() }
    }
    $sorted = $Values | Sort-Object
    $count = $sorted.Count
    if ($count % 2 -eq 1) {
        $median = [double]$sorted[[int]($count / 2)]
    } else {
        $median = ([double]$sorted[($count / 2) - 1] + [double]$sorted[$count / 2]) / 2.0
    }
    return [ordered]@{
        median = [Math]::Round($median, 2)
        min    = [Math]::Round([double]$sorted[0], 2)
        max    = [Math]::Round([double]$sorted[$count - 1], 2)
        raw    = @($Values | ForEach-Object { [Math]::Round([double]$_, 2) })
    }
}

function Find-EmptyStandbyList {
    if ($EmptyStandbyListPath -and (Test-Path $EmptyStandbyListPath)) {
        return $EmptyStandbyListPath
    }
    $cmd = Get-Command "EmptyStandbyList.exe" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($candidate in @(
        "C:\Tools\EmptyStandbyList.exe",
        "$env:LOCALAPPDATA\Tools\EmptyStandbyList.exe"
    )) {
        if (Test-Path $candidate) { return $candidate }
    }
    return $null
}

function Clear-OsFileCache {
    param([string]$ToolPath, [int]$SettleSec)
    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
    if ($ToolPath -and $isAdmin) {
        & $ToolPath standbylist | Out-Null
        $syncCmd = Get-Command "sync64.exe" -ErrorAction SilentlyContinue
        if ($syncCmd) { & $syncCmd.Source -d | Out-Null }
        Start-Sleep -Seconds $SettleSec
        return $true
    }
    Start-Sleep -Seconds $SettleSec
    return $false
}

function Get-ProcessTreeIds {
    param([int]$RootPid)
    $all = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine
    $visited = New-Object System.Collections.Generic.HashSet[int]
    $queue = New-Object System.Collections.Generic.Queue[int]
    $null = $visited.Add($RootPid)
    $queue.Enqueue($RootPid)

    while ($queue.Count -gt 0) {
        $current = $queue.Dequeue()
        foreach ($proc in $all) {
            if ([int]$proc.ParentProcessId -eq $current -and -not $visited.Contains([int]$proc.ProcessId)) {
                $null = $visited.Add([int]$proc.ProcessId)
                $queue.Enqueue([int]$proc.ProcessId)
            }
        }
    }
    return @($visited)
}

function Stop-ProcessTree {
    param([int]$RootPid)
    $pids = Get-ProcessTreeIds -RootPid $RootPid
    [array]::Reverse($pids)
    foreach ($procId in $pids) {
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
    }
}

function Get-TreeMemoryBytes {
    param([int]$RootPid)
    $pids = Get-ProcessTreeIds -RootPid $RootPid
    $ws = [int64]0
    $priv = [int64]0
    $procCount = 0
    foreach ($procId in $pids) {
        $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if ($p) {
            $ws += [int64]$p.WorkingSet64
            $priv += [int64]$p.PrivateMemorySize64
            $procCount++
        }
    }
    return [ordered]@{
        workingSetBytes   = $ws
        privateBytes      = $priv
        processCount      = $procCount
    }
}

function Find-FirstFile {
    param([string[]]$Patterns)
    foreach ($pat in $Patterns) {
        $items = Get-ChildItem -Path $pat -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($items) { return $items.FullName }
    }
    return $null
}

$standbyTool = Find-EmptyStandbyList
$cacheClearedCount = 0

Write-Host "Starting local test API server on $ApiBase..."
$apiProc = Start-Process -FilePath "node" -ArgumentList @((Join-Path $PSScriptRoot "test-api-server.js")) -PassThru -WindowStyle Hidden

try {
    $apiReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $null = Invoke-RestMethod -Uri "$ApiBase/api/items" -Method Get -TimeoutSec 2
            $apiReady = $true
            break
        } catch {
            Start-Sleep -Milliseconds 200
        }
    }
    if (-not $apiReady) {
        throw "Local test API server did not become ready on $ApiBase"
    }

    $targets = @()
    if (-not $SkipWavical) {
        $targets += [ordered]@{
            name         = "wavical"
            installer    = Find-FirstFile @(
                (Join-Path $RefRoot "wavical\out\bench-fieldnote-*-setup*.exe")
            )
            installDir   = "$env:LOCALAPPDATA\Programs\bench-fieldnote"
            exePath      = "$env:LOCALAPPDATA\Programs\bench-fieldnote\FieldNote.exe"
            silentArgs   = @("/S")
        }
    }
    if (-not $SkipElectron) {
        $targets += [ordered]@{
            name         = "electron"
            installer    = Find-FirstFile @(
                (Join-Path $RefRoot "electron\dist\FieldNote Setup *.exe"),
                (Join-Path $RefRoot "electron\dist\*Setup*.exe")
            )
            installDir   = "$env:LOCALAPPDATA\Programs\FieldNote"
            exePath      = "$env:LOCALAPPDATA\Programs\FieldNote\FieldNote.exe"
            silentArgs   = @("/S")
        }
    }
    if (-not $SkipTauri) {
        $targets += [ordered]@{
            name         = "tauri"
            installer    = Find-FirstFile @(
                (Join-Path $RefRoot "tauri\src-tauri\target\release\bundle\nsis\*_x64-setup.exe"),
                (Join-Path $RefRoot "tauri\src-tauri\target\release\bundle\nsis\*-setup.exe")
            )
            installDir   = "$env:LOCALAPPDATA\FieldNote"
            exePath      = "$env:LOCALAPPDATA\FieldNote\FieldNote.exe"
            silentArgs   = @("/S")
        }
    }

    $frameworkResults = [ordered]@{}

    foreach ($t in $targets) {
        Write-Host "`n=== Benchmarking: $($t.name) ==="
        if (-not $t.installer -or -not (Test-Path $t.installer)) {
            throw "Installer not found for $($t.name). Run benchmarks\package-all.ps1 first."
        }
        if ($InstallApps -or -not (Test-Path $t.exePath)) {
            Write-Host "Installing $($t.name) silently from $($t.installer)..."
            $instProc = Start-Process -FilePath $t.installer -ArgumentList $t.silentArgs -Wait -PassThru
            if ($instProc.ExitCode -ne 0) {
                throw "Installer for $($t.name) exited with $($instProc.ExitCode)"
            }
        }
        if (-not (Test-Path $t.exePath)) {
            throw "Installed executable not found at $($t.exePath)"
        }
        if (-not (Test-Path $t.installDir)) {
            throw "Installed directory not found at $($t.installDir)"
        }

        $installerSize = (Get-Item $t.installer).Length
        $installedSize = (Get-ChildItem $t.installDir -Recurse -File | Measure-Object -Property Length -Sum).Sum

        $firstPaints = New-Object System.Collections.Generic.List[double]
        $interactives = New-Object System.Collections.Generic.List[double]
        $idleWsList = New-Object System.Collections.Generic.List[double]
        $idlePrivList = New-Object System.Collections.Generic.List[double]

        for ($r = 1; $r -le $Runs; $r++) {
            Write-Host "  Run $r/$Runs ($($t.name))..."
            $cleared = Clear-OsFileCache -ToolPath $standbyTool -SettleSec $CacheSettleSeconds
            if ($cleared) { $cacheClearedCount++ }

            $null = Invoke-RestMethod -Uri "$ApiBase/api/marks/reset" -Method Post -ContentType "application/json" -Body (@{ runId = "$($t.name)-$r" } | ConvertTo-Json)
            $proc = Start-Process -FilePath $t.exePath -PassThru

            try {
                $deadline = (Get-Date).AddSeconds($MarkTimeoutSeconds)
                $marks = $null
                while ((Get-Date) -lt $deadline) {
                    Start-Sleep -Milliseconds 100
                    $marks = Invoke-RestMethod -Uri "$ApiBase/api/marks" -Method Get -TimeoutSec 2
                    if ($null -ne $marks.firstPaintMs -and $null -ne $marks.interactiveMs) {
                        break
                    }
                }
                if ($null -eq $marks -or $null -eq $marks.firstPaintMs -or $null -eq $marks.interactiveMs) {
                    throw "Timed out waiting for first_paint / interactive marks on $($t.name) run $r"
                }

                $firstPaints.Add([double]$marks.firstPaintMs)
                $interactives.Add([double]$marks.interactiveMs)

                Write-Host ("    first_paint={0:N1} ms, interactive={1:N1} ms; waiting {2}s for idle RAM..." -f $marks.firstPaintMs, $marks.interactiveMs, $IdleSeconds)
                Start-Sleep -Seconds $IdleSeconds

                $mem = Get-TreeMemoryBytes -RootPid $proc.Id
                $idleWsList.Add([double]$mem.workingSetBytes)
                $idlePrivList.Add([double]$mem.privateBytes)
                Write-Host ("    idle WorkingSet={0:N2} MB, Private={1:N2} MB ({2} procs)" -f ($mem.workingSetBytes / 1MB), ($mem.privateBytes / 1MB), $mem.processCount)
            } finally {
                Stop-ProcessTree -RootPid $proc.Id
                Start-Sleep -Seconds 1
            }
        }

        $frameworkResults[$t.name] = [ordered]@{
            installerPath           = $t.installer
            installedDir            = $t.installDir
            installerSizeBytes      = [int64]$installerSize
            installedSizeBytes      = [int64]$installedSize
            idleWorkingSetBytes     = Get-Stats -Values $idleWsList.ToArray()
            idlePrivateBytes        = Get-Stats -Values $idlePrivList.ToArray()
            coldStartFirstPaintMs   = Get-Stats -Values $firstPaints.ToArray()
            timeToInteractiveMs     = Get-Stats -Values $interactives.ToArray()
        }
    }

    $report = [ordered]@{
        generatedAtUtc      = (Get-Date).ToUniversalTime().ToString("o")
        runsPerFramework    = $Runs
        idleSampleSeconds   = $IdleSeconds
        standbyCacheCleared = ($cacheClearedCount -gt 0)
        standbyToolPath     = $standbyTool
        machine             = [ordered]@{
            os        = (Get-CimInstance Win32_OperatingSystem).Caption
            osBuild   = (Get-CimInstance Win32_OperatingSystem).BuildNumber
            cpu       = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
            totalRamGB = [Math]::Round(((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB), 2)
        }
        frameworks          = $frameworkResults
    }

    $report | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputPath -Encoding UTF8
    Write-Host "`nBenchmark complete. Results written to: $OutputPath"
    if ($cacheClearedCount -eq 0) {
        Write-Warning "OS standby list was NOT cleared (EmptyStandbyList.exe not found or shell not elevated). Cold start numbers reflect warm OS page cache."
    }
} finally {
    if ($apiProc -and -not $apiProc.HasExited) {
        Stop-Process -Id $apiProc.Id -Force -ErrorAction SilentlyContinue
    }
}
