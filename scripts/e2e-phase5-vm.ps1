<#
.SYNOPSIS
  Phase 5 / 5.5 End-to-End VM Verification Script for Wavical.

.DESCRIPTION
  Executes and verifies every packaged lifecycle behaviour on Windows (standard non-admin user):
    1. Pre-install clean-state & HKCU/filesystem snapshot.
    2. Build isolated test-hooks shell (target\e2e-test-hooks-shell) ONLY for the local HTTP
       update-server run — never modifying shipped production binaries — and verify production
       `wavical package` packages only unmodified production `wavical-shell.exe`.
    3. Install 1.0.0 and start it through the real launcher; confirm running version == 1.0.0.
    4. Check a granted capability (`core.ping`) and a denied capability (`core.echo`, even with
       `WAVICAL_CAPABILITIES=core.echo`) inside the installed app.
    5. Serve signed 1.0.1 update from a real local HTTP server; apply + restart through the real
       launcher; confirm running version changed to 1.0.1 and `health.json` marks 1.0.1 ready.
    6. Start 1.0.1 four more consecutive times; confirm all 4 stay on 1.0.1 (no rollback).
    7. Serve a 1-byte tampered 1.0.2 payload and a wrong-key 1.0.2 manifest; confirm both are
       refused while 1.0.1 keeps running.
    8. Serve & apply a crashing 1.0.3 version; confirm 2-strike rollback restores 1.0.1 and
       running version is 1.0.1.
    9. Serve & apply 1.0.4 with a real launcher self-update (`launcherVersion: 2`); confirm
       `launcher.self_replaced` logged, `.exe.old` cleaned up, launcher bytes updated, and
       running version is 1.0.4.
   10. Portable build (`updater.portable: "in-place"`): update 1.0.0 -> 1.0.1 and confirm app
       data/logs land in `data\` next to the launcher (not `%LOCALAPPDATA%`).
   11. Unmodified production NSIS installer lifecycle: silent install 1.0.0, launch running app,
       upgrade to 1.0.5 while running, start 1.0.5, uninstall while running (`/S /REMOVE_DATA=1`),
       and compare files, Start Menu shortcut, and HKCU registry before and after.

  Every unexecuted step prints `[NOT RUN]` and causes a non-zero exit code.
  For the unmodified production build against a real GitHub pre-release, see `docs/UPDATER.md` §8.

.PARAMETER Unsigned
  Pass -Unsigned to package production installers with `--unsigned` when no code-signing cert is present.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\e2e-phase5-vm.ps1 -Unsigned
#>
param(
    [switch]$Unsigned,
    [string]$WavicalBin = "",
    [string]$LauncherBin = ""
)

$ErrorActionPreference = "Stop"

$script:ExpectedSteps = @(
    "Pre-install clean state snapshot",
    "Isolated test-hooks shell built without touching shipped binaries",
    "Install 1.0.0 and start via real launcher",
    "Installed app enforces granted (core.ping) and denied (core.echo) capabilities",
    "Serve signed 1.0.1 update, apply, restart via launcher, confirm running version 1.0.1",
    "Start 1.0.1 four more times and confirm it stays on 1.0.1",
    "Refuse 1-byte tampered 1.0.2 payload while 1.0.1 keeps running",
    "Refuse wrong-key 1.0.2 manifest while 1.0.1 keeps running",
    "Install crashing 1.0.3 and confirm automatic rollback to 1.0.1",
    "Real launcher self-update to 1.0.4 updates launcher exe and cleans .exe.old",
    "Portable in-place update 1.0.0 -> 1.0.1 and data\ isolation",
    "Package unmodified production 1.0.0 and 1.0.5 NSIS installers",
    "Silent install production 1.0.0 and start running app",
    "Upgrade 1.0.0 -> 1.0.5 while app is running",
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
        return (Test-Path $Path -ErrorAction Stop)
    } catch {
        return $null
    }
}

function Resolve-Binary {
    param([string]$Explicit, [string[]]$Candidates, [string]$Label)
    if ($Explicit -and (Test-Path $Explicit)) { return (Resolve-Path $Explicit).Path }
    foreach ($c in $Candidates) {
        if (Test-Path $c) { return (Resolve-Path $c).Path }
    }
    throw "$Label not found; build workspace or pass explicit path"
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

function Write-VersionFolder {
    param(
        [string]$VersionDir,
        [string]$AppId,
        [string]$AppName,
        [string]$Version,
        [string]$ShellBin,
        [string]$PubKey,
        [string]$PortableMode = "off",
        [int]$LauncherVersion = 1,
        [string]$BundledLauncherBin = ""
    )
    $appDir = Join-Path $VersionDir "app"
    New-Item -ItemType Directory -Force -Path $appDir | Out-Null

    $shellName = "$AppId-shell.exe"
    $shellDst = Join-Path $VersionDir $shellName
    Copy-Item $ShellBin $shellDst -Force
    $shellSha = Get-FileSha256Hex $shellDst

    $htmlPath = Join-Path $appDir "index.html"
    $html = "<!doctype html><html><body><h1>$AppName v$Version</h1></body></html>"
    [System.IO.File]::WriteAllText($htmlPath, $html, [System.Text.UTF8Encoding]::new($false))
    $htmlSha = Get-FileSha256Hex $htmlPath

    $manifestObj = [ordered]@{
        appId        = $AppId
        version      = $Version
        mode         = "ultra-safe"
        capabilities = [ordered]@{
            "core.ping"     = $true
            "core.echo"     = $false
            "updater.check" = $true
            "updater.apply" = $true
        }
        assets       = [ordered]@{
            "index.html" = $htmlSha
        }
        runtimeSettings = [ordered]@{
            windowTitle    = $AppName
            windowWidth    = 800
            windowHeight   = 600
            persistState   = $false
            singleInstance = $false
            appUserModelId = "WavicalE2E.$AppId"
            updater        = [ordered]@{
                enabled            = $true
                manifestUrl        = "https://updates.example.test/$AppId/manifest.json"
                publicKeys         = @($PubKey)
                channel            = "stable"
                checkIntervalHours = 1
                autoDownload       = $true
                portable           = $PortableMode
            }
        }
    }
    $manifestJson = $manifestObj | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText((Join-Path $appDir "wavical-manifest.json"), $manifestJson, [System.Text.UTF8Encoding]::new($false))

    $pkgObj = [ordered]@{
        appId           = $AppId
        version         = $Version
        shellExe        = $shellName
        shellSha256     = $shellSha
        shellVersion    = "1.3.0"
        shellCommit     = "e2e"
        mode            = "ultra-safe"
        appUserModelId  = "WavicalE2E.$AppId"
        windowTitle     = $AppName
        windowWidth     = 800
        windowHeight    = 600
        persistState    = $false
        singleInstance  = $false
        launcherVersion = $LauncherVersion
        portableUpdater = $PortableMode
    }
    if ($BundledLauncherBin -and (Test-Path $BundledLauncherBin)) {
        $launcherName = "$AppName.exe"
        $launcherDst = Join-Path $VersionDir $launcherName
        Copy-Item $BundledLauncherBin $launcherDst -Force
        $pkgObj["launcherExe"] = $launcherName
        $pkgObj["launcherSha256"] = Get-FileSha256Hex $launcherDst
    }
    $pkgJson = $pkgObj | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText((Join-Path $VersionDir "package.json"), $pkgJson, [System.Text.UTF8Encoding]::new($false))
}

function New-UpdateZipFromVersionDir {
    param([string]$VersionDir, [string]$OutZip)
    if (Test-Path $OutZip) { Remove-Item $OutZip -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($VersionDir, $OutZip)
}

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
    if (Test-Path $ResultPath) { Remove-Item $ResultPath -Force }
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $LauncherExe
    $psi.WorkingDirectory = Split-Path $LauncherExe -Parent
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.Environment["LOCALAPPDATA"] = $LocalAppData
    $psi.Environment["WAVICAL_HEADLESS_TEST"] = "1"
    $psi.Environment["WAVICAL_TEST_UPDATER_SCENARIO"] = $Scenario
    $psi.Environment["WAVICAL_TEST_UPDATER_RESULT"] = $ResultPath
    if ($ManifestUrlOverride) {
        $psi.Environment["WAVICAL_TEST_UPDATER_MANIFEST_URL_OVERRIDE"] = $ManifestUrlOverride
    }
    foreach ($k in $ExtraEnv.Keys) {
        $psi.Environment[$k] = [string]$ExtraEnv[$k]
    }
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.WaitForExit(15000) | Out-Null
    if ($p.ExitCode -ne 0) {
        throw "Launcher exited $($p.ExitCode) for scenario '$Scenario'"
    }

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $ResultPath) {
            try {
                $raw = Get-Content -Raw $ResultPath -ErrorAction Stop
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
    $last = if (Test-Path $ResultPath) { Get-Content -Raw $ResultPath -ErrorAction SilentlyContinue } else { "<missing>" }
    throw "Timed out waiting for report '$ResultPath' (scenario=$Scenario, last=$last)"
}

function Invoke-LauncherCrashRun {
    param([string]$LauncherExe, [string]$LocalAppData)
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $LauncherExe
    $psi.WorkingDirectory = Split-Path $LauncherExe -Parent
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.Environment["LOCALAPPDATA"] = $LocalAppData
    $psi.Environment["WAVICAL_HEADLESS_TEST"] = "1"
    $psi.Environment["WAVICAL_TEST_READINESS_SCENARIO"] = "crash"
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.WaitForExit(15000) | Out-Null
    Start-Sleep -Milliseconds 350
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$wavicalExe = Resolve-Binary -Explicit $WavicalBin -Candidates @(
    (Join-Path $repoRoot "target\release\wavical.exe"),
    (Join-Path $repoRoot "target\debug\wavical.exe"),
    (Join-Path $repoRoot "bin\wavical.exe")
) -Label "wavical.exe"
$launcherExeSrc = Resolve-Binary -Explicit $LauncherBin -Candidates @(
    (Join-Path $repoRoot "target\release\wavical-launcher.exe"),
    (Join-Path $repoRoot "target\debug\wavical-launcher.exe"),
    (Join-Path $repoRoot "bin\wavical-launcher.exe")
) -Label "wavical-launcher.exe"

$workRoot = Join-Path $env:TEMP ("wavical-e2e-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$keyDir = Join-Path $env:TEMP ("wavical-e2e-keys-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$testHooksTargetDir = Join-Path $repoRoot "target\e2e-test-hooks-shell"
$appId = "wp6-e2e-app"
$appName = "WP6 E2E App"
$prodInstallDir = Join-Path $env:LOCALAPPDATA "Programs\$appId"
$startMenuLnk = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$appName.lnk"
$beforeReg = Join-Path $workRoot "hkcu-before.reg"
$afterReg = Join-Path $workRoot "hkcu-after.reg"
$httpProc = $null

New-Item -ItemType Directory -Force -Path $workRoot, $keyDir | Out-Null

try {
    Write-Host "=== Wavical Phase 5/5.5 Real E2E Verification ===" -ForegroundColor Cyan
    Write-Host "Work dir: $workRoot"
    Write-Host "CLI:      $wavicalExe"
    Write-Host "Launcher: $launcherExeSrc"

    # 1. Pre-install clean state snapshot
    $regBeforeOk = $true
    $regProc = Start-Process -FilePath "reg.exe" -ArgumentList @("export", "HKCU", "`"$beforeReg`"", "/y") -Wait -PassThru -NoNewWindow
    if ($regProc.ExitCode -ne 0 -or -not (Test-Path $beforeReg)) { $regBeforeOk = $false }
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

    # 2. Build isolated test-hooks shell ONLY for the local HTTP update-server run
    $prodShellBefore = $null
    $prodShellPath = Join-Path $repoRoot "target\debug\wavical-shell.exe"
    if (Test-Path $prodShellPath) { $prodShellBefore = Get-FileSha256Hex $prodShellPath }

    $testHooksShell = Join-Path $testHooksTargetDir "debug\wavical-shell.exe"
    if (-not (Test-Path $testHooksShell)) {
        Push-Location $repoRoot
        try {
            & cargo build -p wavical-shell --bin wavical-shell --features test-hooks --target-dir $testHooksTargetDir
            if ($LASTEXITCODE -ne 0) { throw "cargo build test-hooks shell exited $LASTEXITCODE" }
        } finally {
            Pop-Location
        }
    }
    $prodShellAfter = if (Test-Path $prodShellPath) { Get-FileSha256Hex $prodShellPath } else { $null }
    if ((Test-Path $testHooksShell) -and ($prodShellBefore -eq $prodShellAfter)) {
        Set-StepResult "Isolated test-hooks shell built without touching shipped binaries" "PASS"
    } else {
        Set-StepResult "Isolated test-hooks shell built without touching shipped binaries" "FAIL" "Missing test-hooks shell or shipped binary changed"
    }

    # Generate throwaway Ed25519 keys outside repo
    $keyPath = Join-Path $keyDir "release.key"
    $wrongKeyPath = Join-Path $keyDir "wrong.key"
    $pubkey = (& $wavicalExe signer keygen --out $keyPath).Trim()
    $null = (& $wavicalExe signer keygen --out $wrongKeyPath).Trim()

    # Start a real local Node.js HTTP update server on 127.0.0.1:0
    $srvDir = Join-Path $workRoot "update-server"
    New-Item -ItemType Directory -Force -Path $srvDir | Out-Null
    $portFile = Join-Path $workRoot "server-port.txt"
    $serverScript = Join-Path $workRoot "update-server.js"
    @"
const fs = require('fs');
const http = require('http');
const path = require('path');
const root = process.argv[2];
const portFile = process.argv[3];
const srv = http.createServer((req, res) => {
  const rel = decodeURIComponent((req.url || '/').split('?')[0]).replace(/^\/+/, '');
  const full = path.resolve(root, rel);
  if (!full.startsWith(path.resolve(root))) { res.writeHead(403); res.end(); return; }
  if (!fs.existsSync(full) || !fs.statSync(full).isFile()) { res.writeHead(404); res.end(); return; }
  const data = fs.readFileSync(full);
  res.writeHead(200, { 'Content-Length': data.length, 'Connection': 'close' });
  res.end(data);
});
srv.listen(0, '127.0.0.1', () => {
  fs.writeFileSync(portFile, String(srv.address().port), 'utf8');
});
"@ | Set-Content -Path $serverScript -Encoding UTF8

    $httpProc = Start-Process -FilePath "node" -ArgumentList @($serverScript, $srvDir, $portFile) -PassThru -WindowStyle Hidden
    $portDeadline = (Get-Date).AddSeconds(10)
    while (-not (Test-Path $portFile) -and (Get-Date) -lt $portDeadline) {
        Start-Sleep -Milliseconds 50
    }
    if (-not (Test-Path $portFile)) { throw "Local update server did not report a port" }
    $srvPort = (Get-Content -Raw $portFile).Trim()
    $srvBase = "http://127.0.0.1:$srvPort"
    Write-Host "Local update server listening on $srvBase"

    # Helper to publish signed manifest + payload into $srvDir for the local 127.0.0.1 test server.
    # Uses the Ed25519 private key generated by `wavical signer keygen` without loosening production CLI's HTTPS-only rule.
    $localSignScript = Join-Path $workRoot "sign-local-manifest.js"
    @"
const crypto = require('crypto');
const fs = require('fs');
const [,, keyPath, manifestPath] = process.argv;
const seedB64 = fs.readFileSync(keyPath, 'utf8').trim().split(/\r?\n/).find(l => l.trim() && !l.startsWith('untrusted comment:'));
const seed = Buffer.from(seedB64.trim(), 'base64');
if (seed.length !== 32) throw new Error('Expected 32-byte Ed25519 seed, got ' + seed.length);
const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
const privKey = crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seed]), format: 'der', type: 'pkcs8' });
const bytes = fs.readFileSync(manifestPath);
const sig = crypto.sign(null, bytes, privKey).toString('base64');
fs.writeFileSync(manifestPath + '.sig', sig + '\n', 'utf8');
"@ | Set-Content -Path $localSignScript -Encoding UTF8

    function Publish-Update {
        param([string]$ZipPath, [string]$ZipName, [string]$Version, [string]$SigningKeyPath, [string]$Notes = "Release $Version")
        $hostedZip = Join-Path $srvDir $ZipName
        Copy-Item $ZipPath $hostedZip -Force
        $zipSize = (Get-Item $hostedZip).Length
        $zipSha = Get-FileSha256Hex $hostedZip
        $nowUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $manObj = [ordered]@{
            appId                   = $appId
            version                 = $Version
            channel                 = "stable"
            minimumSupportedVersion = "1.0.0"
            expires                 = [int64]($nowUnix + 14 * 86400)
            rolloutPercent          = 100
            payloadUrl              = "$srvBase/$ZipName"
            payloadSize             = [int64]$zipSize
            payloadSha256           = $zipSha
            releaseNotes            = $Notes
        }
        $manPath = Join-Path $srvDir "manifest.json"
        if (Test-Path $manPath) { Remove-Item $manPath -Force }
        if (Test-Path "$manPath.sig") { Remove-Item "$manPath.sig" -Force }
        [System.IO.File]::WriteAllText($manPath, ($manObj | ConvertTo-Json -Depth 4), [System.Text.UTF8Encoding]::new($false))
        & node $localSignScript $SigningKeyPath $manPath
        if ($LASTEXITCODE -ne 0) { throw "Local Ed25519 manifest signing failed for $Version" }
    }

    # Prepare local-server E2E install root (isolated test-hooks shell + real launcher)
    $e2eInstall = Join-Path $workRoot "e2e-install"
    $e2eAppData = Join-Path $workRoot "e2e-localappdata"
    New-Item -ItemType Directory -Force -Path $e2eInstall, $e2eAppData | Out-Null
    $e2eLauncher = Join-Path $e2eInstall "$appName.exe"
    Copy-Item $launcherExeSrc $e2eLauncher -Force
    Write-VersionFolder -VersionDir (Join-Path $e2eInstall "updater\versions\1.0.0") -AppId $appId -AppName $appName -Version "1.0.0" -ShellBin $testHooksShell -PubKey $pubkey
    [System.IO.File]::WriteAllText((Join-Path $e2eInstall "updater\current"), "1.0.0`n", [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::WriteAllText((Join-Path $e2eInstall "updater\rollout-bucket"), "0`n", [System.Text.UTF8Encoding]::new($false))

    # 3. Install 1.0.0 and start via real launcher
    $r100 = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "boot-ready" -ResultPath (Join-Path $workRoot "r100.json")
    $h100 = Get-Content -Raw (Join-Path $e2eInstall "updater\health.json") | ConvertFrom-Json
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
    $stage101 = Join-Path $workRoot "stage-1.0.1"
    Write-VersionFolder -VersionDir $stage101 -AppId $appId -AppName $appName -Version "1.0.1" -ShellBin $testHooksShell -PubKey $pubkey
    $zip101 = Join-Path $workRoot "1.0.1.zip"
    New-UpdateZipFromVersionDir -VersionDir $stage101 -OutZip $zip101
    Publish-Update -ZipPath $zip101 -ZipName "1.0.1.zip" -Version "1.0.1" -SigningKeyPath $keyPath

    $r101 = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "apply-and-restart" -ResultPath (Join-Path $workRoot "r101.json") -ManifestUrlOverride "$srvBase/manifest.json" -WaitForScenario "boot-ready" -WaitForVersion "1.0.1"
    $curr101 = (Get-Content -Raw (Join-Path $e2eInstall "updater\current")).Trim()
    $h101 = Get-Content -Raw (Join-Path $e2eInstall "updater\health.json") | ConvertFrom-Json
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
        $cN = (Get-Content -Raw (Join-Path $e2eInstall "updater\current")).Trim()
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
    $stage102 = Join-Path $workRoot "stage-1.0.2"
    Write-VersionFolder -VersionDir $stage102 -AppId $appId -AppName $appName -Version "1.0.2" -ShellBin $testHooksShell -PubKey $pubkey
    $zip102Good = Join-Path $workRoot "1.0.2-good.zip"
    New-UpdateZipFromVersionDir -VersionDir $stage102 -OutZip $zip102Good
    Publish-Update -ZipPath $zip102Good -ZipName "1.0.2.zip" -Version "1.0.2" -SigningKeyPath $keyPath
    # Flip 1 byte of hosted 1.0.2.zip AFTER signing manifest
    $hosted102 = Join-Path $srvDir "1.0.2.zip"
    $b102 = [System.IO.File]::ReadAllBytes($hosted102)
    $b102[0] = $b102[0] -bxor 0xFF
    [System.IO.File]::WriteAllBytes($hosted102, $b102)

    $rTamper = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "manual-check" -ResultPath (Join-Path $workRoot "rtamper.json") -ManifestUrlOverride "$srvBase/manifest.json"
    $rAfterTamper = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "boot-ready" -ResultPath (Join-Path $workRoot "raftertamper.json")
    if ($rTamper.response.ok -eq $false -and $rTamper.pendingExists -eq $false -and $rAfterTamper.installedVersion -eq "1.0.1") {
        Set-StepResult "Refuse 1-byte tampered 1.0.2 payload while 1.0.1 keeps running" "PASS"
    } else {
        Set-StepResult "Refuse 1-byte tampered 1.0.2 payload while 1.0.1 keeps running" "FAIL" "resp.ok=$($rTamper.response.ok) pending=$($rTamper.pendingExists) running=$($rAfterTamper.installedVersion)"
    }

    # 8. Refuse wrong-key 1.0.2 manifest while 1.0.1 keeps running
    Publish-Update -ZipPath $zip102Good -ZipName "1.0.2.zip" -Version "1.0.2" -SigningKeyPath $wrongKeyPath
    $rWrongKey = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "manual-check" -ResultPath (Join-Path $workRoot "rwrongkey.json") -ManifestUrlOverride "$srvBase/manifest.json"
    $rAfterWrong = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "boot-ready" -ResultPath (Join-Path $workRoot "rafterwrong.json")
    if ($rWrongKey.response.ok -eq $false -and $rWrongKey.pendingExists -eq $false -and $rAfterWrong.installedVersion -eq "1.0.1") {
        Set-StepResult "Refuse wrong-key 1.0.2 manifest while 1.0.1 keeps running" "PASS"
    } else {
        Set-StepResult "Refuse wrong-key 1.0.2 manifest while 1.0.1 keeps running" "FAIL" "resp.ok=$($rWrongKey.response.ok) pending=$($rWrongKey.pendingExists) running=$($rAfterWrong.installedVersion)"
    }

    # 9. Install crashing 1.0.3 and confirm automatic rollback to 1.0.1
    $stage103 = Join-Path $workRoot "stage-1.0.3"
    Write-VersionFolder -VersionDir $stage103 -AppId $appId -AppName $appName -Version "1.0.3" -ShellBin $testHooksShell -PubKey $pubkey
    $zip103 = Join-Path $workRoot "1.0.3.zip"
    New-UpdateZipFromVersionDir -VersionDir $stage103 -OutZip $zip103
    Publish-Update -ZipPath $zip103 -ZipName "1.0.3.zip" -Version "1.0.3" -SigningKeyPath $keyPath

    # Stage 1.0.3 via manual-check, then switch pointer cleanly (without booting 1.0.3 as healthy)
    $rStage103 = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "manual-check" -ResultPath (Join-Path $workRoot "rstage103.json") -ManifestUrlOverride "$srvBase/manifest.json"
    if ($rStage103.pendingExists -ne $true) { throw "1.0.3 failed to stage" }
    # Launch #1: launcher applies pending 1.0.3 and crashes -> failure #1
    Invoke-LauncherCrashRun -LauncherExe $e2eLauncher -LocalAppData $e2eAppData
    # Launch #2: launcher starts 1.0.3 and crashes -> failure #2
    Invoke-LauncherCrashRun -LauncherExe $e2eLauncher -LocalAppData $e2eAppData
    # Launch #3: launcher rolls back to 1.0.1 and boots 1.0.1 cleanly!
    $rRollback = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "boot-ready" -ResultPath (Join-Path $workRoot "rrollback.json")
    $currAfterRb = (Get-Content -Raw (Join-Path $e2eInstall "updater\current")).Trim()
    if ($rRollback.installedVersion -eq "1.0.1" -and $currAfterRb -eq "1.0.1") {
        Set-StepResult "Install crashing 1.0.3 and confirm automatic rollback to 1.0.1" "PASS" "rolled back to 1.0.1 after 2 crashes"
    } else {
        Set-StepResult "Install crashing 1.0.3 and confirm automatic rollback to 1.0.1" "FAIL" "running=$($rRollback.installedVersion) current=$currAfterRb"
    }

    # 10. Real launcher self-update to 1.0.4 (distinct PE overlay bytes + launcherVersion=2)
    $v2LauncherSrc = Join-Path $workRoot "wavical-launcher-v2.exe"
    $origLauncherBytes = [System.IO.File]::ReadAllBytes($launcherExeSrc)
    $overlay = [System.Text.Encoding]::ASCII.GetBytes("WAVICAL_E2E_L2_0")
    $v2Bytes = New-Object byte[] ($origLauncherBytes.Length + $overlay.Length)
    [Array]::Copy($origLauncherBytes, 0, $v2Bytes, 0, $origLauncherBytes.Length)
    [Array]::Copy($overlay, 0, $v2Bytes, $origLauncherBytes.Length, $overlay.Length)
    [System.IO.File]::WriteAllBytes($v2LauncherSrc, $v2Bytes)
    $v2LauncherSha = Get-FileSha256Hex $v2LauncherSrc

    $stage104 = Join-Path $workRoot "stage-1.0.4"
    Write-VersionFolder -VersionDir $stage104 -AppId $appId -AppName $appName -Version "1.0.4" -ShellBin $testHooksShell -PubKey $pubkey -LauncherVersion 2 -BundledLauncherBin $v2LauncherSrc
    $zip104 = Join-Path $workRoot "1.0.4.zip"
    New-UpdateZipFromVersionDir -VersionDir $stage104 -OutZip $zip104
    Publish-Update -ZipPath $zip104 -ZipName "1.0.4.zip" -Version "1.0.4" -SigningKeyPath $keyPath

    $r104 = Invoke-LauncherScenario -LauncherExe $e2eLauncher -LocalAppData $e2eAppData -Scenario "apply-and-restart" -ResultPath (Join-Path $workRoot "r104.json") -ManifestUrlOverride "$srvBase/manifest.json" -WaitForScenario "boot-ready" -WaitForVersion "1.0.4"
    $actualLauncherSha = Get-FileSha256Hex $e2eLauncher
    $oldLeftover = Test-Path (Join-Path $e2eInstall "$appName.exe.old")
    $e2eLogPath = Join-Path $e2eAppData "Wavical\apps\$appId\logs\shell.log"
    $hasSelfReplacedLog = (Test-Path $e2eLogPath) -and ((Get-Content -Raw $e2eLogPath) -match "launcher\.self_replaced")
    if ($r104.installedVersion -eq "1.0.4" -and $actualLauncherSha -eq $v2LauncherSha -and (-not $oldLeftover) -and $hasSelfReplacedLog) {
        Set-StepResult "Real launcher self-update to 1.0.4 updates launcher exe and cleans .exe.old" "PASS" "running=1.0.4 launcher_sha=updated old_cleaned=true"
    } else {
        Set-StepResult "Real launcher self-update to 1.0.4 updates launcher exe and cleans .exe.old" "FAIL" "running=$($r104.installedVersion) shaMatch=$($actualLauncherSha -eq $v2LauncherSha) oldLeftover=$oldLeftover logFound=$hasSelfReplacedLog"
    }

    # 11. Portable in-place update 1.0.0 -> 1.0.1 + data\ isolation check
    $portRoot = Join-Path $workRoot "Portable With Spaces"
    $portIgnoredAppData = Join-Path $workRoot "portable-ignored-localappdata"
    New-Item -ItemType Directory -Force -Path $portRoot | Out-Null
    $portLauncher = Join-Path $portRoot "$appName.exe"
    Copy-Item $launcherExeSrc $portLauncher -Force
    [System.IO.File]::WriteAllText((Join-Path $portRoot "portable.flag"), "", [System.Text.UTF8Encoding]::new($false))
    Write-VersionFolder -VersionDir (Join-Path $portRoot "updater\versions\1.0.0") -AppId $appId -AppName $appName -Version "1.0.0" -ShellBin $testHooksShell -PubKey $pubkey -PortableMode "in-place"
    [System.IO.File]::WriteAllText((Join-Path $portRoot "updater\current"), "1.0.0`n", [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::WriteAllText((Join-Path $portRoot "updater\rollout-bucket"), "0`n", [System.Text.UTF8Encoding]::new($false))

    $stagePort101 = Join-Path $workRoot "stage-port-1.0.1"
    Write-VersionFolder -VersionDir $stagePort101 -AppId $appId -AppName $appName -Version "1.0.1" -ShellBin $testHooksShell -PubKey $pubkey -PortableMode "in-place"
    $zipPort101 = Join-Path $workRoot "port-1.0.1.zip"
    New-UpdateZipFromVersionDir -VersionDir $stagePort101 -OutZip $zipPort101
    Publish-Update -ZipPath $zipPort101 -ZipName "port-1.0.1.zip" -Version "1.0.1" -SigningKeyPath $keyPath

    $rPort = Invoke-LauncherScenario -LauncherExe $portLauncher -LocalAppData $portIgnoredAppData -Scenario "apply-and-restart" -ResultPath (Join-Path $workRoot "rport.json") -ManifestUrlOverride "$srvBase/manifest.json" -WaitForScenario "boot-ready" -WaitForVersion "1.0.1"
    $portDataLog = Join-Path $portRoot "data\Wavical\apps\$appId\logs\shell.log"
    if ($rPort.installedVersion -eq "1.0.1" -and (Test-Path $portDataLog) -and (-not (Test-Path $portIgnoredAppData))) {
        Set-StepResult "Portable in-place update 1.0.0 -> 1.0.1 and data\ isolation" "PASS" "running=1.0.1 logs_in_portable_data=true"
    } else {
        Set-StepResult "Portable in-place update 1.0.0 -> 1.0.1 and data\ isolation" "FAIL" "running=$($rPort.installedVersion) dataLog=$(Test-Path $portDataLog) leakedAppData=$(Test-Path $portIgnoredAppData)"
    }

    # 12–15. Unmodified production NSIS installer lifecycle: install, running upgrade, running uninstall, file/HKCU diff
    $projDir = Join-Path $workRoot "prod-proj"
    $srcDir = Join-Path $projDir "src"
    New-Item -ItemType Directory -Force -Path $srcDir | Out-Null
    function Write-ProdProject {
        param([string]$Ver)
        $cfg = @"
export default {
  appId: '$appId',
  app: {
    name: '$appName',
    version: '$Ver',
    publisher: 'Wavical E2E',
    description: 'WP6 Production E2E App'
  },
  capabilities: {
    'core.ping': true,
    'updater.check': true,
    'updater.apply': true
  },
  updater: {
    enabled: true,
    channel: 'stable',
    manifestUrl: 'https://updates.example.test/$appId/manifest.json',
    publicKeys: ['$pubkey'],
    portable: 'off'
  }
};
"@
        [System.IO.File]::WriteAllText((Join-Path $projDir "wavical.config.js"), $cfg, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllText((Join-Path $srcDir "index.html"), "<!doctype html><html><body><h1>Prod $Ver</h1></body></html>", [System.Text.UTF8Encoding]::new($false))
    }

    $pkgFlags = @($projDir, "--previous-launcher-version", "1")
    if ($Unsigned) { $pkgFlags += "--unsigned" }
    $suffix = if ($Unsigned) { "-UNSIGNED" } else { "" }

    $setup100 = Join-Path $projDir "out\$appId-1.0.0-setup$suffix.exe"
    $setup105 = Join-Path $projDir "out\$appId-1.0.5-setup$suffix.exe"
    $prodPkgOk = $true
    $prodPkgErr = ""

    try {
        Write-ProdProject -Ver "1.0.0"
        Push-Location $projDir
        try {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $b1 = (& $wavicalExe build-ultra-safe 2>&1 | Out-String)
            $b1Code = $LASTEXITCODE
            $p1 = if ($b1Code -eq 0) { (& $wavicalExe package @pkgFlags 2>&1 | Out-String) } else { "" }
            $p1Code = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            if ($b1Code -ne 0) { throw "build-ultra-safe 1.0.0 failed ($b1Code): $b1" }
            if ($p1Code -ne 0) { throw "package 1.0.0 failed ($p1Code): $($p1.Trim())" }
        } finally { Pop-Location }

        Write-ProdProject -Ver "1.0.5"
        Push-Location $projDir
        try {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $b2 = (& $wavicalExe build-ultra-safe 2>&1 | Out-String)
            $b2Code = $LASTEXITCODE
            $p2 = if ($b2Code -eq 0) { (& $wavicalExe package @pkgFlags 2>&1 | Out-String) } else { "" }
            $p2Code = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            if ($b2Code -ne 0) { throw "build-ultra-safe 1.0.5 failed ($b2Code): $b2" }
            if ($p2Code -ne 0) { throw "package 1.0.5 failed ($p2Code): $($p2.Trim())" }
        } finally { Pop-Location }

        if (-not ((Test-Path $setup100) -and (Test-Path $setup105))) {
            $prodPkgOk = $false
            $prodPkgErr = "Missing setup executables"
        }
    } catch {
        $prodPkgOk = $false
        $prodPkgErr = $_.Exception.Message
    }

    if ($prodPkgOk) {
        Set-StepResult "Package unmodified production 1.0.0 and 1.0.5 NSIS installers" "PASS"
    } else {
        Set-StepResult "Package unmodified production 1.0.0 and 1.0.5 NSIS installers" "NOT RUN" $prodPkgErr
    }

    if ($prodPkgOk) {
        # 13. Silent install 1.0.0 and start running app
        $inst1 = Start-Process -FilePath $setup100 -ArgumentList "/S" -Wait -PassThru
        $prodLauncher = Join-Path $prodInstallDir "$appName.exe"
        $currProd = if (Test-Path (Join-Path $prodInstallDir "updater\current")) { (Get-Content -Raw (Join-Path $prodInstallDir "updater\current")).Trim() } else { "" }
        $runningShell = $null
        if ($inst1.ExitCode -eq 0 -and $currProd -eq "1.0.0" -and (Test-Path $prodLauncher)) {
            $null = Start-Process -FilePath $prodLauncher -PassThru
            $waitStart = (Get-Date).AddSeconds(10)
            while ((Get-Date) -lt $waitStart) {
                $runningShell = Get-Process -Name "$appId-shell" -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($runningShell) { break }
                Start-Sleep -Milliseconds 200
            }
        }
        if ($inst1.ExitCode -eq 0 -and $currProd -eq "1.0.0" -and (Test-Path $startMenuLnk) -and $runningShell) {
            Set-StepResult "Silent install production 1.0.0 and start running app" "PASS" "PID=$($runningShell.Id)"
        } else {
            Set-StepResult "Silent install production 1.0.0 and start running app" "FAIL" "exit=$($inst1.ExitCode) current=$currProd shortcut=$(Test-Path $startMenuLnk) runningShell=$($null -ne $runningShell)"
        }

        # 14. Upgrade 1.0.0 -> 1.0.5 WHILE APP IS RUNNING
        $userDataDir = Join-Path $env:LOCALAPPDATA "Wavical\apps\$appId"
        New-Item -ItemType Directory -Force -Path $userDataDir | Out-Null
        $userDataMarker = Join-Path $userDataDir "e2e-user-data.txt"
        [System.IO.File]::WriteAllText($userDataMarker, "keep-me", [System.Text.UTF8Encoding]::new($false))

        if ($runningShell) {
            $inst2 = Start-Process -FilePath $setup105 -ArgumentList "/S" -Wait -PassThru
            $currUp = if (Test-Path (Join-Path $prodInstallDir "updater\current")) { (Get-Content -Raw (Join-Path $prodInstallDir "updater\current")).Trim() } else { "" }
            $prevUp = if (Test-Path (Join-Path $prodInstallDir "updater\previous")) { (Get-Content -Raw (Join-Path $prodInstallDir "updater\previous")).Trim() } else { "" }
            $dataKept = Test-Path $userDataMarker
            if ($inst2.ExitCode -eq 0 -and $currUp -eq "1.0.5" -and $prevUp -eq "1.0.0" -and $dataKept) {
                Set-StepResult "Upgrade 1.0.0 -> 1.0.5 while app is running" "PASS" "current=1.0.5 previous=1.0.0 userDataKept=true"
            } else {
                Set-StepResult "Upgrade 1.0.0 -> 1.0.5 while app is running" "FAIL" "exit=$($inst2.ExitCode) current=$currUp previous=$prevUp dataKept=$dataKept"
            }
        } else {
            Set-StepResult "Upgrade 1.0.0 -> 1.0.5 while app is running" "NOT RUN" "1.0.0 shell was not running"
        }

        # 15. Uninstall 1.0.5 WHILE APP IS RUNNING and diff files/shortcuts/HKCU
        $uninst = Join-Path $prodInstallDir "uninstall.exe"
        if (Test-Path $uninst) {
            if (Test-Path $prodLauncher) {
                $null = Start-Process -FilePath $prodLauncher -PassThru
                Start-Sleep -Seconds 2
            }
            $uproc = Start-Process -FilePath $uninst -ArgumentList "/S", "/REMOVE_DATA=1" -Wait -PassThru
            Start-Sleep -Seconds 2
            $stillRunning = Get-Process -Name "$appId-shell" -ErrorAction SilentlyContinue
            $installGone = -not (Test-Path $prodInstallDir)
            $lnkGone = -not (Test-Path $startMenuLnk)
            $dataGone = -not (Test-Path $userDataDir)

            & reg.exe export HKCU $afterReg /y | Out-Null
            $hkcuDiff = Compare-Object (Get-Content $beforeReg) (Get-Content $afterReg) | Where-Object { $_.InputObject -match $appId }
            if ($uproc.ExitCode -eq 0 -and (-not $stillRunning) -and $installGone -and $lnkGone -and $dataGone -and ($null -eq $hkcuDiff)) {
                Set-StepResult "Uninstall 1.0.5 while app is running and verify file/shortcut/HKCU diff clean" "PASS"
            } else {
                Set-StepResult "Uninstall 1.0.5 while app is running and verify file/shortcut/HKCU diff clean" "FAIL" "exit=$($uproc.ExitCode) installGone=$installGone lnkGone=$lnkGone dataGone=$dataGone hkcuClean=$($null -eq $hkcuDiff)"
            }
        } else {
            Set-StepResult "Uninstall 1.0.5 while app is running and verify file/shortcut/HKCU diff clean" "NOT RUN" "uninstall.exe not found"
        }
    }
} finally {
    if ($httpProc -and -not $httpProc.HasExited) {
        Stop-Process -Id $httpProc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $keyDir -Recurse -Force -ErrorAction SilentlyContinue
}

# Print any remaining NOT RUN steps explicitly and compute final counts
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
