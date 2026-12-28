<#
.SYNOPSIS
  Phase 5 / 5.5 E2E Bundle Builder (runs on the developer PC).

.DESCRIPTION
  Builds a single self-contained folder (`-OutDir`, default `out\e2e-phase5-bundle`) containing
  everything needed to execute `e2e-phase5-vm.ps1` on a clean Windows PC with ONLY Windows
  PowerShell 5.1 (no Rust, Node, NSIS, or Visual Studio):
    - Unmodified production 1.0.0 and 1.0.5 NSIS installers (`installers\`)
    - Freshly rebuilt isolated `test-hooks` shell (`bins\wavical-shell-test-hooks.exe`) —
      NEVER reuses an old binary and verifies shipped production `wavical-shell.exe` is untouched
    - Real launcher v1 and distinct v2 binary (`bins\wavical-launcher.exe`, `bins\wavical-launcher-v2.exe`)
    - Initial 1.0.0 standard & portable version layouts (`initial\`)
    - All update payload zips and pre-signed Ed25519 manifests (`updates\`) pointing to fixed
      `http://127.0.0.1:<Port>/...` URLs:
        * `1.0.1` (valid update)
        * `1.0.2-tampered` (1-byte tampered zip after signing)
        * `1.0.2-wrong-key` (valid zip signed with wrong Ed25519 key)
        * `1.0.3-crash` (valid update used for 2-strike crash rollback test)
        * `1.0.4-launcher-v2` (valid update bundling v2 launcher with launcherVersion=2)
        * `portable-1.0.1` (valid portable in-place update)
    - Throwaway Ed25519 public keys (`keys\release.pub`, `keys\wrong.pub`); private signing keys
      are created in `$env:TEMP` outside the repo and deleted in `finally {}`
    - `bundle-meta.json`, `SHA256SUMS.txt`, and a copy of `e2e-phase5-vm.ps1`

.PARAMETER OutDir
  Output folder for the self-contained VM bundle (default: `<repo>\out\e2e-phase5-bundle`).

.PARAMETER Port
  Fixed loopback port embedded in signed manifest payload URLs (default: 18425).

.PARAMETER Unsigned
  Pass `-Unsigned` to invoke `wavical package --unsigned` when no Authenticode cert is configured.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\e2e-phase5-build.ps1 -Unsigned
#>
param(
    [string]$OutDir = "",
    [int]$Port = 18425,
    [switch]$Unsigned,
    [string]$WavicalBin = "",
    [string]$LauncherBin = "",
    [string]$ProdShellBin = ""
)

$ErrorActionPreference = "Stop"

if ($Port -lt 1024 -or $Port -gt 65535) {
    throw "Port must be between 1024 and 65535 (got $Port)."
}

foreach ($rfVar in @("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS")) {
    if (Test-Path "Env:$rfVar") {
        throw "Refusing to build E2E bundle: environment variable $rfVar is set, which overrides .cargo/config.toml (+crt-static). Unset $rfVar and retry."
    }
}

function Resolve-ReleaseBinary {
    param(
        [string]$Explicit,
        [string]$RepoRoot,
        [string]$Package,
        [string]$BinName,
        [string]$Label
    )
    if ($Explicit) {
        if (Test-Path $Explicit) { return (Resolve-Path $Explicit).Path }
        throw "$Label not found at explicit path '$Explicit'"
    }

    Write-Host "  Rebuilding $Label in release mode (cargo build --release --locked -p $Package --bin $BinName)..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        & cargo build --release --locked -p $Package --bin $BinName
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release --locked -p $Package --bin $BinName failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }

    $releasePath = Join-Path $RepoRoot ("target\release\" + $BinName + ".exe")
    if (-not (Test-Path $releasePath)) {
        throw "Rebuilt release $Label missing at '$releasePath' (debug fallback is disabled)"
    }
    return (Resolve-Path $releasePath).Path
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

function Assert-StaticCrtImports {
    param([string]$ExePath, [string]$VerifyPkgJs)
    $checkCode = @"
const { checkNoDynamicCrtImports } = require(process.argv[1]);
const imports = checkNoDynamicCrtImports(process.argv[2]);
console.log('OK (' + imports.length + ' DLLs): ' + process.argv[2]);
"@
    $out = & node -e $checkCode $VerifyPkgJs $ExePath 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Static CRT check failed for '$ExePath': $($out | Out-String)"
    }
    Write-Host "  [CRT OK] $($out | Out-String)".TrimEnd() -ForegroundColor Green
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
    $html = "<!doctype html><html><head><title>$AppName</title></head><body><h1>$AppName v$Version</h1></body></html>"
    [System.IO.File]::WriteAllText($htmlPath, $html, (New-Object System.Text.UTF8Encoding($false)))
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
    [System.IO.File]::WriteAllText((Join-Path $appDir "wavical-manifest.json"), $manifestJson, (New-Object System.Text.UTF8Encoding($false)))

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
    [System.IO.File]::WriteAllText((Join-Path $VersionDir "package.json"), $pkgJson, (New-Object System.Text.UTF8Encoding($false)))
}

function New-UpdateZipFromVersionDir {
    param([string]$VersionDir, [string]$OutZip)
    if (Test-Path $OutZip) { Remove-Item $OutZip -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($VersionDir, $OutZip)
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$verifyPkgJs = (Resolve-Path (Join-Path $PSScriptRoot "verify-package.js")).Path
$vmScriptSrc = (Resolve-Path (Join-Path $PSScriptRoot "e2e-phase5-vm.ps1")).Path

if (-not $OutDir) {
    $OutDir = Join-Path $repoRoot "out\e2e-phase5-bundle"
}
$OutDir = [System.IO.Path]::GetFullPath($OutDir)

$appId = "wp6-e2e-app"
$appName = "WP6 E2E App"
$srvBase = "http://127.0.0.1:$Port"

Write-Host "=== Wavical Phase 5 / 5.5 E2E Bundle Builder ===" -ForegroundColor Cyan
Write-Host "Repo root:  $repoRoot"
Write-Host "Out dir:    $OutDir"
Write-Host "Fixed port: $Port ($srvBase)"

Write-Host "[0/7] Ensuring fresh release binaries (wavical, wavical-launcher, production wavical-shell)..." -ForegroundColor Cyan
$wavicalExe = Resolve-ReleaseBinary -Explicit $WavicalBin -RepoRoot $repoRoot -Package "wavical-cli" -BinName "wavical" -Label "wavical.exe"
$launcherExeSrc = Resolve-ReleaseBinary -Explicit $LauncherBin -RepoRoot $repoRoot -Package "wavical-launcher" -BinName "wavical-launcher" -Label "wavical-launcher.exe"
$prodShellSrc = Resolve-ReleaseBinary -Explicit $ProdShellBin -RepoRoot $repoRoot -Package "wavical-shell" -BinName "wavical-shell" -Label "production wavical-shell.exe"

$workTemp = Join-Path $env:TEMP ("wavical-e2e-build-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$keyTemp = Join-Path $env:TEMP ("wavical-e2e-keys-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$testHooksTargetDir = Join-Path $repoRoot "target\e2e-test-hooks-shell"

Write-Host "CLI:        $wavicalExe"
Write-Host "Launcher:   $launcherExeSrc"
Write-Host "Prod shell: $prodShellSrc"

New-Item -ItemType Directory -Force -Path $workTemp, $keyTemp | Out-Null

try {
    # 1. Record production shell hashes BEFORE rebuilding test-hooks shell
    $prodReleasePath = Join-Path $repoRoot "target\release\wavical-shell.exe"
    $prodReleaseBefore = if (Test-Path $prodReleasePath) { Get-FileSha256Hex $prodReleasePath } else { $null }
    $prodSelectedBefore = Get-FileSha256Hex $prodShellSrc

    # 2. ALWAYS rebuild the isolated test-hooks shell (never reuse an old binary)
    Write-Host "[1/7] Rebuilding isolated test-hooks shell (never reusing old binary)..." -ForegroundColor Cyan
    $testHooksShell = Join-Path $testHooksTargetDir "debug\wavical-shell.exe"
    if (Test-Path $testHooksShell) {
        Remove-Item $testHooksShell -Force
    }
    $buildStartUtc = [DateTime]::UtcNow.AddSeconds(-1)
    Push-Location $repoRoot
    try {
        & cargo build -p wavical-shell --bin wavical-shell --features test-hooks --target-dir $testHooksTargetDir
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build test-hooks shell failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
    if (-not (Test-Path $testHooksShell)) {
        throw "Rebuilt test-hooks shell missing at '$testHooksShell'"
    }
    $rebuiltTimeUtc = (Get-Item $testHooksShell).LastWriteTimeUtc
    if ($rebuiltTimeUtc -lt $buildStartUtc) {
        throw "Test-hooks shell timestamp ($rebuiltTimeUtc) predates build start ($buildStartUtc); refusing stale binary"
    }

    # Verify shipped production shell binaries were NOT touched
    $prodReleaseAfter = if (Test-Path $prodReleasePath) { Get-FileSha256Hex $prodReleasePath } else { $null }
    $prodSelectedAfter = Get-FileSha256Hex $prodShellSrc
    if (($prodReleaseBefore -ne $prodReleaseAfter) -or ($prodSelectedBefore -ne $prodSelectedAfter)) {
        throw "Shipped production wavical-shell.exe SHA-256 changed while building test-hooks shell!"
    }
    Write-Host "  Rebuilt test-hooks shell cleanly; production wavical-shell.exe untouched." -ForegroundColor Green

    # 3. Verify static CRT imports on all binaries going into the bundle
    Write-Host "[2/7] Checking static CRT PE imports on all binaries..." -ForegroundColor Cyan
    Assert-StaticCrtImports -ExePath $wavicalExe -VerifyPkgJs $verifyPkgJs
    Assert-StaticCrtImports -ExePath $launcherExeSrc -VerifyPkgJs $verifyPkgJs
    Assert-StaticCrtImports -ExePath $prodShellSrc -VerifyPkgJs $verifyPkgJs
    Assert-StaticCrtImports -ExePath $testHooksShell -VerifyPkgJs $verifyPkgJs

    # 4. Prepare clean output directory structure
    Write-Host "[3/7] Creating clean bundle folder at '$OutDir'..." -ForegroundColor Cyan
    if (Test-Path $OutDir) {
        Remove-Item $OutDir -Recurse -Force
    }
    $binsDir = Join-Path $OutDir "bins"
    $keysDir = Join-Path $OutDir "keys"
    $initialDir = Join-Path $OutDir "initial"
    $updatesDir = Join-Path $OutDir "updates"
    $installersDir = Join-Path $OutDir "installers"
    New-Item -ItemType Directory -Force -Path $binsDir, $keysDir, $initialDir, $updatesDir, $installersDir | Out-Null

    Copy-Item $vmScriptSrc (Join-Path $OutDir "e2e-phase5-vm.ps1") -Force

    # Copy launcher v1, build distinct launcher v2 (PE overlay bytes), copy test-hooks shell
    $bundleLauncherV1 = Join-Path $binsDir "wavical-launcher.exe"
    $bundleLauncherV2 = Join-Path $binsDir "wavical-launcher-v2.exe"
    $bundleTestHooksShell = Join-Path $binsDir "wavical-shell-test-hooks.exe"
    Copy-Item $launcherExeSrc $bundleLauncherV1 -Force
    Copy-Item $testHooksShell $bundleTestHooksShell -Force

    $origLauncherBytes = [System.IO.File]::ReadAllBytes($launcherExeSrc)
    $overlay = [System.Text.Encoding]::ASCII.GetBytes("WAVICAL_E2E_L2_0")
    $v2Bytes = New-Object byte[] ($origLauncherBytes.Length + $overlay.Length)
    [Array]::Copy($origLauncherBytes, 0, $v2Bytes, 0, $origLauncherBytes.Length)
    [Array]::Copy($overlay, 0, $v2Bytes, $origLauncherBytes.Length, $overlay.Length)
    [System.IO.File]::WriteAllBytes($bundleLauncherV2, $v2Bytes)

    $launcherV1Sha = Get-FileSha256Hex $bundleLauncherV1
    $launcherV2Sha = Get-FileSha256Hex $bundleLauncherV2
    $testHooksSha = Get-FileSha256Hex $bundleTestHooksShell

    # 5. Generate throwaway Ed25519 keys outside repo; write ONLY public keys into bundle
    Write-Host "[4/7] Generating throwaway Ed25519 signing keys (private keys stay in TEMP only)..." -ForegroundColor Cyan
    $keyPath = Join-Path $keyTemp "release.key"
    $wrongKeyPath = Join-Path $keyTemp "wrong.key"
    $pubkey = (& $wavicalExe signer keygen --out $keyPath).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $pubkey) { throw "wavical signer keygen (release.key) failed" }
    $wrongPubkey = (& $wavicalExe signer keygen --out $wrongKeyPath).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $wrongPubkey) { throw "wavical signer keygen (wrong.key) failed" }

    [System.IO.File]::WriteAllText((Join-Path $keysDir "release.pub"), "$pubkey`n", (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $keysDir "wrong.pub"), "$wrongPubkey`n", (New-Object System.Text.UTF8Encoding($false)))

    # Local Ed25519 manifest signer helper (runs on dev PC with Node, using key from wavical signer keygen)
    $localSignScript = Join-Path $workTemp "sign-local-manifest.js"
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

    function Build-SignedScenario {
        param(
            [string]$ScenarioName,
            [string]$Version,
            [string]$ZipName,
            [string]$SigningKeyPath,
            [string]$PortableMode = "off",
            [int]$LauncherVersion = 1,
            [string]$BundledLauncherBin = "",
            [switch]$TamperZipAfterSigning
        )
        $stageDir = Join-Path $workTemp "stage-$ScenarioName"
        $scenOut = Join-Path $updatesDir $ScenarioName
        New-Item -ItemType Directory -Force -Path $scenOut | Out-Null

        Write-VersionFolder -VersionDir $stageDir -AppId $appId -AppName $appName -Version $Version -ShellBin $bundleTestHooksShell -PubKey $pubkey -PortableMode $PortableMode -LauncherVersion $LauncherVersion -BundledLauncherBin $BundledLauncherBin
        $zipPath = Join-Path $scenOut $ZipName
        New-UpdateZipFromVersionDir -VersionDir $stageDir -OutZip $zipPath

        $zipSize = (Get-Item $zipPath).Length
        $zipSha = Get-FileSha256Hex $zipPath
        $nowUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $manObj = [ordered]@{
            appId                   = $appId
            version                 = $Version
            channel                 = "stable"
            minimumSupportedVersion = "1.0.0"
            expires                 = [int64]($nowUnix + 14 * 86400)
            rolloutPercent          = 100
            payloadUrl              = "$srvBase/$ScenarioName/$ZipName"
            payloadSize             = [int64]$zipSize
            payloadSha256           = $zipSha
            releaseNotes            = "Release $Version ($ScenarioName)"
        }
        $manPath = Join-Path $scenOut "manifest.json"
        [System.IO.File]::WriteAllText($manPath, ($manObj | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
        & node $localSignScript $SigningKeyPath $manPath
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to sign manifest for scenario '$ScenarioName'"
        }

        if ($TamperZipAfterSigning) {
            $bytes = [System.IO.File]::ReadAllBytes($zipPath)
            $bytes[0] = $bytes[0] -bxor 0xFF
            [System.IO.File]::WriteAllBytes($zipPath, $bytes)
        }
        Write-Host "  Built scenario '$ScenarioName' (v$Version -> $srvBase/$ScenarioName/manifest.json)"
    }

    # 6. Build initial 1.0.0 layouts and all signed update scenarios
    Write-Host "[5/7] Building initial 1.0.0 layouts and signed update payloads..." -ForegroundColor Cyan
    Write-VersionFolder -VersionDir (Join-Path $initialDir "e2e-1.0.0") -AppId $appId -AppName $appName -Version "1.0.0" -ShellBin $bundleTestHooksShell -PubKey $pubkey -PortableMode "off"
    Write-VersionFolder -VersionDir (Join-Path $initialDir "portable-1.0.0") -AppId $appId -AppName $appName -Version "1.0.0" -ShellBin $bundleTestHooksShell -PubKey $pubkey -PortableMode "in-place"

    Build-SignedScenario -ScenarioName "1.0.1" -Version "1.0.1" -ZipName "1.0.1.zip" -SigningKeyPath $keyPath
    Build-SignedScenario -ScenarioName "1.0.2-tampered" -Version "1.0.2" -ZipName "1.0.2.zip" -SigningKeyPath $keyPath -TamperZipAfterSigning
    Build-SignedScenario -ScenarioName "1.0.2-wrong-key" -Version "1.0.2" -ZipName "1.0.2.zip" -SigningKeyPath $wrongKeyPath
    Build-SignedScenario -ScenarioName "1.0.3-crash" -Version "1.0.3" -ZipName "1.0.3.zip" -SigningKeyPath $keyPath
    Build-SignedScenario -ScenarioName "1.0.4-launcher-v2" -Version "1.0.4" -ZipName "1.0.4.zip" -SigningKeyPath $keyPath -LauncherVersion 2 -BundledLauncherBin $bundleLauncherV2
    Build-SignedScenario -ScenarioName "portable-1.0.1" -Version "1.0.1" -ZipName "port-1.0.1.zip" -SigningKeyPath $keyPath -PortableMode "in-place"

    # 7. Package unmodified production 1.0.0 and 1.0.5 NSIS installers
    Write-Host "[6/7] Packaging unmodified production 1.0.0 and 1.0.5 NSIS installers..." -ForegroundColor Cyan
    $projDir = Join-Path $workTemp "prod-proj"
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
  window: {
    title: '$appName',
    width: 800,
    height: 600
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
        [System.IO.File]::WriteAllText((Join-Path $projDir "wavical.config.js"), $cfg, (New-Object System.Text.UTF8Encoding($false)))
        [System.IO.File]::WriteAllText((Join-Path $srcDir "index.html"), "<!doctype html><html><head><title>$appName</title></head><body><h1>Prod $Ver</h1></body></html>", (New-Object System.Text.UTF8Encoding($false)))
    }

    $pkgFlags = @($projDir, "--previous-launcher-version", "1")
    if ($Unsigned) { $pkgFlags += "--unsigned" }
    $suffix = if ($Unsigned) { "-UNSIGNED" } else { "" }

    $setup100Name = "$appId-1.0.0-setup$suffix.exe"
    $setup105Name = "$appId-1.0.5-setup$suffix.exe"
    $setup100Src = Join-Path $projDir "out\$setup100Name"
    $setup105Src = Join-Path $projDir "out\$setup105Name"

    foreach ($ver in @("1.0.0", "1.0.5")) {
        Write-ProdProject -Ver $ver
        $prevShellEnv = $env:WAVICAL_SHELL_BIN
        $prevLauncherEnv = $env:WAVICAL_LAUNCHER_BIN
        $env:WAVICAL_SHELL_BIN = $prodShellSrc
        $env:WAVICAL_LAUNCHER_BIN = $launcherExeSrc
        Push-Location $projDir
        try {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $bOut = (& $wavicalExe build-ultra-safe 2>&1 | Out-String)
            $bCode = $LASTEXITCODE
            $pOut = if ($bCode -eq 0) { (& $wavicalExe package @pkgFlags 2>&1 | Out-String) } else { "" }
            $pCode = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            if ($bCode -ne 0) { throw "wavical build-ultra-safe $ver failed ($bCode): $($bOut.Trim())" }
            if ($pCode -ne 0) { throw "wavical package $ver failed ($pCode): $($pOut.Trim())" }
        } finally {
            Pop-Location
            if ($null -eq $prevShellEnv) { Remove-Item Env:WAVICAL_SHELL_BIN -ErrorAction SilentlyContinue } else { $env:WAVICAL_SHELL_BIN = $prevShellEnv }
            if ($null -eq $prevLauncherEnv) { Remove-Item Env:WAVICAL_LAUNCHER_BIN -ErrorAction SilentlyContinue } else { $env:WAVICAL_LAUNCHER_BIN = $prevLauncherEnv }
        }
    }

    if (-not ((Test-Path $setup100Src) -and (Test-Path $setup105Src))) {
        throw "Expected production installers not produced ($setup100Src, $setup105Src)"
    }
    Copy-Item $setup100Src (Join-Path $installersDir $setup100Name) -Force
    Copy-Item $setup105Src (Join-Path $installersDir $setup105Name) -Force

    # 8. Write bundle-meta.json and SHA256SUMS.txt
    Write-Host "[7/7] Writing bundle-meta.json and SHA256SUMS.txt..." -ForegroundColor Cyan
    $gitCommit = (& git -C $repoRoot rev-parse --short HEAD 2>$null)
    if ($gitCommit) { $gitCommit = $gitCommit.Trim() } else { $gitCommit = "unknown" }

    $metaObj = [ordered]@{
        schemaVersion      = 1
        builtAtUtc         = [DateTime]::UtcNow.ToString("o")
        gitCommit          = $gitCommit
        appId              = $appId
        appName            = $appName
        port               = $Port
        unsigned           = [bool]$Unsigned
        publicKey          = $pubkey
        wrongPublicKey     = $wrongPubkey
        launcherV1Sha256   = $launcherV1Sha
        launcherV2Sha256   = $launcherV2Sha
        testHooksSha256    = $testHooksSha
        setup100RelPath    = "installers\$setup100Name"
        setup105RelPath    = "installers\$setup105Name"
    }
    [System.IO.File]::WriteAllText(
        (Join-Path $OutDir "bundle-meta.json"),
        ($metaObj | ConvertTo-Json -Depth 6),
        (New-Object System.Text.UTF8Encoding($false))
    )

    $allFiles = Get-ChildItem -Path $OutDir -Recurse -File | Sort-Object FullName
    $sumLines = New-Object System.Collections.Generic.List[string]
    foreach ($f in $allFiles) {
        if ($f.Name -eq "SHA256SUMS.txt") { continue }
        $rel = $f.FullName.Substring($OutDir.Length).TrimStart('\', '/')
        $hash = Get-FileSha256Hex $f.FullName
        $sumLines.Add("$hash  $rel")
    }
    [System.IO.File]::WriteAllText(
        (Join-Path $OutDir "SHA256SUMS.txt"),
        (($sumLines -join "`n") + "`n"),
        (New-Object System.Text.UTF8Encoding($false))
    )

    Write-Host ""
    Write-Host "Bundle created successfully at: $OutDir" -ForegroundColor Green
    Write-Host "Files hashed: $($sumLines.Count)"
    Write-Host "Copy this folder to a clean Windows PC and run:" -ForegroundColor Cyan
    Write-Host "  powershell -ExecutionPolicy Bypass -File .\e2e-phase5-vm.ps1"
    exit 0
} finally {
    Remove-Item $workTemp -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $keyTemp -Recurse -Force -ErrorAction SilentlyContinue
}
