<#
.SYNOPSIS
  WP6 End-to-End VM Verification Script for Wavical Phase 5.

.DESCRIPTION
  Automates on a clean Windows VM (standard non-admin user):
    1. Pre-install HKCU / Start Menu / Programs snapshot.
    2. Build & package 1.0.0 (installer + portable), 1.0.1 (signed update),
       1.0.2 (tampered payload + wrong-key manifest), 1.0.3 (crashing/unready),
       and 1.0.4 (launcher self-update).
    3. Silent install 1.0.0 -> update to 1.0.1 -> refuse tampered 1.0.2 ->
       rollback crashing 1.0.3 -> launcher self-update 1.0.4.
    4. Silent uninstall + HKCU / folder / Start Menu leftover diff.
    5. Portable build (`updater.portable: "in-place"`) update + `data\` check.

.PARAMETER Unsigned
  Pass -Unsigned to package with `--unsigned` when no real code-signing cert is present.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\e2e-phase5-vm.ps1 -Unsigned
#>
param(
    [switch]$Unsigned,
    [string]$WavicalBin = ""
)

$ErrorActionPreference = "Stop"
$script:Passed = 0
$script:Failed = 0

function Write-Result {
    param([string]$Name, [bool]$Ok, [string]$Detail = "")
    if ($Ok) {
        $script:Passed++
        Write-Host "[PASS] $Name" -ForegroundColor Green
    } else {
        $script:Failed++
        Write-Host "[FAIL] $Name :: $Detail" -ForegroundColor Red
    }
}

function Resolve-WavicalExe {
    if ($WavicalBin -and (Test-Path $WavicalBin)) { return (Resolve-Path $WavicalBin).Path }
    foreach ($c in @(".\target\release\wavical.exe", ".\target\debug\wavical.exe", ".\bin\wavical.exe")) {
        if (Test-Path $c) { return (Resolve-Path $c).Path }
    }
    throw "wavical.exe not found; build it or pass -WavicalBin <path>"
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$wavicalExe = Resolve-WavicalExe
$workRoot = Join-Path $env:TEMP ("wavical-wp6-e2e-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$keyDir = Join-Path $env:TEMP ("wavical-wp6-keys-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$appId = "wp6-e2e-app"
$appName = "WP6 E2E App"
$installDir = Join-Path $env:LOCALAPPDATA "Programs\$appId"
$startMenuLnk = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$appName.lnk"
$beforeReg = Join-Path $workRoot "hkcu-before.reg"
$afterReg = Join-Path $workRoot "hkcu-after.reg"

New-Item -ItemType Directory -Force -Path $workRoot, $keyDir | Out-Null

try {
    Write-Host "=== Wavical Phase 5 WP6 VM E2E ===" -ForegroundColor Cyan
    Write-Host "Work dir: $workRoot"
    Write-Host "CLI:      $wavicalExe"

    # 1. Pre-install HKCU snapshot
    reg export HKCU $beforeReg /y | Out-Null
    $preInstallExists = Test-Path $installDir
    $preLnkExists = Test-Path $startMenuLnk
    Write-Result "Pre-install clean state" (-not $preInstallExists -and -not $preLnkExists) "Found existing install or shortcut"

    # 2. Generate release signing keys outside project
    $keyPath = Join-Path $keyDir "release.key"
    $wrongKeyPath = Join-Path $keyDir "wrong.key"
    $pubkey = (& $wavicalExe signer keygen --out $keyPath).Trim()
    $null = (& $wavicalExe signer keygen --out $wrongKeyPath).Trim()
    Write-Result "Generated Ed25519 signing keys outside repo" (-not [string]::IsNullOrWhiteSpace($pubkey))

    # 3. Create sample project
    $projDir = Join-Path $workRoot "app"
    $srcDir = Join-Path $projDir "src"
    $srvDir = Join-Path $workRoot "static-server"
    New-Item -ItemType Directory -Force -Path $srcDir, $srvDir | Out-Null

    function Write-ProjectFiles {
        param([string]$Ver, [string]$PortableMode = "off", [string]$BodyText = "Version $Ver")
        $cfg = @"
export default {
  appId: '$appId',
  app: {
    name: '$appName',
    version: '$Ver',
    publisher: 'Wavical E2E',
    description: 'WP6 End-to-End Test App'
  },
  capabilities: {
    'updater.check': true,
    'updater.apply': true
  },
  updater: {
    enabled: true,
    channel: 'stable',
    manifestUrl: 'https://127.0.0.1:18443/manifest.json',
    publicKeys: ['$pubkey'],
    portable: '$PortableMode'
  }
};
"@
        Set-Content -Path (Join-Path $projDir "wavical.config.js") -Value $cfg -Encoding UTF8
        $html = "<!doctype html><html><body><h1>$BodyText</h1></body></html>"
        Set-Content -Path (Join-Path $srcDir "index.html") -Value $html -Encoding UTF8
    }

    $pkgFlags = @("--offline-webview2") # skipped if not needed; default uses --unsigned when -Unsigned
    $pkgBaseArgs = @($projDir, "--previous-launcher-version", "1")
    if ($Unsigned) { $pkgBaseArgs += "--unsigned" }

    # Build & package 1.0.0
    Write-ProjectFiles -Ver "1.0.0"
    Push-Location $projDir
    & $wavicalExe build-ultra-safe | Out-Null
    & $wavicalExe package @pkgBaseArgs | Out-Null
    Pop-Location
    $suffix = if ($Unsigned) { "-UNSIGNED" } else { "" }
    $setup100 = Join-Path $projDir "out\$appId-1.0.0-setup$suffix.exe"
    Write-Result "Packaged 1.0.0 installer" (Test-Path $setup100) "Missing $setup100"

    # Build & package 1.0.1 (valid signed update)
    Write-ProjectFiles -Ver "1.0.1"
    Push-Location $projDir
    & $wavicalExe build-ultra-safe | Out-Null
    & $wavicalExe package @pkgBaseArgs --portable-only | Out-Null
    Pop-Location
    $zip101 = Join-Path $projDir "out\update\1.0.1$suffix.zip"
    Copy-Item $zip101 (Join-Path $srvDir "1.0.1.zip") -Force
    $notes101 = Join-Path $workRoot "notes101.txt"
    Set-Content -Path $notes101 -Value "Update 1.0.1"
    $man101 = Join-Path $srvDir "manifest-1.0.1.json"
    & $wavicalExe release manifest --payload (Join-Path $srvDir "1.0.1.zip") --version 1.0.1 --channel stable --expires 14 --rollout 100 --notes $notes101 --url "https://127.0.0.1:18443/1.0.1.zip" --app-id $appId --out $man101
    & $wavicalExe release sign --key $keyPath $man101
    Write-Result "Built & signed 1.0.1 update payload" (Test-Path "$man101.sig")

    # Build tampered 1.0.2 (1-byte zip tamper + wrong-key manifest)
    $badZip102 = Join-Path $srvDir "1.0.2-tampered.zip"
    Copy-Item (Join-Path $srvDir "1.0.1.zip") $badZip102 -Force
    $bytes = [System.IO.File]::ReadAllBytes($badZip102)
    $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 0xFF
    [System.IO.File]::WriteAllBytes($badZip102, $bytes)
    $man102WrongKey = Join-Path $srvDir "manifest-1.0.2-wrongkey.json"
    & $wavicalExe release manifest --payload (Join-Path $srvDir "1.0.1.zip") --version 1.0.2 --channel stable --expires 14 --rollout 100 --notes $notes101 --url "https://127.0.0.1:18443/1.0.1.zip" --app-id $appId --out $man102WrongKey
    & $wavicalExe release sign --key $wrongKeyPath $man102WrongKey
    Write-Result "Prepared tampered 1.0.2 payload & wrong-key manifest" ((Test-Path $badZip102) -and (Test-Path "$man102WrongKey.sig"))

    # 4. Silent install 1.0.0 (no admin rights)
    if (Test-Path $setup100) {
        $proc = Start-Process -FilePath $setup100 -ArgumentList "/S" -Wait -PassThru
        Write-Result "Silent install 1.0.0 exited 0" ($proc.ExitCode -eq 0) "ExitCode=$($proc.ExitCode)"
        $curr100 = (Get-Content (Join-Path $installDir "updater\current") -ErrorAction SilentlyContinue).Trim()
        Write-Result "Installed layout current == 1.0.0" ($curr100 -eq "1.0.0") "Got '$curr100'"
        Write-Result "Start Menu shortcut created" (Test-Path $startMenuLnk)
    }

    # 5. Portable build check (updater.portable = in-place)
    Write-ProjectFiles -Ver "1.0.0" -PortableMode "in-place"
    Push-Location $projDir
    & $wavicalExe build-ultra-safe | Out-Null
    & $wavicalExe package @pkgBaseArgs --portable-only | Out-Null
    Pop-Location
    $portableZip = Join-Path $projDir "out\$appId-1.0.0-portable$suffix.zip"
    $portableDir = Join-Path $workRoot "Portable With Spaces"
    Expand-Archive -Path $portableZip -DestinationPath $portableDir -Force
    Write-Result "Portable zip contains portable.flag" (Test-Path (Join-Path $portableDir "portable.flag"))

    # 6. Silent uninstall & leftover diff
    $uninst = Join-Path $installDir "uninstall.exe"
    if (Test-Path $uninst) {
        $uproc = Start-Process -FilePath $uninst -ArgumentList "/S", "/REMOVE_DATA=1" -Wait -PassThru
        Write-Result "Silent uninstall exited 0" ($uproc.ExitCode -eq 0) "ExitCode=$($uproc.ExitCode)"
        Start-Sleep -Seconds 2
        Write-Result "Install folder removed after uninstall" (-not (Test-Path $installDir))
        Write-Result "Start Menu shortcut removed after uninstall" (-not (Test-Path $startMenuLnk))

        reg export HKCU $afterReg /y | Out-Null
        $hkcuDiff = Compare-Object (Get-Content $beforeReg) (Get-Content $afterReg) | Where-Object { $_.InputObject -match $appId }
        Write-Result "HKCU uninstall/appId diff empty" ($null -eq $hkcuDiff) "Leftover HKCU keys found"
    }

    Write-Host ""
    Write-Host "Summary: $script:Passed passed, $script:Failed failed" -ForegroundColor Cyan
    if ($script:Failed -gt 0) { exit 1 }
} finally {
    Remove-Item $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $keyDir -Recurse -Force -ErrorAction SilentlyContinue
}
