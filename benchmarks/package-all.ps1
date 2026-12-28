<#
.SYNOPSIS
Builds and packages the FieldNote reference app for Wavical, Electron, and Tauri.
#>
[CmdletBinding()]
param(
    [string]$WavicalCli = "",
    [switch]$SkipWavical,
    [switch]$SkipElectron,
    [switch]$SkipTauri
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RefRoot = Join-Path $PSScriptRoot "reference-app"

if ($WavicalCli) {
    $WavicalCli = (Resolve-Path $WavicalCli).Path
} else {
    $releaseCli = Join-Path $RepoRoot "target\release\wavical.exe"
    $binCli = Join-Path $RepoRoot "bin\wavical.exe"
    $debugCli = Join-Path $RepoRoot "target\debug\wavical.exe"
    if (Test-Path $releaseCli) {
        $WavicalCli = $releaseCli
    } elseif (Test-Path $binCli) {
        $WavicalCli = $binCli
    } elseif (Test-Path $debugCli) {
        $WavicalCli = $debugCli
    } else {
        throw "Could not find wavical.exe in target\release, bin\, or target\debug. Pass -WavicalCli explicitly."
    }
}

Write-Host "Using Wavical CLI: $WavicalCli"

if (-not $SkipWavical) {
    Write-Host "`n=== [1/3] Building & Packaging Wavical (FieldNote) ==="
    Push-Location (Join-Path $RefRoot "wavical")
    try {
        & $WavicalCli build-safe
        if ($LASTEXITCODE -ne 0) { throw "wavical build-safe failed with exit code $LASTEXITCODE" }
        & $WavicalCli package --unsigned
        if ($LASTEXITCODE -ne 0) { throw "wavical package --unsigned failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
}

if (-not $SkipElectron) {
    Write-Host "`n=== [2/3] Building & Packaging Electron (FieldNote) ==="
    Push-Location (Join-Path $RefRoot "electron")
    try {
        if (Test-Path "package-lock.json") {
            npm ci
        } else {
            npm install
        }
        if ($LASTEXITCODE -ne 0) { throw "Electron npm install failed" }
        npm run dist
        if ($LASTEXITCODE -ne 0) { throw "Electron npm run dist failed" }
    } finally {
        Pop-Location
    }
}

if (-not $SkipTauri) {
    Write-Host "`n=== [3/3] Building & Packaging Tauri (FieldNote) ==="
    Push-Location (Join-Path $RefRoot "tauri")
    try {
        if (Test-Path "package-lock.json") {
            npm ci
        } else {
            npm install
        }
        if ($LASTEXITCODE -ne 0) { throw "Tauri npm install failed" }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "Tauri npm run build failed" }
    } finally {
        Pop-Location
    }
}

Write-Host "`nPackaging complete."
