# Wavical Phase 5 — Research & Architectural Decisions (WP1)

- **Date:** 2026-12-16
- **Scope:** WP1 research only (no feature code, no `Cargo.toml` changes).
- **Locked constraints:** [Phase 5 Build Plan §1](phase%205/WAVICAL_PHASE_5_BUILD_PLAN.md#1-decisions-locked-before-code) (`#![forbid(unsafe_code)]`, per-user install in `%LOCALAPPDATA%\Programs\<appId>\` by default, Phase 4 `updater/` layout preserved, no elevation/services/drivers/scheduled tasks).

---

## 1. Installer Technology

Comparison of the four options against Phase 5 §1.1 / §1.5 requirements:

| Criterion | **Inno Setup (v6.5+ / v6.7)** | **NSIS (v3.10 / v3.11)** | **WiX Toolset (v6 / v7 MSI)** | **Small Rust Installer** |
|---|---|---|---|---|
| **Per-user install without elevation** | Native: `PrivilegesRequired=lowest`, `DefaultDirName={autopf}\<appId>` | Native: `RequestExecutionLevel user`, `InstallDir "$LOCALAPPDATA\Programs\<appId>"` | Possible (`InstallScope="perUser"`), but Windows Installer ICE/component-GUID rules and per-user/per-machine dual-mode quirks are more complex | Full control via `std::fs` + `windows-registry` |
| **Silent install / uninstall** | `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART` (and `unins000.exe /VERYSILENT`) | `/S` and `/D=C:\path` (must be last, no quotes around path); uninstaller supports `/S` | `msiexec /i app.msi /qn` and `/x app.msi /qn` | Custom flags (e.g. `--silent`, `--dir`) |
| **HKCU uninstall entry** | Automatic under `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\<AppId>_is1` | Scripted (`WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\..."`) | Automatic via Windows Installer | Manual via `windows-registry` |
| **Code signing support** | Built-in `SignTool=` directive (signs both setup and embedded `unins000.exe`!) | External (`!finalize` signs setup; `!uninstfinalize` signs uninstaller) | `signtool` signs `.msi` (and Burn `.exe` bundle if used) | `signtool` signs single installer `.exe` (and embedded/extracted uninstaller) |
| **License** | Custom open-source license, **but** v6.5.0+ requests a paid commercial license for commercial use (Single/Team/Enterprise perpetual tiers) | **zlib/libpng** (OSI-approved permissive, free for commercial use; LZMA module is CPL-1.0) | Source is MS-RL, **but** prebuilt v6+ binaries require **Open Source Maintenance Fee (OSMF)** for commercial orgs > $10k/yr (~$10–$60/mo) | **100% MIT / Apache-2.0** (our own code) |
| **Maintenance** | Very active (Jordan Russell / jrsoftware.org) | Active, mature (SourceForge / NSIS 3.11) | Active (FireGiant / Rob Mensching, v6/v7) | Owned by us (small surface: ~400–600 LOC) |
| **Third-party code we run** | Large Pascal/Delphi runtime + compiled setup stub + `unins000.exe` | NSIS stub + built-in `Win\COM.nsh` / `Win\Propkey.nsh` / `System` plugin (for `AppUserModelID` on `.lnk`) | Full Windows Installer (`msiexec.exe`) + WiX custom actions / Burn | Minimal (Rust `std` + `zip` + `windows-registry` + `winsafe`/`mslnk` or PowerShell-free COM) |
| **Driven from `wavical package` on CI** | `iscc.exe` (Windows-only) on `windows-latest` consuming generated `.iss` | `makensis.exe` (runs on Windows & Linux) consuming generated `.nsi` | `wix build` (.NET SDK / WiX CLI) on `windows-latest` | `cargo`-built precompiled `wavical-setup-stub.exe` + appended/embedded payload zip |

### Should MSI wait for Phase 6?
- **Wait for Phase 6.** WiX v6+ carries the OSMF commercial-binary fee, MSI cannot cleanly bundle an interactive WebView2 bootstrapper without a Burn `.exe` wrapper anyway, and per-machine MSI with Group Policy / ADMX templates is already scoped to Phase 6 in [Phase 5 Build Plan §2](phase%205/WAVICAL_PHASE_5_BUILD_PLAN.md#2-scope).

### Recommendation: **NSIS (v3.10/3.11)** (Runner-up: Inno Setup 6.5+, or Rust stub)
- **Why NSIS first:** Permissive **zlib/libpng** license with zero commercial fee (unlike Inno Setup 6.5+ or WiX v6+ OSMF), industry standard for per-user Windows desktop apps (used by both `electron-builder` and `tauri-bundler`), native `/S` silent install/uninstall, built-in `!finalize` / `!uninstfinalize` hooks for signing both installer and uninstaller, and `makensis` is preinstalled/trivial on GitHub `windows-latest` (and works on Linux too).
- **Trade-off vs. Inno Setup:** Inno Setup has native `AppUserModelID` in `[Icons]`, whereas NSIS sets `PKEY_AppUserModel_ID` via a small COM macro using its built-in `Win\COM.nsh`, `Win\Propkey.nsh`, and `System` plugin (no external plugins needed). NSIS also avoids Inno Setup 6.5+'s commercial licensing requirement.
- **Trade-off vs. small Rust installer:** A custom Rust installer avoids all third-party installer engines, but requires building GUI wizard/progress, silent flags, upgrade-in-use detection, and Start Menu shortcut `IPropertyStore` (`AppUserModelID`) handling from scratch.

**Sources (checked 2026-12-16):**
- Inno Setup `PrivilegesRequired`, `{autopf}`, `AppUserModelID`, and 6.5+ commercial license: jrsoftware.org (`ishelp`, `islicense.php`, `is6.5` release notes).
- NSIS `/S`, `/D`, `RequestExecutionLevel user`, built-in `Win\COM.nsh` / `Win\Propkey.nsh` (`PKEY_AppUserModel_ID`), zlib/libpng license: `nsis.sourceforge.io` / `silentinstallhq.com`.
- WiX v6/v7 Open Source Maintenance Fee (OSMF): `wixtoolset.org` / `firegiant.com` / `robmensching.com`.

---

## 2. Code Signing (Trade-Offs Only)

Per §1.4 and WP1 instructions, here are the facts and trade-offs (no recommendation made):

| Dimension | **Microsoft Artifact Signing** *(formerly Azure Trusted Signing)* | **OV Code Signing Certificate** | **EV Code Signing Certificate** |
|---|---|---|---|
| **Current Pricing (as of 2026-12-16)** | **Basic:** \$9.99/mo (5,000 sigs/mo, +\$0.005/sig). **Premium:** \$99.99/mo (100,000 sigs/mo). (+18% GST in India if eligible). | **Direct:** \$129/yr (SSL.com, excl. token/cloud), €209/yr (Certum), \$696–\$996/yr (DigiCert), \$715/yr (Sectigo). **Resellers:** ~\$99–\$220/yr (e.g. Certum/Sectigo via partners). | **Direct:** \$349/yr (SSL.com, excl. token/cloud), €379/yr (Certum), \$829/yr (Sectigo), \$972–\$1,272/yr (DigiCert). **Resellers:** ~\$290–\$640/yr. |
| **Hardware / Storage** | Cloud-managed HSM by Microsoft (short-lived 3-day certs rotated automatically); no USB token. | FIPS 140-2 Level 2 USB token (e.g. YubiKey FIPS ~\$80+) **or** paid Cloud HSM (DigiCert KeyLocker, SSL.com eSigner, Certum SimplySign). | Same FIPS 140-2 Level 2 USB token or Cloud HSM requirement. |
| **Identity Checks & Individual vs. Company** | **Individual:** Public Trust currently **US & Canada only**. **Organization:** Public Trust rolled out to specific countries only (check current Azure portal eligibility). | **Individual (IV)** and **Organization (OV)** available globally (including **India** via DigiCert, Sectigo, SSL.com, Certum) with gov ID / business registration + phone/video verification. | **Organization only** (registered company/entity; individuals cannot get EV). Strict multi-step org + legal + physical + phone verification. Available in **India** for registered companies. |
| **India Availability** | **Individual developers in India cannot use Public Trust** as of current Microsoft docs (US/Canada only for individuals). | **Yes** (individuals and companies in India). | **Yes** (registered companies in India). |
| **GitHub Actions Integration** | Official `azure/artifact-signing-action@v2` on `windows-latest` using OIDC/federated Azure credentials (no long-lived PFX). | **USB token:** cannot run in GitHub-hosted CI (requires self-hosted runner with plugged-in token). **Cloud HSM:** works in GitHub Actions via provider CLI/action + API secrets in protected `production` environment. | Same as OV: USB token needs self-hosted runner; Cloud HSM works in GitHub-hosted CI via protected `production` environment secrets. |
| **Timestamping** | Mandatory (3-day cert lifetime); uses `http://timestamp.acs.microsoft.com` (RFC 3161, SHA-256). | Standard RFC 3161 TSA (e.g. `http://timestamp.digicert.com`, `http://timestamp.sectigo.com`, `http://ts.ssl.com`). | Same standard RFC 3161 TSA. |
| **SmartScreen for a New Publisher** | Still may warn on a brand-new publisher until download telemetry builds reputation. | Warns on new publisher ("Unknown publisher" / SmartScreen) until download/hash reputation builds. | Historically gave faster reputation, **but** Microsoft policy now evaluates file/publisher reputation dynamically; new low-volume binaries can still see SmartScreen warnings initially. |

**Sources (checked 2026-12-16):**
- Microsoft Artifact Signing pricing & individual US/Canada eligibility: `learn.microsoft.com` (Artifact Signing docs & Azure pricing), `my-ssl.com`, `azure/artifact-signing-action`.
- OV/EV pricing, FIPS 140-2 Level 2 mandate, and SmartScreen behavior: `digicert.com`, `sectigo.com`, `ssl.com`, `my-ssl.com`, `sslmentor.com`.

---

## 3. Rust Crates (Zero `unsafe` in Our Code)

| Need | Recommended Crate & Version | Already in Repo? | Notes on `#![forbid(unsafe_code)]` |
|---|---|---|---|
| **Embed `.ico` & version info in `.exe`** | `winresource = "0.1"` *(build-dependency in `build.rs`)* | No (new) | Successor to unmaintained `winres`; compiles `.rc` via `rc.exe`/`windres`. Zero `unsafe` in our crate. |
| **Read/write HKCU keys** | `windows-registry = "0.100.0"` | **Yes** (`crates/wavical-cli/Cargo.toml`) | Official Microsoft safe wrapper (`CURRENT_USER.create/open`, `set_string`, `remove_tree`). Zero `unsafe`. |
| **Set process `AppUserModelID`** | `winsafe = { version = "0.0.29", features = ["shell"] }` *(verify latest `0.0.x`/`0.1.x` in WP2)* | No (new) | Exposes safe `SetCurrentProcessExplicitAppUserModelID(app_id: &str) -> HrResult<()>` (wraps Win32 FFI internally). Note: `windows` crate's binding is `unsafe` and cannot be called under `#![forbid(unsafe_code)]`. |
| **Create Start Menu `.lnk` with `AppUserModelID`** | **Preferred:** Let the **installer** (NSIS built-in `Win\COM.nsh` + `Win\Propkey.nsh` + `System` plugin or Inno Setup `[Icons] AppUserModelID`) create the `.lnk`. **Fallback (if Rust must create `.lnk`):** `mslnk = "0.1"` + custom safe `PropertyStoreDataBlock` writer (or `lnks`, which wraps COM). | No | `mslnk` is pure safe Rust (`#![forbid(unsafe_code)]` compatible) for basic `.lnk`s, **but** lacks `IPropertyStore` / `AppUserModelID` out of the box. Delegating Start Menu `.lnk` creation to the installer avoids runtime COM/`unsafe` completely. |

**Sources (checked 2026-12-16):**
- `crates/wavical-cli/Cargo.toml` (`windows-registry = "0.100.0"`).
- `crates.io` / `docs.rs` for `winresource`, `mslnk`, `parselnk`, `lnks`, `winsafe`.

---

## 4. Safe Launcher Self-Replacement on Windows

Windows locks executing `.exe` binaries against overwrite/delete (`ERROR_ACCESS_DENIED`), **but allows renaming a running `.exe`** on the same NTFS volume.

### Recommended Pattern (Rename-and-Swap with Health-Gated Cleanup)
Per §1.2, the launcher updates rarely (only when a staged update ships a higher `launcher_version`):
1. **Staged verification:** The Phase 4 updater stages `versions\<new>\<AppName>.exe` (signed, SHA-256 verified) alongside `versions\<new>\<appId>-shell.exe`.
2. **Swap on next launch (inside `prepare_launch` / launcher startup):**
   - If `versions\<current>\<AppName>.exe` has a higher `launcher_version` than the running `<AppName>.exe`:
   - Rename running `<AppName>.exe` $\rightarrow$ `<AppName>.exe.old` (succeeds even while running!).
   - Copy/rename staged `<AppName>.exe` $\rightarrow$ `<AppName>.exe` (with `sync_all`).
   - Spawn the new `<AppName>.exe` (passing an internal `--launcher-upgraded` / normal launch) and exit the old process immediately.
3. **Keep `.old` until new one starts:**
   - The new `<AppName>.exe` keeps `<AppName>.exe.old` on disk during startup.
   - Only **after** the new launcher passes layout validation and starts the shell (or on the next launch once `health.json` is `ready`), delete `<AppName>.exe.old`.
   - If the new launcher fails to start twice, `updater` / recovery can restore `<AppName>.exe.old` $\rightarrow$ `<AppName>.exe`.
4. **Why not `self_replace` / detached PowerShell?** A detached helper racing on PID exit is prone to AV false positives and `ERROR_ACCESS_DENIED` handle-release races (a known `rustup` pain point on Windows). Rename-and-swap inside the launcher process itself is deterministic, zero-shell-script, and matches §1.2.

**Sources (checked 2026-12-16):**
- `rustup` self-update Windows handle-locking issues (`github.com/rust-lang/rustup`).
- Velopack (`Update.exe apply --waitPid`, `velopack.io`) and Squirrel.Windows (`Update.exe` + `current` versioned layout).
- Win32 rename-while-running behavior (`MoveFileExW`, `stackoverflow.com`).

---

## 5. WebView2 Runtime Detection, Download & Redistribution

### Detection (matches Phase 2 / `wry::webview_version()`)
1. **Primary API:** `wry::webview_version()` (calls `GetAvailableCoreWebView2BrowserVersionString` in `WebView2Loader.dll`). Already used in [crates/wavical-shell/src/lib.rs](../crates/wavical-shell/src/lib.rs#L849-L862).
2. **Installer Registry Check (before launching app):** Check for non-empty `pv` string value under WebView2 Client GUID `{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`:
   - `HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` (64-bit machine-wide)
   - `HKLM\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` (32-bit machine-wide)
   - `HKCU\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` (per-user)

### Official Download URLs & Signature Verification
- **Evergreen Bootstrapper (~2 MB, online):** `https://go.microsoft.com/fwlink/p/?LinkId=2124703`
- **Evergreen Standalone Installer x64 (~200+ MB, `--offline-webview2`):** `https://go.microsoft.com/fwlink/?linkid=2124701`
- **Signature check before execution:**
  - Always download over HTTPS, **never** execute without verifying Authenticode signature (`WinVerifyTrust` / `wavical verify-signature` / PowerShell `Get-AuthenticodeSignature`) is `Valid` and signed by **Microsoft Corporation**.
  - Prompt/inform the user explicitly before downloading or running the WebView2 installer (§1.6: *"Never install it silently without saying so"*).

### Microsoft Redistribution Terms
- Binaries must be acquired from Microsoft's official distribution channels (no unauthorized third-party mirrors).
- Our EULA / app license terms must pass through protections at least as strict as Microsoft's WebView2 Runtime License Terms, including indemnification/hold-harmless obligations for redistribution.

**Sources (checked 2026-12-16):**
- Microsoft Edge WebView2 distribution docs (`developer.microsoft.com/en-us/microsoft-edge/webview2/`, `learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution`).

---

## 6. Learning from `electron-builder` and `tauri-bundler`

| Aspect | `electron-builder` (NSIS + `electron-updater`) | `tauri-bundler` (NSIS + `tauri-plugin-updater`) | What Wavical Should Copy vs. Avoid |
|---|---|---|---|
| **Install path** | `%LOCALAPPDATA%\Programs\<AppName>` (when `perMachine: false`) | `%LOCALAPPDATA%\<AppName>` / `%LOCALAPPDATA%\Programs\<AppName>` (`installMode: perUser`) | **Copy:** `%LOCALAPPDATA%\Programs\<appId>\` per-user default (already locked in §1.2). |
| **Uninstall key** | `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\<guid>` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\<app>` | **Copy:** HKCU uninstall entry with `DisplayName`, `DisplayVersion`, `Publisher`, `DisplayIcon`, `EstimatedSize`, `UninstallString`. |
| **Update mechanism** | Downloads full new NSIS `.exe` and runs `/S` via `quitAndInstall()`, overwriting files in-place. | Downloads signed `.nsis.zip` / `.exe` + `.sig` (Ed25519), closes app via Windows Restart Manager (`WM_ENDSESSION`), runs installer. | **Avoid:** Re-running the installer as the updater! Wavical's Phase 4 `versions\<v>\` + `current`/`previous` + 2-strike rollback is strictly safer (installer is *not* a second updater, §1.1.4). |
| **Signature trust** | Authenticode `publisherName` matching. | Ed25519 `.sig` over update artifact. | **Copy:** Wavical already has Ed25519 `.sig` + Authenticode on binaries. |

**Sources (checked 2026-12-16):**
- `electron.build` (NSIS configuration, `electron-updater`).
- `v2.tauri.app` (Windows Installer / NSIS `installMode`, `tauri-plugin-updater`).

---

## 7. Benchmark Method on Windows

### Pinned Competitor Versions (checked 2026-12-16)
- **Electron:** `v45.7.0` (Chromium M156, Node.js `v24.22.0+` — from `electronjs.org` / GitHub releases).
- **Tauri:** `v2.13.1` (`tauri-cli v2.13.1`, `@tauri-apps/api v2.13.0`, `tauri-runtime-wry v2.14.0` — from `tauri.app` / GitHub releases).

### Reproducible Measurement Method (≥ 10 runs per metric; report median, min, max)
1. **Clearing OS File Cache Between Cold Runs:**
   - Run Sysinternals **RAMMap** (`Empty -> Empty Standby List`) or **`EmptyStandbyList.exe standbylist`** (elevated) + `sync64.exe -d` before each cold run, followed by a 3-second settle pause.
2. **Cold Start & Time-to-Interactive (TTI):**
   - Measure wall-clock `t0` right before `Start-Process` (high-resolution `Stopwatch` / ETW `wpr`).
   - **First Paint / Window Ready:** App emits a timestamped stdout/log marker (or `performance.mark`) on first paint (`requestAnimationFrame` after initial render).
   - **TTI:** Timestamp when initial DOM + CDN script + local API call complete and main thread is idle.
3. **Idle RAM (after 60 s):**
   - Sample all processes in the app's process tree (main + renderer/WebView2 GPU/network child processes) at `t = 60s` using PowerShell / WMI / `Get-Process`:
     - **Working Set:** Sum of `WorkingSet64` (physical RAM footprint).
     - **Private Bytes:** Sum of `PrivateMemorySize64` (non-shared private allocations; best for comparing per-app overhead).
4. **Feature-Identical Reference App:**
   - Neutral multi-page app (e.g., 3 views: Home, Data Fetch, Settings) using identical HTML/CSS/JS bundle, 1 pinned CDN library (same exact URL/version), 1 `fetch()` API call to a local/mock HTTPS endpoint, 1 native file-open dialog, and 1 native OS notification.

**Sources (checked 2026-12-16):**
- Electron `v45.7.0` & Tauri `v2.13.1` release notes (`electronjs.org`, `tauri.app`).
- Sysinternals RAMMap / `EmptyStandbyList.exe`, .NET `Process.WorkingSet64` & `PrivateMemorySize64` (`learn.microsoft.com`).

---

## Decisions I Need From You

1. **Installer Technology (WP4):**
   - **A. NSIS v3.11 (Recommended)** — zlib/libpng license (free for commercial use), per-user `/S`, `!finalize` signing, uses built-in `Win\COM.nsh` + `Win\Propkey.nsh` + `System` plugin for `AppUserModelID`.
   - **B. Inno Setup v6.5+** — native `AppUserModelID` in `[Icons]`, but requires paid commercial license for commercial use.
   - **C. Small custom Rust installer** — zero third-party installer engine, but we build wizard/flags/shortcut `IPropertyStore` ourselves.
   - **D. WiX Toolset v6+ (MSI)** — enterprise MSI format, requires OSMF commercial fee; recommend deferring to Phase 6.

2. **Code Signing Method (WP5) — *(no recommendation; choose based on your entity & budget)*:**
   - **A. OV Certificate with Cloud HSM** (e.g., Certum SimplySign ~€209/yr or SSL.com eSigner / Sectigo via reseller) — works for **individuals & companies in India**, works in GitHub Actions, ~\$100–\$250/yr + HSM fee.
   - **B. EV Certificate with Cloud HSM** (company-only, ~\$300–\$640+/yr) — available for registered companies in India, works in GitHub Actions.
   - **C. OV/EV with physical USB token** — cheapest hardware-only option, **cannot** run on GitHub-hosted runners (requires self-hosted runner or local signing).
   - **D. Microsoft Artifact Signing (\$9.99/mo)** — only if you have an eligible US/Canada individual identity or eligible organization; **not available to individual developers in India**.

3. **MSI Timing:**
   - **A. Defer MSI to Phase 6 (Recommended)** — keep Phase 5 focused on per-user `.exe` installer + portable `.zip` + update `.zip`.
   - **B. Add MSI in Phase 5** — adds WiX v6+ OSMF and dual-installer testing scope.

4. **Launcher `AppUserModelID` & Shortcut Strategy (WP2 / WP4):**
   - **A. Let installer set Start Menu `.lnk` `AppUserModelID`, and use `winsafe` in launcher for `SetCurrentProcessExplicitAppUserModelID` (Recommended)** — zero `unsafe` in our crate, zero COM shortcut code.
   - **B. Add pure-Rust `.lnk` `PropertyStoreDataBlock` writer** — only needed if `wavical` must also create `AppUserModelID` shortcuts outside the installer.

---

## NOT VERIFIED

- Exact resolved CDN filenames/SHA-256s behind Microsoft's `fwlink` redirects (`LinkId=2124703` and `linkid=2124701`) — not downloaded in WP1.
- Exact latest patch version of `winsafe` and `winresource` on `crates.io` (`0.0.29` / `0.1.x` cited from search results; will pin exact versions in `Cargo.toml` in WP2 after checking `crates.io` and `cargo deny`).
- Whether your specific Azure account / entity qualifies for Microsoft Artifact Signing Organizational Public Trust in India (requires checking your Azure portal eligibility).
- Actual runtime behavior of `EmptyStandbyList.exe` and `wpr` on your target Windows benchmark VM (not executed in WP1).
