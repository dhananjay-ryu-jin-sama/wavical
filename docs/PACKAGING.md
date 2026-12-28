# Packaging & Distribution Guide (Phase 5)

Wavical packages `dist/` into a **Windows per-user installer** (`-setup.exe`), a **portable zip** (`-portable.zip`), and a **Phase 4 update payload** (`update/<version>.zip` + unsigned manifest) using the production `wavical-shell.exe` and `wavical-launcher.exe`.

---

## 1. Commands

Run `wavical build --allow-open`, `wavical build-safe`, or `wavical build-ultra-safe` first so `dist/wavical-manifest.json` exists with a `mode`, then run:

| Command | Produces |
|---|---|
| `wavical package` | Signed `out/<appId>-<version>-setup.exe`, `out/<appId>-<version>-portable.zip`, `out/update/<version>.zip`, and `out/update/manifest-UNSIGNED.json` |
| `wavical package --unsigned` | Same outputs without Authenticode signing, labelled `-UNSIGNED` in filenames and manifest |
| `wavical package --portable-only` | Skips NSIS installer generation and produces only the portable zip + update payload |
| `wavical package --bundle-runtime` | Bundles the pinned managed Node.js runtime into `versions/<version>/runtime/` |
| `wavical package --offline-webview2` | Embeds the Microsoft WebView2 Standalone x64 installer into the NSIS setup |
| `wavical package --previous-launcher-version <N>` | Compares `<N>` against `CURRENT_LAUNCHER_VERSION` to bundle the launcher in `update/<version>.zip` when bumped (pass on clean checkouts / CI where `out/staging` does not exist) |
| `wavical sign <file>` | Signs a single executable/installer via `signtool.exe` with RFC 3161 SHA-256 timestamping |
| `wavical verify-signature <file>` | Verifies Authenticode signature and prints signer, thumbprint, and timestamp |

`wavical package` refuses if `dist/wavical-manifest.json` is missing, has no `mode`, or contains any dev/test-hook shell binary. A warning is emitted if the staged package exceeds **100 MB** (excluding AI models, which are never packaged) or if `out/staging` is absent and `--previous-launcher-version` is omitted (clean checkout / CI). Reserved shared `%LOCALAPPDATA%\Wavical` folder names (`models`, `runtimes`, `engine`, `apps`, `cache`, case-insensitive) are rejected as `appId` values by both the config validator and the NSIS uninstaller.

---

## 2. Installed Layout

Per-user installs land in `%LOCALAPPDATA%\Programs\<appId>\` (paths over **200 characters** are refused):

```text
%LOCALAPPDATA%\Programs\<appId>\
  <AppName>.exe                  <- signed wavical-launcher (stable entry point)
  uninstall.exe                  <- signed NSIS uninstaller
  updater\
    current                      <- active version pointer (e.g. "1.4.0")
    previous                     <- prior version pointer (for rollback)
    health.json                  <- 2-strike startup health state
    pending_update.json          <- present only while an update is staged
    versions\
      1.4.0\
        <appId>-shell.exe        <- signed production wavical-shell (renamed)
        app\                     <- dist/ assets + wavical-manifest.json (+ allowlist)
        runtime\                 <- optional managed Node.js (--bundle-runtime)
        package.json             <- appId, version, shellSha256, mode, launcherVersion
```

- **Per-user default vs. per-machine opt-in:** Per-user install requires no UAC elevation and allows the Phase 4 updater to write to `updater\`. Installing per-machine into `Program Files` (`/D=C:\Program Files\...` with admin rights) **disables self-update** because standard users cannot write to `Program Files`.
- **Upgrades:** Re-running the installer over an existing install writes the new `versions/<new>/` folder and invokes `<AppName>.exe --install-handoff <new>` to validate and switch `updater\current` without wiping `previous` or `%LOCALAPPDATA%\Wavical\apps\<appId>\` user data.

---

## 3. Code Signing Setup

- **Supported options (see [WAVICAL_PHASE_5_DECISIONS.md](WAVICAL_PHASE_5_DECISIONS.md)):**
  - **OV / EV Certificate with Cloud HSM** (e.g., Certum SimplySign, SSL.com eSigner, DigiCert KeyLocker) — works in CI and locally.
  - **OV / EV Hardware USB Token** — local signing or self-hosted runner.
  - **Microsoft Artifact Signing** — Azure-managed signing where eligible.
- **Environment variables:**
  - `WAVICAL_SIGN_THUMBPRINT` — 40-hex SHA-1 certificate thumbprint in the Windows certificate store (optional; otherwise `signtool /a` selects automatically).
  - `WAVICAL_TIMESTAMP_URL` — RFC 3161 TSA URL (defaults to `http://timestamp.digicert.com`).
  - `WAVICAL_SIGNTOOL_BIN` — optional explicit path to `signtool.exe`.
- **Credential hygiene:** `wavical sign` and `wavical package` refuse if any `.pfx`, `.p12`, `.key`, `.pem`, `.snk`, or `.pvk` file exists inside the project directory. In CI, signing runs only inside the protected `production` environment.

---

## 4. WebView2 Runtime

- Installer checks the standard WebView2 registry keys (`{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` in HKLM WOW6432Node, HKLM, and HKCU), treating missing keys, empty `pv`, and `pv == "0.0.0.0"` as not installed.
- **Online installer:** If missing, prompts the user before downloading Microsoft's Evergreen Bootstrapper (`https://go.microsoft.com/fwlink/p/?LinkId=2124703`) over TLS 1.2+ and verifies its Authenticode signature before execution: `Get-AuthenticodeSignature` must return `Status -eq 'Valid'` with a non-null `SignerCertificate`, and parsing `SignerCertificate.SubjectName.Format($true)` into individual X.500 RDN lines must yield **exactly one** `CN=` entry equal (case-sensitively, `-ceq`) to `CN=Microsoft Corporation` (no substring match on the raw Subject string).
- **Offline installer (`--offline-webview2`):** Embeds Microsoft's Evergreen Standalone x64 installer and prompts before running it (or requires `/INSTALL_WEBVIEW2=1` in silent mode).

---

## 5. Portable Zip

- Created as `out/<appId>-<version>-portable.zip` (or `...-UNSIGNED.zip`) with `portable.flag` next to `<AppName>.exe`.
- When `portable.flag` is present, the launcher redirects app data and logs to `data\` next to the executable instead of `%LOCALAPPDATA%`.
- Self-update is **off** by default (`updater.portable: "off" | "in-place"`). No Start Menu shortcuts, registry keys, or file associations are created.

---

## 6. Silent Install & Uninstall (IT / Enterprise)

```powershell
# Silent per-user install
.\myapp-1.0.0-setup.exe /S

# Silent install with Desktop shortcut and custom path (must be last, no quotes around /D=...)
.\myapp-1.0.0-setup.exe /S /DESKTOP=1 /D=C:\Users\alice\Apps\MyApp

# Silent install allowing WebView2 bootstrapper if missing
.\myapp-1.0.0-setup.exe /S /INSTALL_WEBVIEW2=1

# Silent uninstall (keeps user data by default)
"$env:LOCALAPPDATA\Programs\myapp\uninstall.exe" /S

# Silent uninstall + remove app data & logs
"$env:LOCALAPPDATA\Programs\myapp\uninstall.exe" /S /REMOVE_DATA=1
```

---

## 7. Uninstall Behaviour

Uninstall closes running `<appId>-shell.exe` and `<AppName>.exe` processes (prompting in interactive mode), removes shortcuts (`$SMPROGRAMS\<AppName>.lnk`, `$DESKTOP\<AppName>.lnk`), binaries, `updater\`, `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\<appId>`, and HKCU file-association keys. User data in `%LOCALAPPDATA%\Wavical\apps\<appId>\` is kept unless the user checks **"Also remove my application data and logs"** (or passes `/REMOVE_DATA=1`).

---

## 8. Combined Phase 5 Manual Checklist (Windows VM)

Run on a clean Windows 10/11 VM with MSVC Build Tools, standard NSIS (`makensis.exe` with built-in `Win\COM.nsh`, `Win\Propkey.nsh`, and `System` plugin — no third-party NSIS plugins required), and `signtool.exe`:

- [ ] Build release binaries (`cargo build --release -p wavical-cli -p wavical-launcher -p wavical-shell`).
- [ ] Run full Rust verification (`cargo fmt --all --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, `cargo test -p wavical-audit -- --include-ignored`).
- [ ] Build the self-contained E2E bundle on the dev PC (`powershell -ExecutionPolicy Bypass -File .\scripts\e2e-phase5-build.ps1 -Unsigned`), copy `out\e2e-phase5-bundle\` to a clean Windows 10/11 VM (Windows PowerShell 5.1 only, no Rust/Node/NSIS/VS), and run `powershell -ExecutionPolicy Bypass -File .\e2e-phase5-vm.ps1` (verifies bundle hashes, fixed-port PowerShell HTTP update server, signed update `1.0.1`, tampered & wrong-key `1.0.2` refusal, crashing `1.0.3` 2-strike rollback, `1.0.4` launcher self-update, portable `in-place` update, and real-window production `1.0.0` -> `1.0.5` install/upgrade/4x-restart/uninstall leftover diff check).
- [ ] Run `scripts/attack-bench-phase5.ps1 -InstallerExe <setup.exe>` (planted `version.dll` in `Downloads\`, junction in `versions\`, `current` traversal, tampered shell/asset, special-character path `App & Test (日本語)`).
- [ ] Manually test second Windows user on the same PC attempting to write into User 1's `%LOCALAPPDATA%\Programs\<appId>\` (verify Access Denied).
- [ ] Manually test interactive upgrade and uninstall while the app is open (verify prompt and clean close).
- [ ] Manually verify signed build (`wavical sign` / `wavical verify-signature` on launcher, shell, uninstaller, and setup) and SmartScreen behavior.
- [ ] Run WP7 benchmark (`.\benchmarks\package-all.ps1` then elevated `.\benchmarks\run.ps1 -Runs 10 -InstallApps`) and share `benchmarks\results.json` to populate [BENCHMARK.md](BENCHMARK.md).
