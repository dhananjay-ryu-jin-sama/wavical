# Wavical — Phase 5 Build Plan: Packaging & Distribution

**Goal:** turn `dist/` into something an end user can download, install, double-click, update and uninstall. Three outputs: a **Windows installer**, a **portable zip**, and the **update payload** the Phase 4 updater expects. Everything is **code-signed**. Then publish an honest **benchmark** against Electron and Tauri.

**Where we start (checked on 2026-12-15):**
- npm `wavical@1.2.2` binaries match `docs/audits/A10_release_1.2.2.json` exactly. The production shell has no dev or test-hook code, and the pure crates' tests pass (107 + 42 + 14 + 4 on Linux).
- `wavical build`, `build-safe` and `build-ultra-safe` produce `dist/` (assets plus `wavical-manifest.json`), **but no runnable app**. No shell is copied in, and there's no app exe, icon or shortcut.
- The Phase 4 updater already works on a folder layout: `versions/<version>/`, a `current` pointer, `previous`, `health.json` and `pending_update.json` (`crates/wavical-shell/src/updater.rs`, `prepare_launch`). **Phase 5 must install into exactly this layout.**
- Release tags exist only for `v1.2.0` on GitHub. `v1.2.1` and `v1.2.2` are missing (see section 0).

**Estimate:** 4–6 weeks part-time. Code signing setup (paperwork and identity checks) can take 1–3 weeks of waiting, so start it on day one.

---

## 0. Gate before starting

- [ ] Push the missing tags: `git tag -a v1.2.1 678d849 -m "wavical 1.2.1"`, `git tag -a v1.2.2 c111dab -m "wavical 1.2.2"`, `git push origin --tags`. (Check that 678d849 is the commit 1.2.1 was built from: run `npx wavical@1.2.1 --version`.)
- [ ] CI green on `main`.
- [ ] **Start getting a code signing identity now** (see 1.4). It's the longest wait in this phase.

---

## 1. Decisions locked before code

### 1.1 Principles

1. **Per-user install by default.** Install to `%LOCALAPPDATA%\Programs\<appId>\`, no admin rights, no UAC prompt. The Phase 4 updater can write there without elevation. A per-machine install (Program Files) is an opt-in that **turns off self-update** (the app can't write to Program Files), and the docs say so.
2. **The installed layout is the updater's layout.** One stable **launcher** exe at the top; versioned app folders under it; the launcher calls `prepare_launch` and starts the right version. Nothing else decides which version runs.
3. **Everything executable is signed** (launcher, shell, installer, uninstaller, bundled runtime is already signed by its vendor). Unsigned builds work only with an explicit `--unsigned` flag and are labelled as such in their manifest and file name.
4. **The installer is not a second updater.** It installs one version and hands over. Updates go only through the signed Phase 4 path.
5. **No elevation, no services, no drivers, no scheduled tasks** in Phase 5.
6. **Uninstall removes everything Wavical put on the machine**: files, HKCU keys (uninstall entry, file associations from Phase 2, AppUserModelID), shortcuts. App data (`%LOCALAPPDATA%\Wavical\apps\<appId>\`, logs, window state, AI index) is removed only if the user ticks "also remove my data" (default off).
7. **Honest benchmark.** Same app, same machine, published method and source. Numbers are measured, never estimated. Wavical losing a metric is reported, not hidden.
8. No `unsafe` written by us. If a Windows API needs it (resources, shortcuts, AppUserModelID), use a crate that wraps it, or stop and ask.

### 1.2 Installed layout

```
%LOCALAPPDATA%\Programs\<appId>\
  <AppName>.exe                  ← launcher (stable, signed, rarely changes)
  updater\
    current                      ← "1.4.0"
    previous                     ← "1.3.2"
    health.json
    pending_update.json          (only while an update is staged)
    versions\
      1.4.0\
        <appId>-shell.exe        ← production wavical-shell, renamed, signed
        app\                     ← dist/ contents (assets, wavical-manifest.json, allowlist)
        runtime\                 (only with --bundle-runtime)
        package.json             ← small version record: appId, version, shell version+commit, mode
      1.3.2\
  uninstall.exe                  ← signed
```

- The launcher holds no app logic: it validates the layout, calls `prepare_launch`, verifies the chosen version's files against its `wavical-manifest.json` and shell hash, then starts the shell with `--asset-root versions\<v>\app` and the manifest's settings. It refuses to run if `current` points outside `versions\` (path checks from Phase 0).
- The **launcher updates itself rarely**: only when a new version ships a launcher with a higher launcher-version number. It's replaced with a rename-and-swap on next start, and the old one is kept until the new one starts successfully once. WP1 confirms the safest way to do this on Windows.
- Window title, icon, `AppUserModelID` (needed for notifications and taskbar pinning from Phase 2) come from config.

### 1.3 Commands

| Command | Produces |
|---|---|
| `wavical package` | runs after a `build*` command; makes `out/<appId>-<version>-setup.exe`, `out/<appId>-<version>-portable.zip`, and `out/update/<version>.zip` (the update payload) plus an unsigned `manifest.json` for the Phase 4 `release sign` step |
| `wavical package --unsigned` | same, without signing, names end in `-UNSIGNED` |
| `wavical sign <file>` | signs one file with the configured signing method (used by `package`; usable alone) |
| `wavical verify-signature <file>` | checks the signature and prints signer and timestamp |

`package` refuses if `dist/` has no `wavical-manifest.json` with a `mode`, or if its build mode differs from what the config expects.

### 1.4 Code signing (decision for you in WP1)

Options WP1 will compare (prices, availability and identity checks change, so WP1 checks current facts with sources):
- **Microsoft's managed signing service** (Azure-based), monthly fee, no hardware token, works well in CI.
- **OV certificate** from a certificate authority, now stored on a hardware token or cloud HSM.
- **EV certificate**, more expensive.

Notes: Windows SmartScreen may still warn on a new publisher until the app builds reputation, whichever you pick. Signing keys/credentials live only in the protected CI environment (Phase 4 rule), never in the repo. Every signature is timestamped so it stays valid after the certificate expires.

### 1.5 Installer technology (decision for you in WP1)

Options WP1 will compare: Inno Setup, NSIS, WiX (MSI), or a small installer written in Rust (no third-party installer engine). Criteria: per-user install without elevation, silent install for IT (`/S` or `/quiet`), uninstall entry under HKCU, signing support, maintenance activity, license, how much code we'd have to trust. **MSI** is the format enterprise IT prefers for mass deployment; WP1 says whether to offer it now or in Phase 6.

### 1.6 WebView2 runtime

Windows 11 and up-to-date Windows 10 ship it. The installer checks for it (the same detection as Phase 2 WP6). If missing: the online installer downloads Microsoft's Evergreen bootstrapper (HTTPS, signature checked) after telling the user; an `--offline-webview2` package option embeds the standalone installer for offline sites (bigger file). Never install it silently without saying so.

### 1.7 Portable zip

- Same layout minus the uninstaller and registry entries. App data goes to a `data\` folder next to the launcher instead of `%LOCALAPPDATA%` (the launcher detects a `portable.flag` file).
- Self-update is **off** by default in portable mode (`updater.portable: "off" | "in-place"`); file associations and Start menu shortcuts are not created.
- Works from a USB stick and from a path with spaces or non-ASCII characters.

### 1.8 Named limits (constants, boundary tests)

| Limit | Value |
|---|---|
| Versions kept on disk | current + previous (older removed after a successful start) |
| Launcher start overhead (launcher start → shell process start) | measured in WP2; budget set from the measurement |
| Package size warning | over 100 MB (excluding bundled AI models, which are never packaged) |
| Installer path length | refuse install paths over 200 characters |

---

## 2. Scope

**In scope:** WP1 research and decisions; WP2 app identity and launcher; WP3 `wavical package` and portable zip; WP4 installer and uninstaller; WP5 code signing; WP6 end-to-end install → update → rollback; WP7 benchmark; WP8 integration, attack bench, docs, self-review; A11 audit.

**Out of scope:** Microsoft Store/MSIX (consider later), macOS and Linux packages, delta updates, auto-update servers, enterprise MSI with group policy templates (Phase 6 unless WP1 says MSI is cheap now), signing Wavical's own npm binaries (nice to have; WP5 says whether it's simple to add).

---

## 3. Work packages

### WP1: Research and decisions (no feature code; decision gate)
Record in `docs/WAVICAL_PHASE_5_DECISIONS.md`, each with sources: installer technology (1.5); code signing options with current prices, identity requirements, CI support and SmartScreen notes (1.4); crates for Windows resources (icon, version info), shortcuts and AppUserModelID without our own unsafe; safe launcher self-replacement on Windows; WebView2 bootstrapper download and signature check; how Electron (electron-builder) and Tauri bundle and update, to learn from; benchmark method (tools to measure idle RAM, cold start and time-to-interactive on Windows reproducibly). Stop with decisions for you.

### WP2: App identity and launcher
New crate `wavical-launcher` (forbid unsafe). Config fields `app.name`, `app.version`, `app.icon`, `app.publisher`, `app.appUserModelId`, `app.description` (validated). Launcher per 1.2 using `prepare_launch`; file checks before start; clear native error messages; logs to the app log. Embeds icon and version info. Tests: layout validation (pointer traversal, missing version, tampered shell hash, tampered asset), rollback still works through the launcher, spaces and non-ASCII paths.

### WP3: `wavical package` and portable zip
Assemble the layout from `dist/` + production shell + launcher (+ runtime). Portable zip per 1.7. Update payload `update/<version>.zip` + unsigned manifest for `wavical release sign`. Refusal rules from 1.3. Tests: the zip's files match the build manifest; the dev shell is never included; payload unpacks through the Phase 4 safe extractor.

### WP4: Installer and uninstaller
With the tool chosen in WP1. Per-user install, Start menu shortcut with AppUserModelID, HKCU uninstall entry (name, version, publisher, icon, size), optional file associations (Phase 2 `register-filetypes` logic, same validation), WebView2 check (1.6), silent install and uninstall for IT, upgrade over an existing install (hands the new version to the updater layout, doesn't wipe user data), uninstall per 1.1 item 6. Tests in a clean Windows VM or CI runner: install, run, upgrade, uninstall, leftover check (files and registry diff before/after).

### WP5: Code signing
`wavical sign` / `verify-signature` with the method chosen in WP1. Sign launcher, shell, installer, uninstaller; timestamp every signature. CI signing only in the protected environment; local signing reads the credential from the OS store or a hardware token, never a file in the repo. `package` signs inner binaries before building the installer, then signs the installer. Tests: signature verification of every exe in the package; a tampered signed file fails verification; `--unsigned` output is clearly labelled.

### WP6: End-to-end install → update → rollback
On a real installed app (VM): install 1.0.0, publish 1.0.1 to a local static server with a signed manifest, app updates; a tampered 1.0.2 is refused; a crashing 1.0.3 rolls back; launcher self-update once. Uninstall after all of that leaves nothing behind. Automate as much as the VM allows; the rest is a manual checklist.

### WP7: Benchmark
Build one reference app with identical features in Wavical, Electron and Tauri. Use a neutral app, not a real company's site: a few pages, a CDN library, an API call, a file dialog, a notification. Measure installer size, installed size, idle RAM after 60 s, cold start to first paint, time to interactive, over at least 10 runs each on the same machine, reporting median, min and max. Publish `docs/BENCHMARK.md` with machine spec, tool versions, method, raw data and the three apps' source in `benchmarks/`. Leave the results table empty until you run it on your machine.

### WP8: Integration, attack bench, docs, self-review
Attack cases: a planted DLL next to the launcher (DLL search order), a symlink or junction swapped into `versions\`, a `current` pointer to `..\..\evil`, a tampered shell or asset, an installer run from a folder with a malicious `version.dll`, install path with spaces/quotes/`&`, upgrade while the app is running, uninstall while the app is running, two users on one PC. Docs: `docs/PACKAGING.md` (commands, layout, signing, WebView2, portable, enterprise silent install), update `UPDATER.md` and `SECURITY_MODEL.md` (the Phase 5 note on local file tampering is now covered by signing and the per-version file checks). Hostile self-review of launcher, packager, installer scripts and signing flow. Mutation proofs. Combined manual checklist.

---

## 4. Not in Phase 5

Store/MSIX, macOS, Linux, delta updates, update servers, group policy templates, crash reporting.
