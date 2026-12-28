# Wavical App Updater Guide

Wavical's built-in updater (`updater.enabled: true`) provides cryptographically signed, staged, and automatically rolling-back updates for packaged Wavical apps.

---

## 1. Configuration (`wavical.config.js`)

```javascript
export default {
  appId: 'my-app',
  version: '1.0.0',
  capabilities: {
    'updater.check': true,
    'updater.apply': true,
  },
  updater: {
    enabled: true,
    manifestUrl: 'https://updates.example.com/myapp/stable/manifest.json',
    allowedHosts: ['cdn.example.com'], // optional extra HTTPS hosts (bare hostnames, max 16)
    publicKeys: ['<BASE64_ED25519_PUBLIC_KEY>'],
    channel: 'stable', // 'stable' | 'beta' | 'canary'
    checkIntervalHours: 24, // 1..=720 (default: 24)
    autoDownload: true, // true: background stage; false: check-only until updater.apply
    portable: 'off', // 'off' | 'in-place' (default: 'off')
  },
};
```

All validated `updater` settings are written into `wavical-manifest.json` (`runtimeSettings.updater`) during `wavical build*` and loaded by the production shell from that manifest. Private signing keys and secrets are never written into the manifest.

---

## 2. Key Generation & Storage

Generate an Ed25519 signing keypair **outside** your project and git repository:

```powershell
wavical signer keygen --out "$env:USERPROFILE\.wavical\keys\myapp-release.key"
```

- `wavical signer keygen` refuses any path inside a git repository (`.git`) or Wavical project (`wavical.config.*`).
- It prints **only** the base64-encoded public key to stdout. Paste that public key into `updater.publicKeys` in `wavical.config.js`.
- **Never** commit the private key file, store it in app assets, or log it. Back it up in an encrypted password manager or HSM/protected CI environment.

---

## 3. Key Rotation (Current + Next Key)

`updater.publicKeys` accepts up to **2** embedded public keys (`[currentKey, nextKey]`):

1. Generate your next keypair offline with `wavical signer keygen --out ...`.
2. Ship an app update signed by `currentKey` whose `wavical.config.js` includes both `[currentKey, nextKey]`.
3. Once users have updated, begin signing new manifests with `nextKey`.
4. On the following release, drop the old key from `updater.publicKeys` (`[nextKey]`).

### Lost-Key Recovery
If a private key is **lost** (not compromised) and no `"next"` key was pre-embedded, existing installs will reject manifests signed by a new unknown key. Recovery requires distributing a new installer out-of-band (or via an OS/store update) that embeds the new public key. Always pre-embed a `"next"` key in `updater.publicKeys` for seamless recovery.

---

## 4. Building, Signing & Hosting Releases

1. Package your app and update payload with `wavical package` (which produces `out/update/<version>.zip` and an unsigned manifest) or build a manifest directly with plain-text release notes (max 8 KB):
   ```powershell
   wavical release manifest `
     --payload .\myapp-1.2.0.zip `
     --version 1.2.0 `
     --channel stable `
     --expires 14 `
     --rollout 25 `
     --notes .\notes.txt `
     --url https://updates.example.com/myapp/stable/myapp-1.2.0.zip `
     --out .\manifest.json
   ```
2. Sign the exact bytes of `manifest.json`:
   ```powershell
   wavical release sign --key "$env:USERPROFILE\.wavical\keys\myapp-release.key" .\manifest.json
   ```
3. Verify before uploading:
   ```powershell
   wavical release verify --pubkey "<BASE64_PUBKEY>" .\manifest.json
   ```
4. Host `manifest.json`, `manifest.json.sig`, and `myapp-1.2.0.zip` over **HTTPS**.

### Update Host Allowlist Rules
- The host of `updater.manifestUrl` is automatically allowed for `manifest.json`, `manifest.json.sig`, and the update payload.
- To host payloads (or redirect targets) on another domain such as a CDN, list each bare hostname in `updater.allowedHosts` (up to 16 entries; no scheme, port, path, or wildcards).
- GitHub release-asset hosts (`objects.githubusercontent.com`, `release-assets.githubusercontent.com`) are allowed **only** when `updater.manifestUrl` is hosted on `github.com`.
- **HTTPS** is strictly enforced and every HTTP redirect hop (up to 5 hops) is re-validated against the allowlist.
- AI model, inference engine, and Node.js runtime download allowlists are separate and unaffected by `updater.allowedHosts`.

---

## 5. Background Checks, Non-Blocking IPC & Restart

- **Scheduled Background Checks:** After a healthy start (once the 5-second startup readiness check succeeds), the production shell runs an initial update check on a background thread after 10 seconds, then repeats every `updater.checkIntervalHours` (1–720 hours).
  - When `updater.autoDownload` is `true` (default), eligible verified updates are downloaded, SHA-256 verified, extracted safely into `versions\<new>\`, and recorded in `pending_update.json`.
  - When `updater.autoDownload` is `false`, scheduled and manual checks verify the manifest, signature, version, expiry, and rollout bucket only and **do not** download the payload.
- **Non-Blocking Page API:** Both `updater.check` and `updater.apply` execute on a background worker thread so downloads and extraction never freeze the application window. Neither accepts parameters from the page.
  - `updater.check` returns `{ available, version?, notes? }`.
  - `updater.apply` applies the verified staged update (if `autoDownload` is `false` and no update is staged yet, it downloads, verifies, and stages the update first), switches `previous` and `current` atomically, returns `{ applied: true, version, restarting }`, releases the single-instance lock, and restarts the application through the validated `<AppName>.exe` launcher.

---

## 6. Staged Rollout, Readiness & Automatic Rollback

- **Rollout Bucket:** Each install generates a random persistent integer `0..=99` (`rollout-bucket`) once via OS CSPRNG and never transmits it. An install is eligible when `bucket < rolloutPercent`.
- **Atomic Staging:** Verified updates extract into `versions\<new>.staged\` (safe extractor, 1 GB / 20,000 file limit, no symlinks/traversal) and atomically rename to `versions\<new>\`.
- **Rust-Controlled Readiness (5 Seconds):** The production shell marks a version ready in `updater\health.json` only after the main page loads cleanly (HTTP `200 OK` on `/` or `/index.html` for local apps, or reachable remote origin for `remoteUrl` apps) and the process stays alive for **5 seconds** with no renderer crashes. The web page cannot trigger readiness.
- **Quick Close & Offline `remoteUrl`:** Closing the window cleanly before 5 seconds after a healthy load, or launching a `remoteUrl` app while offline, excuses the pending launch strike without marking the version ready (so neither causes a false rollback, while `previous` remains protected until a full 5-second run completes).
- **Two-Strike Rollback:** Renderer crashes, failed/white-screen loads, or unexpected early exits count as failed starts. After 2 consecutive failures (`MAX_UPDATE_HEALTH_FAILURES = 2`), the launcher automatically restores `current` to `previous` and logs `updater.rollback`.
- **Cleanup Gating:** Launcher cleanup removes `<AppName>.exe.old` after launcher self-replacement, but never deletes `previous` or prunes older directories under `updater\versions\` until the active version is marked ready in `updater\health.json`.

---

## 7. Install Eligibility, Portable Mode & Per-Machine Installs

- **Strict Install Folder Resolution:** The production shell validates `--updater-dir`, `--installed-version`, and `--launcher-exe` against its own running `<install>\updater\versions\<v>\` path. It never falls back to `%LOCALAPPDATA%\<appId>`. If the updater folder cannot be verified (for example, running a loose `dist/` folder directly), the updater is off.
- **Portable Mode (`portable.flag`):**
  - `updater.portable: "off"` (default) disables all scheduled and manual update checks (zero network requests).
  - `updater.portable: "in-place"` allows in-place updates inside the portable directory if the folder is writable.
- **Per-Machine or Read-Only Installs:** If the app is installed per-machine (`Program Files`, `Program Files (x86)`, `SystemRoot`, or `per-machine.flag`) or its `updater\` directory is read-only, the production shell disables self-update at startup and logs a single `updater.disabled` line to `shell.log`.
- **Stable Launcher (`<AppName>.exe`):** Installed at `%LOCALAPPDATA%\Programs\<appId>\<AppName>.exe`. On every start, it validates `updater\` containment, runs `prepare_launch`, verifies `versions\<v>\package.json`, `<appId>-shell.exe` SHA-256, and every asset in `app\wavical-manifest.json`, then spawns the shell.
- **Rare Launcher Self-Replacement:** When a staged update ships a higher `launcherVersion`, the launcher renames itself to `<AppName>.exe.old`, writes and verifies the new `<AppName>.exe`, spawns it, and deletes `.old` after the new launcher starts cleanly.
- **Installer Upgrade Handoff:** Re-running the NSIS installer writes `versions\<new>\` and invokes `<AppName>.exe --install-handoff <new>` so `previous` and user data stay intact. See [PACKAGING.md](PACKAGING.md).

---

## 8. Manual End-to-End Test With Unmodified Production Build (GitHub Pre-Release)

Because automated local-server tests use a throwaway `test-hooks` shell built by `scripts/e2e-phase5-build.ps1` and exercised on a clean VM by `scripts/e2e-phase5-vm.ps1` to redirect HTTPS update URLs to `127.0.0.1`, run this short manual test with the **unmodified production `wavical-shell.exe` and `wavical-launcher.exe`** before shipping a release:

1. **Generate a throwaway release keypair** outside the repo:
   ```powershell
   wavical signer keygen --out "$env:TEMP\gh-prerelease-test.key"
   ```
   Put the printed base64 public key into `updater.publicKeys`, set `updater.enabled: true`, `updater.channel: 'beta'`, `updater.manifestUrl: 'https://github.com/<owner>/<repo>/releases/download/v1.0.1-beta.1/manifest.json'`, and grant `'updater.check': true` and `'updater.apply': true`.
2. **Build & package `1.0.0` (unmodified production binaries):**
   ```powershell
   wavical build-ultra-safe
   wavical package --unsigned
   ```
   Install `out\<appId>-1.0.0-setup-UNSIGNED.exe` normally (per-user, no elevation) and launch the installed app from Start Menu. Leave it open for >5 seconds and confirm `%LOCALAPPDATA%\Programs\<appId>\updater\health.json` shows `"activeVersion": "1.0.0", "ready": true`.
3. **Build, sign, and upload `1.0.1` to a GitHub Pre-Release (`v1.0.1-beta.1`):**
   Bump `app.version` to `1.0.1`, update visible page text, then run:
   ```powershell
   wavical build-ultra-safe
   wavical package --unsigned --portable-only
   wavical release manifest --payload .\out\update\1.0.1-UNSIGNED.zip --version 1.0.1 --channel beta --expires 7 --rollout 100 --notes .\notes.txt --app-id <appId> --url "https://github.com/<owner>/<repo>/releases/download/v1.0.1-beta.1/1.0.1-UNSIGNED.zip" --out .\out\update\manifest.json
   wavical release sign --key "$env:TEMP\gh-prerelease-test.key" .\out\update\manifest.json
   ```
   Upload `1.0.1-UNSIGNED.zip`, `manifest.json`, and `manifest.json.sig` to the GitHub Pre-Release tag `v1.0.1-beta.1` (GitHub will redirect payload downloads to `objects.githubusercontent.com` / `release-assets.githubusercontent.com`, verifying real TLS + redirect host allowlist handling).
4. **Verify live update, restart, and stability:**
   - In the running `1.0.0` app, call `await window.wavical.invoke('updater.check')` (verify UI stays responsive and returns `{ available: true, version: "1.0.1", notes }`).
   - Call `await window.wavical.invoke('updater.apply')` and confirm the app restarts cleanly through `<AppName>.exe` into `1.0.1` showing the updated UI.
   - Leave `1.0.1` open >5 seconds, confirm `updater\health.json` shows `"activeVersion": "1.0.1", "ready": true`, then close and reopen the app 4 more times and confirm `1.0.1` stays active (`updater\current == 1.0.1`).
   - Clean up the test GitHub pre-release and delete `$env:TEMP\gh-prerelease-test.key`.

