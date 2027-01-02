# Changelog

## [1.3.0] - 2026-12-26

### Added — Phase 5: Packaging & Distribution
- **App identity & launcher (`wavical-launcher`):** New `#![forbid(unsafe_code)]` launcher crate with `app.*` config fields (`name`, `version`, `publisher`, `icon`, `description`, `appUserModelId`), `prepare_launch` integration, pre-launch shell & manifest asset SHA-256 verification with automatic fallback to `previous`, rename-and-swap launcher self-replacement, portable mode (`portable.flag` -> `data\`), `--version` provenance output, and `/DEPENDENTLOADFLAG:0x800` DLL search-order hardening.
- **Packaging (`wavical package`):** Generates signed (or `--unsigned` `-UNSIGNED`-labelled) per-user NSIS Windows installers (`-setup.exe`), portable zips (`-portable.zip`), and Phase 4 update payloads (`update/<version>.zip`), enforcing production-only `wavical-shell.exe` exclusion of dev/test-hook binaries, refusing excluded build artifacts (`.env*`, `*.map`, VCS/test/OS metadata, `.wavicalignore` matches) in `dist/`, and including the launcher binary + `launcherExe`/`launcherSha256` in `update/<version>.zip` whenever the launcher version bumps (`--previous-launcher-version`).
- **NSIS installer & uninstaller:** Non-elevated per-user install to `%LOCALAPPDATA%\Programs\<appId>\`, 200-char path limit, Start Menu shortcut with `AppUserModelID`, HKCU uninstall & file-association keys, WebView2 detection with Authenticode-verified Evergreen bootstrapper download requiring `Status == 'Valid'` and exact single Subject `CN=Microsoft Corporation` (or `--offline-webview2`), silent `/S` flags, running-app handling for both shell and launcher, and upgrade handoff (`<AppName>.exe --install-handoff <version>`) that preserves `previous` for rollback via the shared `updater_launch` transition.
- **Code signing (`wavical sign`, `wavical verify-signature`):** Authenticode signing with mandatory RFC 3161 SHA-256 timestamping, project-tree private-key refusal, and protected CI signing support.
- **npm launcher distribution:** `scripts/prepack.js` builds `wavical-launcher.exe` in its own `cargo build --release --locked` default-features invocation, copies it to `bin/`, and records it in `bin/checksums.txt`; `scripts/verify-package.js` verifies `wavical-launcher.exe --version`, commit parity, and `wavical package --help`.
- **Benchmark & Attack Bench:** Neutral `FieldNote` reference app (`benchmarks/reference-app/`) across Wavical, Electron `45.7.0`, and Tauri `2.13.1` with `benchmarks/run.ps1`, `docs/BENCHMARK.md`, `docs/PACKAGING.md`, `scripts/e2e-phase5-vm.ps1`, and `scripts/attack-bench-phase5.ps1`.

### Security
- **App origin can no longer be answered by the network:** WebView2 can miss intercepting a request (seen for the first request after a denied popup) and send it to port 80 on the local PC, where another program could answer as the app. Every network mode now blocks the app's own host name from resolving, so a missed request fails instead.
- **Backend pipe names are random:** The private backend pipe name now uses 128 random bits instead of the current time, so it can't be guessed and two backends starting together can't clash.
- **`zbus` updated to 5.19.3** (RUSTSEC-2026-0724, RUSTSEC-2026-0752; Linux-only dependency).

### Fixed
- **Installer and uninstaller close a running app reliably:** They wait for the app to exit and stop before changing any file if it can't be closed.
- **Second launch never hangs:** If the first copy is frozen, the second one shows a "not responding" message and exits.
- **No Visual C++ runtime needed:** Wavical executables are statically linked.

## [1.2.2] - 2026-12-01

### Fixed
- **Direct `npm publish` without rebuilding audited binaries:** Updated `scripts/prepack.js` so running `npm publish` from the repository directory skips rebuilding in `prepack` and instead verifies `bin/checksums.txt`, strict git tag provenance, and `docs/audits/A10_release_<version>.md` / `.json` binary hashes—preserving the exact audited binaries while publishing `README.md` and `gitHead` metadata cleanly from the project directory.
- **README npm compatibility & documentation completeness:** Replaced GitHub-only alert syntax in `README.md` with standard Markdown, added the Documentation and AI Model Licensing sections (`docs/AI_PRIVACY.md`), declared the `OpenJS.NodeJS.LTS` prerequisite command, and added explicit non-empty `README.md` checks in `scripts/verify-package.js`.

## [1.2.1] - 2026-11-26

### Fixed
- **Publish exact audited binaries (`prepublishOnly`):** Changed `prepublishOnly` so it never rebuilds during publish; it runs `scripts/verify-package.js` (`verify-package.js --strict --verify-checksums-only`) on the staged files, verifies `bin/checksums.txt`, checks `LICENSE*` presence, requires a matching `v<version>` git tag at `HEAD` on a clean tree, and refuses publishing if binary SHA-256 hashes differ from `docs/audits/A10_release_<version>.md`. Updated `docs/RELEASING.md` with the build-once (`npm pack`), audit (A10), and `npm publish <tarball>.tgz` workflow.
- **Removed test hooks from shipped binaries:** Moved test-proxy and test-spki options behind a Cargo `test-hooks` feature that `prepack` never enables. Shipped `wavical-shell-dev.exe` retains loopback-only `wavical-shell-dev --remote-debugging-port` for dev-only inspection; the F6 E2E harness builds its own `test-hooks` dev shell for offline proxy tests.
- **Missing license files:** Added `LICENSE-MIT` and `LICENSE-APACHE` (`Copyright (c) 2026 Dhananjay`) and enforced `LICENSE*` presence in `scripts/verify-package.js`.
- **Dev cold-start UX and performance:** `wavical dev`, `wavical dev-safe`, and `wavical dev-ultra-safe` now print `Starting Wavical dev…` immediately at launch, pre-warm `wavical-shell-dev.exe` concurrently in `bin/wavical.js`, eliminate the redundant `node --version` subprocess in `wavical-config`, enable symbol stripping/thin LTO in release builds, and report per-stage `startup=...ms` timings on the F3 dev startup line.
- **README example `wavical.config.js`:** Commented out `updater.check` / `updater.apply` while `updater.enabled` is `false` so the example config passes validation cleanly, enforced by a new test in `wavical-config`.

## [1.2.0] - 2026-11-25

### Fixed
- **Stale binaries in `1.1.0`:** Replaced the copy-only `prepack` step with `scripts/prepack.js` and `scripts/verify-package.js`, which require a clean git working tree (unless `WAVICAL_ALLOW_DIRTY=1` is set for local dry-run `npm pack`), build fresh release binaries, verify CLI commands/flags, shell feature isolation, and docs parity, write `bin/checksums.txt`, and reject binaries byte-identical to previously published npm versions.
- **Version mismatch (`wavical --version` printed `0.1.0`):** Synchronized `Cargo.toml` (`[workspace.package].version`) and `package.json` (`1.2.0`) via `scripts/sync-version.js`, and embedded `<version> (<git-commit>)` at build time across `wavical.exe`, `wavical-shell.exe`, and `wavical-shell-dev.exe`.
- **Hot reload, config reload, and backend restart in npm builds:** Moved dev-loop automation into `wavical-shell-dev.exe` with an authenticated `stdin` command channel (`WAVICAL_DEV_SESSION_TOKEN`) and real shell acknowledgements before the CLI logs `Reloaded`, `Config reloaded`, or `Backend restarted`, while keeping production `wavical-shell.exe` hardened with `stdin` commands compiled out.
- **Silent blocking:** `wavical dev`, `wavical dev-safe`, and `wavical dev-ultra-safe` now forward deduplicated, rate-limited blocked resource/CSP/navigation/popup events (`[blocked]`) with fix hints to CLI `stderr`; built apps running `wavical-shell.exe` log startup and security events to `%LOCALAPPDATA%\Wavical\apps\<appId>\logs\shell.log`.
- **Missing build manifest `mode` and integrity fields:** Bare `wavical build` now refuses without `--allow-open`, alongside `wavical build-safe` and `wavical build-ultra-safe`. All three write `mode` (plus `allowlistSha256`, per-page `inlineScriptHashes`, `externalLinks`, and copied `wavical.allowlist.json` in `safe` mode) into `wavical-manifest.json`, and `wavical-shell.exe` verifies `allowlistSha256` before creating any window or webview in `safe` mode.
- **`mailto:` and `tel:` links:** Routed `mailto:` and `tel:` links through the validated OS opener (allowed by default in `open` mode, gated by `openExternalSchemes` in `safe` mode, blocked in `ultra-safe`) with length limits, control-character/multi-encoding rejection, and scheme-only logging.
- **External links leaving the app:** Added `window.externalLinks` (default `"browser"`, or `"in-app"`), opening user-initiated cross-origin `<a href>` clicks in the system browser while keeping the app on its page (while preserving redirect-based login flows and `navigate` allowlist destinations in-app).

### Added
- **Separate dev shell (`wavical-shell-dev.exe`):** Built in isolation (`target/dev-shell` with the `dev-shell` feature) for dev-only DevTools, hot reload, live config reload, backend auto-restart, `--record`, and terminal diagnostic forwarding—never included in `dist/` builds and never weakening production `wavical-shell.exe`.
- **Terminal diagnostics:** Real-time blocked resource, CSP, navigation, and popup diagnostics with actionable `wavical.allowlist.json` / `wavical vendor` hints printed to CLI `stderr` during dev commands.
- **Version and built-app provenance (`wavical doctor`):** Added `wavical doctor --version-info` (prints CLI and shell versions with git commits and verifies they match) and `wavical doctor --app <PATH>` (inspects a built app's manifest mode, CSP, log path, and shell provenance).

## [1.1.0] - 2026-11-21

> **Warning:** **Known issue:** The `wavical@1.1.0` package published to npm mistakenly shipped stale pre-1.1 binaries (`0.1.0` CLI output and the strict local-only shell without Phase 4.5 network modes, hot reload, or build manifest `mode` support). Upgrade to `1.2.2` (or `1.2.0+`); `wavical@1.1.0` is superseded.

### Added — Phase 4.5: Network Modes (`open` / `safe` / `ultra-safe`)
- **Three network modes:**
  - `wavical dev` now runs in **open** mode (allows `https:` external content, inline scripts/styles, and `https:` external links with baseline protections kept).
  - `wavical dev-safe` enforces `wavical.allowlist.json` per resource type (`scripts`, `styles`, `fonts`, `images`, `media`, `connect`, `frames`, `navigate`, `openExternal`, `inlineStyles`, `dataImages`, `remoteUi`, `localExceptions`) and hashes static inline `<script>` blocks automatically.
  - `wavical dev-ultra-safe` keeps the strict Phase 0 local-only CSP unchanged, automatically extracts inline `<script>` blocks into `src/.wavical-extracted/` (preserving order and `type="module"`), reports inline event handlers with file and line, sets `X-DNS-Prefetch-Control: off`, and disables WebView2 `OptimizationHints` and `NetworkTimeServiceQuerying`.
- **`wavical vendor`:** Scans HTML and CSS in `src/`, enforces pinned CDN versions (with `--allow-unpinned <url>` for one-time snapshots), downloads through the Phase 4 verified downloader into `src/vendor/`, follows CSS `url()` and `@import` one level, writes `vendor.lock.json`, and supports `--check` and `--update`.
- **`wavical allowlist suggest` & `--record`:** Records blocked events (`{ type, origin, count }` only; never full URLs or queries) in `.wavical/recorded-blocks.json` and proposes safe `https:` additions while listing `inlineStyles`, `dataImages`, wildcards, and `localExceptions` separately for explicit user decision.
- **Remote UI (`window.remoteUrl`):** Loads a remote UI URL in `open` or `safe` mode with top-frame-only bridge exposure, `remoteUi.bridge` capability subsetting in `safe` mode, and fail-closed TLS behavior (no certificate-error bypass).
- **Serve-time integrity & mode lock:** Built apps read `mode` from `wavical-manifest.json` (falling back to `ultra-safe` if missing or invalid) and verify every served asset's SHA-256 against the manifest before serving.
- **Pure policy crate (`wavical-netpolicy`):** `#![forbid(unsafe_code)]` crate for allowlist parsing, parsed-URL origin matching, CSP generation, URL version detection, and `vendor.lock.json` validation.

### Breaking Changes
- `wavical dev` now runs in **open** mode instead of strict local-only mode. Use `wavical dev-ultra-safe` for the previous strict behavior, or `wavical dev-safe` for an explicit allowlist.
