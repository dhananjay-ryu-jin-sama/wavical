# Wavical Phase 5.5 — R1: Packaged Runtime Config Parity Report

- **Date:** 2026-12-28
- **Scope:** Phase 5.5 — R1 only (`wavical dev` vs. packaged app `WindowConfig` parity, strict single-parser `wavical-manifest.json`, manifest-only packaged enforcement, drift guard, and end-to-end tests)
- **Root Finding:** `wavical dev` passed settings to `wavical-shell-dev` on the command line, while `wavical-launcher` passed only window settings to `wavical-shell`, leaving installed/packaged apps with only `core.ping` and losing capabilities, backend config, AI config, shortcuts, dialog filters, tray icon, updater config, installed version, and `updater_dir`.
- **Phase 4 Updater Compatibility:** Verified no conflict. No new fields were added to `package.json` (`VersionPackageRecord`) or `UpdateManifest` (`manifest.json`), and the locked Phase 4/5 updater layout (`updater/versions/<v>/`, `current`, `previous`, `health.json`, `pending_update.json`, `rollout-bucket`) is unchanged.

---

## 1. Settings & `WindowConfig` Audit Table (Before R1 vs. After R1)

| Setting / `WindowConfig` Field | Passed by `wavical dev` (Before) | Packaged App Status **Before R1** | Packaged App Status **After R1** |
|---|---|---|---|
| `window_id` (`appId`) | `--app-id` | Passed by launcher (`--app-id`); manifest only fallback | Read strictly from `wavical-manifest.json` (`appId`); CLI/env ignored |
| `allowed_origins` | Hardcoded local origins | Hardcoded in shell | Built identically in shared `build_window_config` |
| `capabilities` | `--capabilities` | **LOST** (not passed by launcher; manifest `capabilities` ignored; defaulted to `core.ping` only) | Read strictly from `wavical-manifest.json` (`capabilities`, `true` entries only; denied `false` stays denied; missing/invalid manifest = empty) |
| `dynamic_capabilities` | Mirrored from `capabilities` | **LOST** (mirrored `core.ping` only) | Built identically from `capabilities` in `build_window_config` |
| `title` (`window.title`) | `--window-title` | Passed by launcher (`--window-title`) | Read strictly from `wavical-manifest.json` (`runtimeSettings.windowTitle`); launcher passes none |
| `initial_width` (`window.width`) | `--window-width` | Passed by launcher (`--window-width`) | Read strictly from `wavical-manifest.json` (`runtimeSettings.windowWidth`) |
| `initial_height` (`window.height`) | `--window-height` | Passed by launcher (`--window-height`) | Read strictly from `wavical-manifest.json` (`runtimeSettings.windowHeight`) |
| `persist_state` (`window.persistState`) | `--persist-state false` | Passed by launcher (`--persist-state`) | Read strictly from `wavical-manifest.json` (`runtimeSettings.persistState`) |
| `single_instance` (`singleInstance`) | `--single-instance false` | Passed by launcher (`--single-instance`) | Read strictly from `wavical-manifest.json` (`runtimeSettings.singleInstance`) |
| `tray_icon` (`tray.icon`) | `--tray-icon` | **LOST** (not passed by launcher, not in manifest) | Read strictly from `wavical-manifest.json` (`runtimeSettings.trayIcon`, Phase 0 path-validated) |
| `shortcuts` (`shortcuts`) | `--shortcuts` | **LOST** (not passed by launcher, not in manifest) | Read strictly from `wavical-manifest.json` (`runtimeSettings.shortcuts`) |
| `dialog_filters` (`dialog.filters`) | `--dialog-filters` | **LOST** (not passed by launcher, not in manifest) | Read strictly from `wavical-manifest.json` (`runtimeSettings.dialogFilters`) |
| `backend_config` (`backend`) | `--backend-config` | **LOST** (not passed by launcher; manifest only had file hashes, not runtime `BackendConfig`) | Read strictly from `wavical-manifest.json` (`runtimeSettings.backend`, env var *names* only, never values) |
| `ai_config` (`ai`) | **LOST** (not passed by dev; not on `WindowConfig`) | **LOST** (not on `WindowConfig`, not in manifest) | Added to `WindowConfig`; passed by dev & read strictly from `wavical-manifest.json` (`runtimeSettings.ai`, `apiKeyEnv` *name* only, never secret value) |
| `updater_config` (`updater`) | **LOST** (not passed by dev) | **LOST** (not passed by launcher, not in manifest) | Passed by dev & read strictly from `wavical-manifest.json` (`runtimeSettings.updater`, *public* keys only) |
| `installed_version` (`app.version` / `version`) | **LOST** (not passed by dev) | **LOST** (in manifest `version` but ignored; defaulted to `"0.0.0"`) | Passed by dev (`--app-version`) & read strictly from `wavical-manifest.json` (`version`) |
| `updater_dir` | Not applicable in dev (`None`) | **LOST** (fell back to `%LOCALAPPDATA%\<appId>` instead of install `updater\`) | Derived automatically from installed `updater/versions/<v>/app` layout (`derive_packaged_updater_dir`) |
| `app_user_model_id` (`app.appUserModelId`) | **LOST** (not passed by dev; not on `WindowConfig`) | Passed by launcher (`--app-user-model-id`) | Added to `WindowConfig`; passed by dev & read strictly from `wavical-manifest.json` (`runtimeSettings.appUserModelId`) |
| `network_policy.mode` | `--network-mode` | Read from `wavical-manifest.json` (`mode`) | Read strictly from `wavical-manifest.json` (`mode`); missing/invalid fails closed to `ultra-safe` with zero capabilities |
| `network_policy.remote_url` / `remote_url_origin` | `--remote-url` | Read from `wavical-manifest.json` (`remoteUrl`) | Read strictly from `wavical-manifest.json` (`remoteUrl`) |
| `network_policy.external_links` | `--external-links` | Read from `wavical-manifest.json` (`externalLinks`) | Read strictly from `wavical-manifest.json` (`externalLinks`) |
| `network_policy.allowlist` | Read from `project_root/wavical.allowlist.json` | Read from `app/wavical.allowlist.json` + verified against `allowlistSha256` | Same, via single parsed manifest |
| `network_policy.inline_script_hashes` | N/A in dev | Read from `wavical-manifest.json` (`inlineScriptHashes`) | Same, via single parsed manifest |
| `network_policy.manifest_assets` | `None` in dev | Read from `wavical-manifest.json` (`assets`) | Same, via single parsed manifest |
| `network_policy.app_capabilities` | `--capabilities` | **LOST** (`["core.ping"]` only, breaking `remoteUi` bridge intersection) | Populated identically from manifest granted capabilities |
| `network_policy.dev_url_origin` (`dev.url`) | `--dev-url` | Dev-only (`None`) | Dev-only (`None` in packaged) |
| `network_policy.recorder` (`--record`) | `--record` | Dev-only (`None`) | Dev-only (`None` in packaged) |
| `listen_stdin` (`--dev`) | `--dev` (`true`) | Dev-only (`false`) | Dev-only (`false` in packaged) |
| `project_root` | `--project-root` | `None` in packaged | `None` in packaged (assets/backend rooted at `asset_root`) |
| `asset_root` | `--asset-root` | Passed by launcher (`--asset-root versions\<v>\app`) | Passed by launcher (`--asset-root versions\<v>\app`); populated in `build_window_config` |
| `custom_csp`, `backend_service`, `updater_download_options` | Unit-test overrides (`None`) | `None` | `None` (unit-test overrides only) |
| `remote_debugging_port` (`dev-shell`/`test-probe`), `test_proxy`/`test_spki` (`test-hooks`) | Dev/test-only CLI flags | Compiled out of production shell | Compiled out of production shell |
| `WAVICAL_DEV_SESSION_TOKEN` | Env var to dev shell | Dev-only | Dev-only |

---

## 2. What Was Built

### 2.1 Single Strict Manifest Parser (`wavical-config`)
- Added `crates/wavical-config/src/manifest.rs` defining:
  - `WavicalManifest` (`#[serde(deny_unknown_fields)]`)
  - `RuntimeSettings` (`#[serde(rename_all = "camelCase", deny_unknown_fields)]`)
  - `BackendBuildManifest` and `RuntimeBuildManifest` (moved from `wavical-cli` and annotated with `#[serde(deny_unknown_fields)]`)
  - `RuntimeSettings::from_app_config(&AppConfig)` — writes only validated runtime configuration metadata (never secrets, API keys, private keys, or resolved environment variable values; only env var *names* in `ai.cloud.apiKeyEnv` and `backend.env`, and *public* keys in `updater.publicKeys`)
  - `parse_wavical_manifest(&[u8]) -> Result<WavicalManifest, ManifestParseError>` — enforces a 16 MB size cap (`MAX_WAVICAL_MANIFEST_BYTES`), rejects unknown fields at every level, validates `appId`, `version`, `capabilities` against `wavical_ipc::known_capabilities()`, enforces subsystem preconditions (`ai.*` requires `ai.enabled`, `backend.invoke` requires `backend.enabled`, `updater.*` requires `updater.enabled`), validates `trayIcon` with Phase 0 path-safety checks (`validate_tray_icon_rel_path`), validates shortcuts, dialog filters, backend, AI, updater, and `appUserModelId`.
- Replaced all four duplicate manifest parsers across the workspace:
  - `WavicalManifest` and `DoctorManifestView` in `crates/wavical-cli/src/lib.rs`
  - `AppManifestSubset` in `crates/wavical-launcher/src/lib.rs`
  - `ShellBuildManifest` in `crates/wavical-shell/src/net_policy.rs`
  - Ad-hoc `serde_json::Value` parsing in `crates/wavical-shell/src/backend.rs` (`configure_bundled_runtime_from_manifest`)

### 2.2 Single Shared `WindowConfig` Builder (`wavical-shell`)
- Added `crates/wavical-shell/src/window_config.rs` with:
  - `WindowConfigInput` and `build_window_config(WindowConfigInput) -> WindowConfig` — initializes every field of `WindowConfig` explicitly without `..Default::default()`, used by `wavical-shell`, `wavical-shell-dev`, and `wavical-shell-test-probe`.
  - `WindowConfigInput::from_packaged_asset_root(&Path)` and `load_packaged_window_config(&Path)` — loads strictly from `<asset_root>/wavical-manifest.json` via `parse_wavical_manifest` and fails closed to `NetworkMode::UltraSafe` with zero capabilities (not even `core.ping`) on any missing, unreadable, malformed, unknown-field, or missing/invalid-mode manifest.
  - `derive_packaged_updater_dir(&Path)` — derives `<install_root>/updater` automatically when `asset_root` matches the installed `<install_root>/updater/versions/<v>/app` layout.
  - `#[cfg(feature = "test-hooks")]` `WindowConfigSnapshot` (exhaustively destructuring `WindowConfig` with no `..`) and `maybe_dump_window_config_for_test_hooks` controlled by `WAVICAL_TEST_DUMP_WINDOW_CONFIG` (never compiled into the production shell).
- Added `pub ai_config: Option<wavical_config::AiConfig>` and `pub app_user_model_id: Option<String>` to `wavical_shell::WindowConfig`.
- Added `Capabilities::granted_list(&self) -> Vec<String>` in `crates/wavical-ipc/src/lib.rs`.

### 2.3 Manifest-Only Packaged Enforcement & Launcher Simplification
- `crates/wavical-shell/src/main.rs` and `crates/wavical-shell/src/bin/wavical_shell_test_probe.rs`:
  - Removed all `env = "WAVICAL_*"` bindings from setting flags in `ShellCli` / `TestProbeCli`.
  - Ignored all setting CLI flags (`--capabilities`, `--app-id`, `--window-*`, `--persist-state`, `--single-instance`, `--tray-icon`, `--shortcuts`, `--dialog-filters`, `--backend-config`, `--project-root`, `--network-mode`, `--remote-url`, `--app-user-model-id`) so neither CLI arguments nor `WAVICAL_*` env vars can add capabilities or loosen any policy in a packaged app.
  - Applied `SetCurrentProcessExplicitAppUserModelID` on Windows from `config.app_user_model_id` loaded from the manifest.
- `crates/wavical-launcher/src/lib.rs`:
  - `verify_version_dir` validates `wavical-manifest.json` using `parse_wavical_manifest`.
  - `build_shell_command` passes only `--asset-root <versions/<v>/app>` and validated file-association arguments (`-- <file_args>`).

### 2.4 CLI `build`, `dev`, `package`, and Production Shell Isolation
- `crates/wavical-cli/src/lib.rs`:
  - `run_build_with_mode` writes `version: config.app_version().to_string()`, `mode: Some(...)`, and `runtime_settings: Some(RuntimeSettings::from_app_config(&config))` into `wavical-manifest.json`.
  - Extracted `pub fn build_dev_shell_command(...) -> Command` for `run_dev_with_mode`, passing `--runtime-settings`, `--app-version`, `--ai-config`, `--updater-config`, and `--app-user-model-id` alongside existing dev CLI flags.
- `crates/wavical-cli/src/package.rs` & `scripts/verify-package.js`:
  - Added `WAVICAL_TEST_DUMP_WINDOW_CONFIG` to `FORBIDDEN_DEV_MARKERS` in `ensure_production_shell_binary` and `TEST_HOOKS_BINARY_MARKERS` in `scripts/verify-package.js` so no `test-hooks` build can ever be packaged or shipped.

### 2.5 Tests Added
- `crates/wavical-config/src/manifest.rs` (4 unit tests): rejects unknown top-level and nested fields, unknown capabilities, unsafe `trayIcon` paths (`..`, drive letters, UNC, reserved names, ADS), secret API keys in `ai.cloud.apiKeyEnv`, and forbidden `NODE_OPTIONS` in `backend.env`; round-trips full `RuntimeSettings`.
- `crates/wavical-shell/tests/r1_window_config_drift_guard_tests.rs` (2 tests):
  - **Requirement 6 compile-time + runtime drift guard:** exhaustively destructures `WindowConfig` without `..` (compile error if any field is added without handling it for packaged apps) and verifies every packaged runtime setting has a non-default value matching `dev`.
  - **Fail-closed security matrix:** missing manifest, unknown top-level field, unknown nested `runtimeSettings` field, missing `mode`, invalid `mode`, and `trayIcon` path traversal all produce `ultra-safe` with zero capabilities.
- `crates/wavical-cli/tests/r1_packaged_config_parity_tests.rs` (3 end-to-end tests):
  - Builds a full sample app covering every setting in the table (`open` and `safe` modes) with secret env vars (`R1_CLOUD_API_KEY`, `R1_APP_ENV_VAR`) set during `wavical build` and verifies those values never appear in `wavical-manifest.json`.
  - Verifies `wavical package` refuses `test-hooks` `wavical-shell` and `wavical-shell-dev` (Hard Rule 4) and packages only the production `wavical-shell.exe`.
  - Unpacks the portable zip, swaps the `test-hooks` shell into the unpacked test install dir (updating `package.json`'s `shellSha256`), starts it through the real `wavical-launcher.exe` with hostile `WAVICAL_*` env vars (`WAVICAL_CAPABILITIES`, `WAVICAL_APP_ID`, `WAVICAL_WINDOW_*`, `WAVICAL_NETWORK_MODE`, `WAVICAL_REMOTE_URL`, `WAVICAL_BACKEND_CONFIG`), and compares every field of the resulting `WindowConfig` against `wavical dev`.
  - Verifies explicitly denied capabilities (`core.echo`, `updater.apply`) remain denied, `WAVICAL_CAPABILITIES` cannot add capabilities (`fs.writeGranted`, `clipboard.read`), and missing/invalid/unknown-field manifests under hostile CLI/env inputs fail closed to `ultra-safe` with `[]` capabilities.
- Updated `crates/wavical-cli/tests/f4_build_modes_tests.rs` so the tampered safe-mode test checks `shell.log` under the manifest's `appId` (`f4-safe-app`) and asserts the CLI `--app-id f4-safe-tampered` override was ignored.

---

## 3. Files Created & Modified

### Created
- `crates/wavical-config/src/manifest.rs`
- `crates/wavical-shell/src/window_config.rs`
- `crates/wavical-shell/tests/r1_window_config_drift_guard_tests.rs`
- `crates/wavical-cli/tests/r1_packaged_config_parity_tests.rs`
- `docs/phase 5.5/R1_PACKAGED_RUNTIME_CONFIG_REPORT.md` (this report)

### Modified
- `crates/wavical-config/src/lib.rs`
- `crates/wavical-ipc/src/lib.rs`
- `crates/wavical-shell/src/lib.rs`
- `crates/wavical-shell/src/net_policy.rs`
- `crates/wavical-shell/src/backend.rs`
- `crates/wavical-shell/src/main.rs`
- `crates/wavical-shell/src/bin/wavical_shell_dev.rs`
- `crates/wavical-shell/src/bin/wavical_shell_test_probe.rs`
- `crates/wavical-launcher/src/lib.rs`
- `crates/wavical-cli/src/backend_build.rs`
- `crates/wavical-cli/src/lib.rs`
- `crates/wavical-cli/src/package.rs`
- `crates/wavical-cli/tests/f4_build_modes_tests.rs`
- `crates/wavical-cli/tests/package_tests.rs`
- `scripts/verify-package.js`

---

## 4. Verification & Real Command Output

Executed with Visual Studio 2022 BuildTools `x64` (`C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat`, MSVC `14.44.35207`):

| Command | Result | Details |
|---|---|---|
| `cargo fmt --all --check` | **PASS (exit 0)** | Zero formatting diffs |
| `cargo clippy --workspace -- -D warnings` | **PASS (exit 0)** | Zero warnings |
| `cargo clippy -p wavical-shell --all-features --lib --bins --test r1_window_config_drift_guard_tests -- -D warnings` | **PASS (exit 0)** | Zero warnings across all feature flags |
| `cargo clippy -p wavical-cli --test r1_packaged_config_parity_tests -- -D warnings` | **PASS (exit 0)** | Zero warnings |
| `cargo build --workspace` | **PASS (exit 0)** | All workspace crates built cleanly |
| `cargo test -p wavical-config manifest` | **PASS (4/4)** | Full `wavical-config`: `60 + 1 passed; 0 failed` |
| `cargo test -p wavical-shell --test r1_window_config_drift_guard_tests` | **PASS (2/2)** | Drift guard + fail-closed security matrix |
| `cargo test -p wavical-cli --test r1_packaged_config_parity_tests` | **PASS (3/3)** | Full build -> package -> launcher -> `test-hooks` shell vs. `dev` parity (`open` + `safe`) + CLI/env attacks |
| `cargo test -p wavical-cli --test f4_build_modes_tests` | **PASS (5/5)** | Includes manifest `appId` enforcement on tampered safe-mode shell |
| `node --test scripts/scripts.test.js` | **PASS (10/10)** | All 3 suites (`sync-version.js`, `prepack.js`, `verify-package.js`) |
| `cargo test --workspace --no-fail-fast -j 2` | **PARTIAL (sandbox limits only)** | Passed: `wavical-config` (60+1), `wavical-ipc` (108), `wavical-protocol` (42), `wavical-native` (41), `wavical-netpolicy` (4+14), `wavical-shell` lib/bridge/fast/f3/f4/hardening/network_modes/r1/remote_ui/wp8 (71 passed, 1 ignored), `wavical-cli` allowlist/build/cli/f3/f4/init_ai/r1/signer (42 passed). Failed only due to Windows sandbox restrictions (see below). |
| `cargo test -p wavical-audit --no-fail-fast -- --include-ignored` | **PARTIAL (142/148; 6 sandbox-blocked)** | Passed: `part1_protocol` (12/12), `part2_ipc` (13/13), `part7_redteam` (20/20), `part8_phase3` (21/21). Sandbox-blocked: `part3_shell` (17/18, WebView2 `0x800700AA`), `part4_cli` (17/18, read-only `advisory-dbs/db.lock`), `part5_native_core` (19/20, `hardlink` Access Denied), `part6_native_rest` (18/20, HKCU `0x80070005`), `part9_network_modes` (4/5, loopback HTTP `400`). |

### Sandbox-Blocked Tests (Not Code Regressions)
- Loopback HTTP tests returning `400` / `EngineUnavailable` in sandbox: `wavical-ai` (`chat_tests`, `cloud_tests`, `engine_lifecycle_tests`, `mock_tests`, `rag_tests`), `wavical-cli` (`runtime_tests` mock downloader, `vendor_and_extract_tests`), `wavical-shell` (`updater_tests`), `wavical-supply-chain-bench`, `wavical-audit::part9_network_modes` (`a9_05`).
- Registry / filesystem / cert / NSIS OS permissions in sandbox: HKCU registry `0x80070005` (`wavical-cli::lib::test_filetype_registration_and_unregistration_lifecycle`, `wavical-audit::part6_native_rest`), `mklink /J` Access Denied (`wavical-launcher` 2 junction tests; 8/10 passed), `hardlink` Access Denied (`wavical-audit::part5_native_core`), `npm ci` `EPERM symlink` (`backend_build_tests` 1/4), `New-SelfSignedCertificate` `0x80070005` & `makensis` code 623 (`package_tests` 7/15; 8/15 passed), `cargo deny` read-only `advisory-dbs/db.lock` (`wavical-audit::part4_cli`), WebView2 `0x800700AA` (`dev_tests`, `e2e_tests`, `f2_dev_shell_tests`, `wavical-audit::part3_shell`), and `node_backend_integration_tests` job-object test (1/3).

---

## 5. Automated vs. Manual Checks

- **Automated and verified in this session:**
  - Strict manifest schema parsing (`deny_unknown_fields`, bounds, path safety, secret/env-value exclusion).
  - Compile-time + runtime `WindowConfig` drift guard (`r1_window_config_drift_guard_tests`).
  - Full `wavical build` -> `wavical package --unsigned --portable-only` -> `wavical-launcher.exe` -> `test-hooks` `wavical-shell.exe` vs. `wavical dev` `WindowConfig` comparison across all settings in `open` and `safe` modes, denied capabilities staying denied, `WAVICAL_CAPABILITIES`/CLI attack blocking, fail-closed missing/invalid manifests, and Hard Rule 4 production-shell-only enforcement.
  - `scripts/scripts.test.js` including `verify-package.js` negative marker checks.
- **Manual / unsandboxed host checks still needed:**
  1. Run `cargo test --workspace` and `cargo test -p wavical-audit -- --include-ignored` in an unsandboxed VS 2022 `x64` developer prompt to clear the sandbox-only failures (loopback HTTP, HKCU registry, junctions, hardlinks, `New-SelfSignedCertificate`, `makensis`, WebView2, `cargo deny`).
  2. Build, package, install, and interactively run a sample app with non-default capabilities, tray icon, shortcuts, dialog filters, backend, AI config, `remoteUrl`, `externalLinks`, and updater in a live Windows GUI session.
  3. Run `node scripts/verify-package.js` against a fresh `npm pack` tarball when preparing the next release (no binaries were rebuilt or published in this session per Hard Rule 14).

---

## 6. Uncertainties & Open Notes

- `WindowConfig.ai_config` is now populated identically in both `dev` and packaged apps and verified by tests, while runtime `ai.chat` / `ai.index` / `ai.search` execution dispatch inside `wavical-shell/src/lib.rs` still only validates requests (unchanged from pre-R1 behavior).
- `ShellCli` in `crates/wavical-shell/src/main.rs` retains legacy setting flag names (`--network-mode`, `--remote-url`, `--capabilities`, etc.) as accepted-but-ignored no-ops without `WAVICAL_*` env bindings so `scripts/verify-package.js` (`REQUIRED_PROD_SHELL_FLAGS`) and older invocations parse cleanly while having zero effect on `WindowConfig`.

---

## 7. Security Assumptions

- Integrity of `versions/<v>/app/wavical-manifest.json` on disk relies on Authenticode signing of executables, Ed25519 signing of update payloads, and `wavical-launcher`'s pre-launch checks (`package.json`, `<appId>-shell.exe` SHA-256, `wavical.allowlist.json` SHA-256 in `safe` mode, and all asset SHA-256 hashes listed in `wavical-manifest.json`). Note that `wavical-manifest.json` itself is validated by schema/appId/mode in `wavical-launcher` rather than separately hashed in `package.json`.
- `wavical.config.js` is developer-trusted build input; `wavical-manifest.json` persists only validated configuration metadata (env var *names* for `ai.cloud.apiKeyEnv` and `backend.env`, and *public* keys for `updater.publicKeys`), never secret values or environment variable values.
- Production `wavical-shell` is always built with default features (never `test-hooks`, `test-probe`, or `dev-shell`), enforced by both `ensure_production_shell_binary` and `scripts/verify-package.js`.
