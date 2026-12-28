# Wavical Phase 5.5 — R3: Real Installed App Updater Report

- **Date:** 2026-12-28
- **Scope:** Phase 5.5 — R3 only (production shell updater wiring, removal of `%LOCALAPPDATA%` fallback, `checkIntervalHours` + `autoDownload` background scheduler, non-blocking off-UI-thread `updater.check` / `updater.apply`, launcher restart on `updater.apply`, per-app update host allowlist + `updater.allowedHosts`, portable `"off"` vs `"in-place"`, per-machine / read-only install disablement with one log line, end-to-end tests through the real launcher + test-hooks shell, and `docs/UPDATER.md` + `README.md` updates)
- **Root Finding:** Updates had never worked in a real installed app because:
  1. `updater.check` and `updater.apply` in `wavical-shell` fell back to `%LOCALAPPDATA%\<window_id>` and `"0.0.0"`, and ran synchronously on the UI thread (freezing the window during downloads/extraction).
  2. `checkIntervalHours` and `autoDownload` were parsed in config but never implemented (`autoDownload: false` still downloaded payloads, and no background check thread existed).
  3. `updater.apply` flipped `current`/`previous` on disk but never restarted the app through the launcher.
  4. `DownloadKind::Update` hardcoded only GitHub hosts (`ALLOWED_UPDATE_HOSTS`), rejecting any app hosting updates on its own HTTPS domain (even the `updates.example.com` shown in `docs/UPDATER.md` and `README.md`).
  5. Portable `"off"`, per-machine installs (`Program Files` / `per-machine.flag`), and read-only installs did not consistently turn the updater off at startup with a single diagnostic log line.
- **Phase 4 Updater Compatibility:** Verified no conflict. No fields were added to `package.json` (`VersionPackageRecord`) or `UpdateManifest` (`manifest.json`), and the locked Phase 4/5 updater directory layout (`updater/versions/<v>/`, `current`, `previous`, `health.json`, `pending_update.json`, `rollout-bucket`) is unchanged. The optional `allowedHosts` field on `UpdaterConfig` (in `wavical.config.js` and `wavical-manifest.json`'s `runtimeSettings.updater`) uses `#[serde(default, skip_serializing_if = "Vec::is_empty")]` for full backwards compatibility.

---

## 1. Detailed Implementation Breakdown (Requirements 1–9)

### 1.1 Production Shell Updater Context & Removal of `%LOCALAPPDATA%` Fallback (Req 1)
- `WindowConfig` carries `updater_config` (strictly from `wavical-manifest.json`'s `runtimeSettings.updater`), `installed_version` (from the running `versions/<v>/` directory), `updater_dir` (`<install>\updater`), and validated `launcher_exe` (`<install>\<AppName>.exe`).
- Removed the `%LOCALAPPDATA%\<window_id>` and `"0.0.0"` fallbacks from `crates/wavical-shell/src/lib.rs` (`process_ipc_message`).
- `evaluate_updater_eligibility` in `crates/wavical-shell/src/updater.rs` returns `UpdaterEligibility::Disabled(UpdaterDisabledReason::UnknownInstallDir)` whenever `updater_dir` or `installed_version` is `None` or empty — turning the updater completely off without creating or touching `%LOCALAPPDATA%\<window_id>`.

### 1.2 Background Scheduler (`checkIntervalHours`) & `autoDownload` (Req 2)
- Added named constants `INITIAL_UPDATE_CHECK_DELAY_SECS = 10` (`INITIAL_UPDATE_CHECK_DELAY = Duration::from_secs(10)`) and `UpdaterScheduler` in `crates/wavical-shell/src/updater.rs`.
- In `crates/wavical-shell/src/lib.rs`, once the R2 startup readiness tracker fires `ReadinessAction::MarkReady` (after the 5-second healthy startup window), the shell starts `UpdaterScheduler` once per process (if `UpdaterEligibility::Active`) on a dedicated `"wavical-updater-scheduler"` thread.
- The scheduler waits `INITIAL_UPDATE_CHECK_DELAY` (interruptible via `Condvar` on exit), runs an update check, and then loops on `Duration::from_secs(check_interval_hours.clamp(1, 720) * 3600)`.
- `UpdateCheckOptions` now carries `auto_download: bool`:
  - When `auto_download == false`, `check_and_stage_update` verifies `manifest.json`, `manifest.json.sig` (Ed25519), schema/version/channel/expiry, and rollout bucket, then returns `{ available: true, version, notes }` **without** downloading the payload or creating `versions/<new>/` or `pending_update.json`.
  - When `auto_download == true`, it downloads, verifies exact size + SHA-256, extracts safely, atomically renames `versions/<new>.staged/` → `versions/<new>/`, and writes `pending_update.json` — and skips redundant re-downloads if `pending_update.json` already matches the same `version` + `payload_sha256` on disk.
- Background checks and manual IPC calls share a single `Arc<Mutex<()>>` operation lock so they never race on `downloads/` or `pending_update.json`.

### 1.3 Non-Blocking Off-UI-Thread `updater.check` & `updater.apply` (Req 3)
- Added `try_dispatch_async_updater_ipc` in `crates/wavical-shell/src/lib.rs`, invoked from `.with_ipc_handler`:
  - Fast synchronous checks on the UI thread validate origin allowlist, `safe`-mode remote bridge capability subset, `updater.check`/`updater.apply` capability grant, and `validate_updater_empty_params`.
  - Valid requests spawn a background `"wavical-updater-ipc"` thread running `execute_updater_check_ipc` / `execute_updater_apply_ipc` under the shared operation lock, then send `UserEvent::ExecuteScript` back to the `tao` event loop so downloads and extraction never freeze the UI window.

### 1.4 `updater.apply` Restart Through the Validated Launcher (Req 4)
- Checked `docs/UPDATER.md` and `docs/phase 4/WAVICAL_PHASE_4_BUILD_PLAN.md`: Phase 4 specifies `updater.apply` as *"restart into an already-verified downloaded update"*.
- `crates/wavical-launcher/src/lib.rs`: added `build_shell_command_with_launcher` and updated `run_launcher` to pass `--launcher-exe <install>\<AppName>.exe` to `wavical-shell`.
- `crates/wavical-shell/src/window_config.rs` & `main.rs`: added `--launcher-exe` to `ShellCli` and `validate_launcher_exe(cli_launcher_exe, validated_updater_dir)`, which strictly verifies the canonical path is a regular `.exe` directly inside `install_root = updater_dir.parent()` and is **not** `uninstall.exe` (rejecting any outside/spoofed executable with `security_event = "launcher_exe_mismatch"`).
- `crates/wavical-shell/src/updater.rs`:
  - If `pending_update.json` is absent and `auto_download == false`, `execute_updater_apply_ipc` downloads, verifies, and stages the update first so `autoDownload: false` apps can apply on user action.
  - Calls `apply_pending_update(&updater_dir)` and returns `{ applied: true, version, restarting }`.
- `crates/wavical-native/src/single_instance.rs`: added `SingleInstanceServer::stop_and_release(&mut self)` which wakes `listener.incoming()` and joins the listener thread so the OS named pipe is guaranteed released before spawning the restarted launcher (preventing a single-instance race where the newly started version exits as secondary).
- `crates/wavical-shell/src/lib.rs`: on `UserEvent::UpdaterRestartRequested`, saves window state, clears native grants, releases `SingleInstanceServer`, calls `updater::restart_via_launcher(&launcher_exe)`, and exits cleanly.

### 1.5 Per-App Update Host Allowlist & Optional `updater.allowedHosts` (Req 5)
- `crates/wavical-config/src/lib.rs`:
  - Added `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub allowed_hosts: Vec<String>` to `UpdaterConfig`.
  - Added `MAX_UPDATER_ALLOWED_HOSTS = 16` and strict bare-hostname validation (`is_valid_updater_allowed_host`: rejects schemes, paths, ports, wildcards, `@`, whitespace/control chars, leading/trailing/consecutive dots, empty or >253 chars).
- `crates/wavical-ai/src/downloader.rs`:
  - Added `GITHUB_UPDATE_ASSET_HOSTS = &["objects.githubusercontent.com", "release-assets.githubusercontent.com"]`.
  - Added `extract_download_url_host` (rejects userinfo `@` and empty hosts) and `build_update_allowed_hosts(manifest_url, extra_allowed_hosts)`:
    - Always allows `manifest_url`'s host for manifest, signature, and payload.
    - Adds `GITHUB_UPDATE_ASSET_HOSTS` **ONLY** when `manifest_url`'s host is exact `github.com`.
    - Adds validated bare hostnames from `updater.allowedHosts`.
  - Added `validate_download_url_for_kind_with_hosts`, `download_bounded_bytes_with_hosts`, and `download_verified_file_with_hosts`.
  - Enforced HTTPS-only and per-hop redirect validation against `allowed_update_hosts` on every hop (max 5 redirects).
  - Kept `DownloadKind::Model`, `DownloadKind::Engine`, `DownloadKind::Runtime`, and `DownloadKind::Vendor` allowlists 100% unchanged (they completely ignore `allowed_update_hosts`).
  - When `options.allow_test_localhost` is `true`, enabled `.no_proxy()` on the test `reqwest` client so local `127.0.0.1` mock servers are never routed through proxy environment variables during tests.

### 1.6 Portable Mode: `"off"` vs `"in-place"` (Req 6)
- `evaluate_updater_eligibility` directly inspects `install_root.join("portable.flag").is_file()` and `updater_config.portable` from `wavical-manifest.json` (never trusting an env var to *enable* updates).
- `portable: "off"` (default): returns `Disabled(PortableOff)` — no background scheduler, manual `updater.check` and `updater.apply` refused with zero network requests.
- `portable: "in-place"`: returns `Active` (provided the portable directory is writable), enabling both scheduled checks and manual check/apply/restart in-place.

### 1.7 Per-Machine & Read-Only Install Disablement (Req 7)
- `is_per_machine_install_dir(install_root)` detects `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramW6432%`, `%SystemRoot%` (case-insensitive component-wise prefix) or an explicit `per-machine.flag` marker.
- `is_updater_dir_writable(updater_dir)` checks read-only permissions on `current` / `health.json` and runs a create+delete probe file in `updater/` and `updater/versions/`.
- When disabled (`PerMachineInstall`, `ReadOnlyInstall`, `PortableOff`, or `UnknownInstallDir`), `log_updater_disabled_once` emits **exactly one** structured log line (`event = "updater.disabled"`, `reason = ...`) into `shell.log` at startup and performs zero update network activity.

### 1.8 Hard Rule 4 Production Shell Isolation
- Added `WAVICAL_TEST_UPDATER_SCENARIO`, `WAVICAL_TEST_UPDATER_RESULT`, `WAVICAL_TEST_UPDATER_MANIFEST_URL_OVERRIDE`, `WAVICAL_TEST_UPDATER_INITIAL_DELAY_MS`, and `WAVICAL_TEST_UPDATER_INTERVAL_MS` to:
  - `FORBIDDEN_DEV_MARKERS` in `crates/wavical-cli/src/package.rs`
  - `TEST_HOOKS_BINARY_MARKERS` in `scripts/verify-package.js`

### 1.9 Documentation Alignment (Req 9)
- Updated `docs/UPDATER.md` and `README.md` to match the implemented `updater` config (`allowedHosts`, `portable`, `checkIntervalHours`, `autoDownload`), host allowlist rules, non-blocking off-UI-thread IPC, launcher restart on `updater.apply`, 5-second readiness + 2-strike rollback, and per-machine/read-only/unknown-dir disablement. Verified `README.md`'s config example passes `cargo test -p wavical-config --test readme_config_test`.

---

## 2. Files Changed

| File | Summary of Changes |
|---|---|
| `crates/wavical-config/src/lib.rs` | Added `allowed_hosts: Vec<String>` to `UpdaterConfig`, `MAX_UPDATER_ALLOWED_HOSTS`, `is_valid_updater_allowed_host`, validation in `validate_updater_config`, and unit tests. |
| `crates/wavical-config/src/manifest.rs` | Updated `RuntimeSettings` test fixture to cover `allowed_hosts`. |
| `crates/wavical-ai/src/downloader.rs` | Added `GITHUB_UPDATE_ASSET_HOSTS`, `extract_download_url_host`, `build_update_allowed_hosts`, `validate_download_url_for_kind_with_hosts`, `download_bounded_bytes_with_hosts`, `download_verified_file_with_hosts`, `.no_proxy()` for `allow_test_localhost`, and host-policy unit tests. |
| `crates/wavical-native/src/single_instance.rs` | Added `SingleInstanceServer::stop_and_release` so restarting releases the OS named pipe cleanly before spawning the launcher. |
| `crates/wavical-launcher/src/lib.rs` | Added `build_shell_command_with_launcher`, passed `--launcher-exe` in `run_launcher`, and restricted `WAVICAL_PORTABLE_UPDATER` env emission to `"off"` only. |
| `crates/wavical-shell/src/updater.rs` | Added `INITIAL_UPDATE_CHECK_DELAY`, `UpdaterDisabledReason`, `UpdaterEligibility`, `is_per_machine_install_dir`, `is_updater_dir_writable`, `evaluate_updater_eligibility`, `log_updater_disabled_once`, `auto_download` + `allowed_hosts` support in `check_and_stage_update`, `restart_via_launcher`, `execute_updater_check_ipc`, `execute_updater_apply_ipc`, `UpdaterScheduler`, `test-hooks` R3 scenario driver, and eligibility unit tests. |
| `crates/wavical-shell/src/window_config.rs` | Added `launcher_exe` to `WindowConfig` initialization & `WindowConfigSnapshot`, added `validate_launcher_exe` and `load_packaged_window_config_with_full_launch_context`, and added unit tests for valid/spoofed `--launcher-exe`. |
| `crates/wavical-shell/src/main.rs` | Added `--launcher-exe` CLI flag, switched to `load_packaged_window_config_with_full_launch_context`, and hooked `#[cfg(feature = "test-hooks")] maybe_run_test_hooks_updater_scenario`. |
| `crates/wavical-shell/src/lib.rs` | Added `launcher_exe` to `WindowConfig`, removed `%LOCALAPPDATA%` / `"0.0.0"` fallbacks, added `try_dispatch_async_updater_ipc`, wired `UpdaterScheduler` after `MarkReady`, handled `UserEvent::UpdaterRestartRequested` with single-instance release + launcher restart, and logged disabled reason once at startup. |
| `crates/wavical-shell/tests/r1_window_config_drift_guard_tests.rs` | Updated exhaustive `WindowConfig` destructuring & fixture for `launcher_exe` and `allowed_hosts`. |
| `crates/wavical-shell/tests/updater_tests.rs` | Updated `UpdateCheckOptions` / `UpdaterConfig` fixtures for `allowed_hosts` and `auto_download`. |
| `tests/supply-chain/tests/supply_chain_bench.rs` | Updated `UpdateCheckOptions` fixture for `allowed_hosts` and `auto_download`. |
| `crates/wavical-cli/src/package.rs` | Added R3 `WAVICAL_TEST_UPDATER_*` markers to `FORBIDDEN_DEV_MARKERS`. |
| `scripts/verify-package.js` | Added R3 `WAVICAL_TEST_UPDATER_*` markers to `TEST_HOOKS_BINARY_MARKERS`. |
| `crates/wavical-cli/tests/r3_updater_end_to_end_tests.rs` *(new)* | Added 7 end-to-end tests through real `wavical-launcher.exe` + `test-hooks` `wavical-shell.exe` covering scheduled check, `autoDownload: false` vs `true`, off-UI-thread manual check, apply + real launcher restart, wrong key, tampered payload, older version, disallowed host + `allowedHosts`, no network, portable `"off"` vs `"in-place"`, per-machine/read-only (single log line) + unknown `updater_dir`, and Hard Rule 4 guard. |
| `docs/UPDATER.md` & `README.md` | Updated documentation to match implemented R2 & R3 updater behavior. |

---

## 3. Real Verification Output

All Rust commands were executed with VS 2022 BuildTools (`vcvars64.bat`, MSVC `14.44.35207`) initialized.

| Command | Result |
|---|---|
| `cargo fmt --all --check` | **PASS** (exit 0) |
| `cargo clippy --workspace -j 2 -- -D warnings` | **PASS** (exit 0) |
| `cargo clippy -p wavical-shell --all-features --lib --bins -j 2 -- -D warnings` | **PASS** (exit 0) |
| `cargo build --workspace -j 2` | **PASS** (exit 0) |
| `cargo test -p wavical-config --test readme_config_test` | **PASS** — 1/1 passed |
| `node --test scripts/scripts.test.js` | **PASS** — 10/10 passed across 3 suites |
| `cargo test -p wavical-config -p wavical-ai --lib` | **PASS** — all unit tests passed (including `allowedHosts` & `update_host_policy_tests`) |
| `cargo test -p wavical-native --lib` | **PASS** — 41/41 passed |
| `cargo test -p wavical-ai --test mock_tests` | **PASS** — 12/12 passed |
| `cargo test -p wavical-cli --test runtime_tests --test vendor_and_extract_tests` | **PASS** — 18/18 + 3/3 passed |
| `cargo test -p wavical-shell --lib --test r1_window_config_drift_guard_tests --test updater_tests` | **PASS** — 39/39 lib + 2/2 drift-guard + 3/3 updater_tests passed |
| `cargo test -p wavical-supply-chain-bench --test supply_chain_bench` | **PASS** — 1/1 passed |
| `cargo test -p wavical-cli --test r1_packaged_config_parity_tests` | **PASS** — 3/3 passed |
| `cargo test -p wavical-cli --test r2_readiness_and_rollback_tests` | **PASS** — 8/8 passed |
| `cargo test -p wavical-cli --test r3_updater_end_to_end_tests` | **PASS** — 7/7 passed |
| `cargo test -p wavical-audit --no-fail-fast -j 2 -- --include-ignored` | **142/147 PASS** (`part1_protocol` 12/12, `part2_ipc` 13/13, `part7_redteam` 20/20, `part8_phase3` 21/21, `part9_network_modes` 5/5; 5 failures are strictly non-network sandbox restrictions: `part3_shell` 1 live WebView2, `part4_cli` 1 `cargo deny` read-only `db.lock`, `part5_native_core` 1 `hard_link` Access Denied, `part6_native_rest` 2 HKCU registry `0x80070005`) |

---

## 4. Automated vs. Manual Checks

### Automated in This Environment
- Unit tests for `updater.allowedHosts` schema/hostname validation (`wavical-config`), per-app update host allowlist & GitHub-only asset-host scoping + Model/Engine/Runtime isolation (`wavical-ai`), `evaluate_updater_eligibility` (`wavical-shell`), and `validate_launcher_exe` (`wavical-shell`).
- End-to-end tests through the real `wavical-launcher.exe` + `test-hooks` `wavical-shell.exe`:
  - Scheduled check (`autoDownload: false` vs `true`, initial + interval ticks, zero payload requests when `autoDownload: false`, no redundant re-download when already staged).
  - Non-blocking manual `updater.check` (slow 250ms mock server, immediate dispatch off UI thread).
  - Full `updater.apply` + real launcher restart (`1.0.0` → stages `1.0.1` → restarts via `R3App.exe` → `1.0.1` boots, passes integrity check, and marks `health.json` ready), tested for both `autoDownload: true` and `false`.
  - Security rejections: wrong Ed25519 key, tampered payload SHA-256, older version replay, disallowed host + off-list redirect (+ positive `allowedHosts` case), and offline/no network.
  - Portable `"off"` (zero HTTP requests) vs `"in-place"` (stages update).
  - Per-machine (`per-machine.flag`) and read-only installs (disabled with exactly 1 `updater.disabled` line in `shell.log`, zero HTTP requests) and unknown `updater_dir` (disabled, zero `%LOCALAPPDATA%` fallback).
  - Hard Rule 4 guard (`ensure_production_shell_binary` and `scripts/verify-package.js`).

### Manual Checks Required Outside Sandbox (Real Windows Desktop / VM)
1. **Real HTTPS update server (non-GitHub & GitHub Releases):** Host a signed `manifest.json`, `manifest.json.sig`, and `1.0.1.zip` over real HTTPS on both a custom domain (with and without `updater.allowedHosts`) and `github.com`, install `1.0.0` via `-setup.exe`, and confirm scheduled background check + manual `window.wavical.invoke('updater.check')` + `window.wavical.invoke('updater.apply')` smoothly restart into `1.0.1` without freezing window dragging/rendering.
2. **Real `singleInstance: true` restart:** Enable `singleInstance: true`, trigger `window.wavical.invoke('updater.apply')`, and verify the old window closes and the new `1.0.1` window opens cleanly as the primary instance.
3. **Real `Program Files` per-machine install:** Install with `/D=C:\Program Files\<appId>` as Admin, launch as a standard user, and confirm `shell.log` records one `updater.disabled` (`per_machine_install`) line and makes no update requests.
4. **Real read-only USB/folder portable test:** Place a `portable: "in-place"` build on a read-only folder/media and confirm `shell.log` records one `updater.disabled` (`read_only_install`) line.
5. **Unsandboxed `wavical-audit`:** Run `cargo test -p wavical-audit -- --include-ignored` outside the sandbox to confirm the 5 sandbox-restricted tests pass natively.

---

## 5. Uncertainties & Security Assumptions

- **Single-instance restart timing on very slow disks:** `SingleInstanceServer::stop_and_release` explicitly wakes and joins the listener thread before `restart_via_launcher` spawns `<AppName>.exe`. In extreme OS scheduler stalls, if the old process had not yet closed a WebView2 profile lock before the new process starts, WebView2 shares the same `user_data_folder` gracefully across short overlaps, while the named pipe itself is already released.
- **Per-machine detection for non-standard admin folders:** Installs inside `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramW6432%`, or `%SystemRoot%`, or containing `per-machine.flag`, are immediately detected as `per_machine_install`. An IT admin installing into a custom read-only folder (e.g. `C:\Apps\MyApp` with non-writable ACLs for standard users) is caught by `is_updater_dir_writable` (`read_only_install`) and still cleanly turns the updater off with one log line.
- **Security invariants:**
  - `#![forbid(unsafe_code)]` everywhere; zero new crate dependencies.
  - Production `wavical-shell.exe` never compiles `WAVICAL_TEST_UPDATER_*` markers or `allow_test_localhost` overrides (verified by both `ensure_production_shell_binary` and `scripts/verify-package.js`).
  - `updater.manifestUrl` remains strictly HTTPS in `wavical.config.js` and `wavical-manifest.json`; redirect hops are validated on every hop; GitHub asset hosts are never implicitly allowed for non-GitHub `manifestUrl` values; and `--launcher-exe` is strictly validated to reside directly inside `install_root` and never point to `uninstall.exe` or external binaries.
