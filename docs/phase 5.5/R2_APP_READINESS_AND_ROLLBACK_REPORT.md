# Wavical Phase 5.5 — R2: Production App Readiness & Rollback Report

- **Date:** 2026-12-28
- **Scope:** Phase 5.5 — R2 only (`mark_app_ready` in production `wavical-shell`, 5-second stability window, launcher-to-shell updater context validation, quick-close policy, offline `remoteUrl` handling, launcher `previous` cleanup gating, and full automated test suite)
- **Root Finding:** `mark_app_ready` was never called anywhere in the production shell (`wavical-shell`), so every self-update and every installer upgrade incremented `consecutiveFailures` in `updater/health.json` on each start and was rolled back to `previous` on the third start.
- **Phase 4 Updater Compatibility:** Verified no conflict. The locked Phase 4/5 updater directory layout (`updater/versions/<v>/`, `current`, `previous`, `health.json`, `pending_update.json`, `rollout-bucket`) and `UpdateHealthState` JSON schema (`activeVersion`, `consecutiveFailures`, `ready`) are completely unchanged.

---

## 1. Initial Failing Test (Reproducing the Bug First)

Before modifying any production code, `crates/wavical-cli/tests/r2_readiness_and_rollback_tests.rs` was created with `test_r2_healthy_upgrade_survives_four_normal_starts` (upgrade `1.0.0 -> 1.0.1` via `apply_installer_handoff`, then launch 4 times normally).

Running `cargo test -p wavical-cli --test r2_readiness_and_rollback_tests` before the fix failed on launch #3 as expected:

```text
thread 'test_r2_healthy_upgrade_survives_four_normal_starts' panicked at
crates\wavical-cli\tests\r2_readiness_and_rollback_tests.rs:176:9:
assertion `left == right` failed: launch #3: healthy upgraded version 1.0.1 must still be running (rolled_back_from=Some("1.0.1"))
  left: "1.0.0"
 right: "1.0.1"
```

---

## 2. Design Decisions & Architecture

### 2.1 Rust-Only Readiness State Machine (`crates/wavical-shell/src/readiness.rs`)
- Named constants:
  - `APP_READY_STABILITY_DELAY_SECS: u64 = 5`
  - `APP_READY_STABILITY_DELAY: Duration = Duration::from_secs(5)`
  - `REMOTE_OFFLINE_PROBE_TIMEOUT: Duration = Duration::from_secs(2)`
- Pure deterministic state machine `AppReadinessTracker` driven exclusively by Rust shell events (the webview page has zero IPC methods or JS signals that can mark a version ready or excuse a launch):
  - **Local apps (`remote_url == None`):** Because `wry 0.57` fires `PageLoadEvent::Finished(url)` on WebView2 `NavigationCompleted` even for HTTP 404 or failed navigations, Rust records the HTTP status of the main document (`/` or `/index.html`) directly inside the `wavical://` custom protocol handler (`AtomicI8`: unseen / 200 OK / non-200). `AppReadinessTracker` requires ALL of:
    1. Main document served with `StatusCode::OK` (`on_local_main_document_status(true)`),
    2. `PageLoadEvent::Finished(url)` on a valid local virtual app origin (`wavical://localhost`, `http://wavical.localhost`, `https://wavical.localhost`),
    3. Zero `RendererProcessFailed` events, and
    4. Process alive for the full `APP_READY_STABILITY_DELAY` (5 seconds).
    Only then does Rust call `updater::mark_app_ready(updater_dir, version)`.
  - **Not ready (counts as a failed launch → rolls back on 3rd start):**
    - Renderer process crash (`UserEvent::RendererProcessFailed`) permanently transitions the tracker to `ReadinessOutcome::Failed` (even if WebView2 reloads the page).
    - Missing `index.html` / HTTP 404 or blank/error page load (`about:blank`, `chrome-error://`, `edge://`, `data:`) marks `page_load_failed = true` and never starts the timer or excuses on close.
    - Unexpected early process exit or `WindowEvent::Destroyed` before 5 seconds leaves the strike recorded by `prepare_launch_state` in `health.json`.

### 2.2 Quick User Close Policy (Requirement 4)
- **Decision:** When the user explicitly closes the window (`WindowEvent::CloseRequested`) **after** the main page has loaded cleanly (`main_page_finished_at.is_some() && !page_load_failed`) with no renderer crash, **before** the 5-second stability window completes:
  - Rust calls `updater::excuse_launch(updater_dir, version)`, which calls `UpdateHealthState::excuse_clean_launch()` (`consecutive_failures = consecutive_failures.saturating_sub(1)` while keeping `ready == false`).
  - **Why:**
    1. Two (or more) quick user closes on a healthy upgraded version **never** advance `consecutiveFailures` to 2 and therefore **never** trigger a false rollback.
    2. Because `ready` remains `false` until a real 5-second run completes, `previous` stays protected on disk and a future real crash/hang can still roll back cleanly.
    3. If the page failed to load (white screen / 404), never finished loading, or the renderer crashed, `CloseRequested` does **not** excuse the launch — so closing a broken/white-screen window still counts as a failed start and rolls back after 2 failures.
    4. Once a version is already `ready == true`, `prepare_launch_state` does not increment `consecutiveFailures`, and `excuse_clean_launch` is a no-op.

### 2.3 Offline `remoteUrl` Apps (Requirement 5)
- On `PageLoadEvent::Finished(url)` for a `remoteUrl` app:
  - If `url` is a browser error/blank page (`chrome-error://`, `edge://`, `about:blank`), the tracker marks `remote_offline = true`.
  - Otherwise, Rust spawns a non-blocking background thread running `probe_remote_origin_reachable(remote_url, REMOTE_OFFLINE_PROBE_TIMEOUT)` (pure safe `std::net::TcpStream::connect_timeout`; sends no credentials or app data) and posts `UserEvent::RemoteProbeResult { url, reachable }`.
  - If unreachable (`reachable == false`), the tracker marks `remote_offline = true` and calls `excuse_launch` (either after 5 seconds alive without crash or when the user closes the window), keeping `ready` unchanged so offline starts never count as failures and never roll back.
  - If reachable (`reachable == true`) and `loaded_url` matches the configured remote origin, the 5-second stability timer runs and calls `mark_app_ready`.
  - A crashing `remoteUrl` version (process crash or renderer crash) is never excused and still rolls back on the 3rd start.

### 2.4 Launcher-to-Shell Updater Context & Validation (Requirement 3)
- `wavical-launcher`:
  - Added `pub updater_dir: PathBuf` to `VerifiedLaunch`.
  - `build_shell_command` passes `--asset-root <versions/v/app>`, `--updater-dir <install/updater>`, and `--installed-version <v>` (followed by `-- <file_args>`).
- `wavical-shell`:
  - `ShellCli` accepts `--updater-dir` and `--installed-version` (with zero `WAVICAL_*` env bindings).
  - `validate_updater_launch_context(current_exe, asset_root, cli_updater_dir, cli_installed_version, manifest_version)` canonicalizes `current_exe`, verifies it sits inside `.../updater/versions/<v>/<shell>.exe` with a `package.json`, validates `<v>` with `validate_safe_version_dir_name`, verifies `asset_root` canonicalizes to `versions/<v>/app`, verifies `--updater-dir` (when provided) canonicalizes to that exact `updater/` directory, and verifies `--installed-version` and `manifest.version` match `<v>`.
  - `load_packaged_window_config_with_launch_context` clears `config.updater_dir = None` whenever validation against `current_exe` fails, so spoofed CLI flags or executables running outside an installed version folder can never write `health.json` anywhere.
  - Canonical `\\?\` drive prefix on Windows is stripped via `normalize_canonical_path` after canonical comparison so `WindowConfig.updater_dir` remains consistent with non-verbatim paths.

### 2.5 Launcher `previous` Cleanup Gate (Requirement 6)
- Added `is_version_marked_ready_state(updater_dir, current_version)` in `crates/wavical-ipc/src/updater_launch.rs`. It returns `true` only when `health.json` exists, parses cleanly, matches `current_version`, and has `ready == true` (or when no `health.json` exists yet for a legacy non-upgraded install with no health tracking). Unreadable/corrupt `health.json` fails closed (`false`).
- Updated `cleanup_after_successful_start` in `crates/wavical-launcher/src/lib.rs`:
  - Still cleans up `<launcher>.exe.old` immediately when a newly self-replaced launcher starts cleanly.
  - Refuses to prune **any** directories under `updater/versions/` (preserving `previous` and older versions) until `is_version_marked_ready_state(&updater_dir, current_version)` is `true`.

### 2.6 Hard Rule 4 Production Shell Isolation
- Added the `test-hooks`-only readiness driver env markers (`WAVICAL_TEST_READINESS_SCENARIO`, `WAVICAL_TEST_READY_DELAY_MS`) to:
  - `FORBIDDEN_DEV_MARKERS` in `crates/wavical-cli/src/package.rs`
  - `TEST_HOOKS_BINARY_MARKERS` in `scripts/verify-package.js`
- Verified via `test_r2_production_shell_guard_rejects_test_hooks_and_accepts_prod` that `ensure_production_shell_binary` rejects `test-hooks` builds and accepts the production `wavical-shell.exe`.

---

## 3. Files Changed

| File | Summary of Changes |
|---|---|
| `crates/wavical-ipc/src/update_manifest.rs` | Added `UpdateHealthState::excuse_clean_launch(&mut self)` (decrements `consecutive_failures` via `saturating_sub(1)` while `!ready`). |
| `crates/wavical-ipc/src/updater_launch.rs` | Added `excuse_launch_state` and `is_version_marked_ready_state`. |
| `crates/wavical-launcher/src/lib.rs` | Added `updater_dir` to `VerifiedLaunch`; passed `--updater-dir` and `--installed-version` in `build_shell_command`; gated `updater/versions/` cleanup in `cleanup_after_successful_start` on `is_version_marked_ready_state`. |
| `crates/wavical-launcher/tests/launcher_tests.rs` | Updated `test_installer_upgrade_handoff_preserves_previous_and_supports_rollback` for Requirement 6 and added `test_cleanup_does_not_delete_previous_until_current_is_marked_ready`. |
| `crates/wavical-shell/src/readiness.rs` *(new)* | Added `APP_READY_STABILITY_DELAY_SECS` (5s), `AppReadinessTracker`, `is_local_main_document_path`, `is_error_page_url`, `is_local_app_url`, `probe_remote_origin_reachable`, `test-hooks` headless scenario driver, and 6 unit tests (including page IPC spoof rejection). |
| `crates/wavical-shell/src/updater.rs` | Added `pub fn excuse_launch(updater_dir, version)`. |
| `crates/wavical-shell/src/window_config.rs` | Added `validate_updater_launch_context`, `load_packaged_window_config_with_launch_context`, `normalize_canonical_path`, and 2 unit tests for valid and spoofed launch contexts. |
| `crates/wavical-shell/src/main.rs` | Added `--updater-dir` and `--installed-version` CLI args; switched to `load_packaged_window_config_with_launch_context`; hooked `#[cfg(feature = "test-hooks")] maybe_run_test_hooks_readiness_scenario`. |
| `crates/wavical-shell/src/lib.rs` | Exported `readiness` module and helpers; added `PageLoadFinished`, `RemoteProbeResult`, and `ReadinessTimerElapsed` `UserEvent` variants; tracked local main-document HTTP status in `wavical://` protocol handler; attached `with_on_page_load_handler`; wired `AppReadinessTracker` to stability timer, `RendererProcessFailed`, and `WindowEvent::CloseRequested`. |
| `crates/wavical-cli/src/package.rs` | Added `WAVICAL_TEST_READINESS_SCENARIO` and `WAVICAL_TEST_READY_DELAY_MS` to `FORBIDDEN_DEV_MARKERS`. |
| `scripts/verify-package.js` | Added `WAVICAL_TEST_READINESS_SCENARIO` and `WAVICAL_TEST_READY_DELAY_MS` to `TEST_HOOKS_BINARY_MARKERS`. |
| `crates/wavical-cli/tests/r2_readiness_and_rollback_tests.rs` *(new)* | Added 8 end-to-end R2 tests (healthy 4-start upgrade, crash & renderer-crash rollback, 404 & blank white-screen rollback, quick close, offline/online/crashing `remoteUrl`, launcher `previous` cleanup gate, spoofed `--updater-dir`/`--installed-version` rejection, Hard Rule 4 production shell guard). |

---

## 4. Real Verification Output

All Rust commands were executed with VS 2022 BuildTools (`vcvars64.bat`, MSVC `14.44.35207`) initialized.

| Command | Result |
|---|---|
| `cargo fmt --all --check` | **PASS** (exit 0) |
| `cargo clippy --workspace -j 2 -- -D warnings` | **PASS** (exit 0) |
| `cargo clippy -p wavical-shell --all-features --lib --bins -j 2 -- -D warnings` | **PASS** (exit 0) |
| `cargo build --workspace -j 2` | **PASS** (exit 0) |
| `node --test scripts/scripts.test.js` | **PASS** — 10 passed, 0 failed across 3 suites |
| `cargo test -p wavical-ipc --lib` | **PASS** — 108 passed, 0 failed |
| `cargo test -p wavical-shell --lib --test r1_window_config_drift_guard_tests` | **PASS** — 36/36 lib + 2/2 drift-guard passed |
| `cargo test -p wavical-cli --test r1_packaged_config_parity_tests` | **PASS** — 3/3 passed |
| `cargo test -p wavical-cli --test r2_readiness_and_rollback_tests` | **PASS** — 8/8 passed |
| `cargo test -p wavical-cli --test package_tests test_launcher_in_update_payload_and_end_to_end_self_update` | **PASS** — 1/1 passed |
| `cargo test -p wavical-launcher --test launcher_tests` | **9/11 PASS** (all R2/cleanup/upgrade/rollback tests passed; 2 failures are sandbox `mklink /J` `Access is denied`) |
| `cargo test --workspace --no-fail-fast -j 2` | **All non-sandbox targets PASS** (sandbox-only failures: loopback HTTP 400 / `EngineUnavailable`, `mklink /J`, HKCU registry `0x80070005`, `hard_link`, `makensis` 623, `New-SelfSignedCertificate`, `cargo deny` read-only `db.lock`, live WebView2 `0x800700AA`, job-object child kill) |
| `cargo test -p wavical-audit --no-fail-fast -j 2 -- --include-ignored` | **141/147 PASS** (`part1_protocol` 12/12, `part2_ipc` 13/13, `part7_redteam` 20/20, `part8_phase3` 21/21; 6 failures are strictly sandbox-only: `part3_shell` 1 live WebView2, `part4_cli` 1 `cargo deny`, `part5_native_core` 1 `hard_link`, `part6_native_rest` 2 HKCU registry, `part9_network_modes` 1 loopback HTTP 400) |

---

## 5. Automated vs. Manual Checks

### Automated in This Environment
- Initial failing reproduction test before the R2 fix (confirmed rollback on launch #3).
- Pure unit tests for `AppReadinessTracker` (local 5s readiness, 404/white-screen, renderer crash, quick close, offline & online `remoteUrl`, page IPC spoof rejection).
- Unit tests for `validate_updater_launch_context` and `load_packaged_window_config_with_launch_context` (valid install layout, spoofed `--updater-dir`, spoofed `--installed-version`, mismatched `asset_root`, mismatched manifest version, executable outside `updater/versions/<v>/`).
- End-to-end launcher + `test-hooks` shell process tests covering all 7 R2 requirements + Hard Rule 4 guard.
- Launcher `cleanup_after_successful_start` tests (both `previous` preservation before `ready: true` and `.exe.old` self-replace cleanup).
- `scripts/verify-package.js` test suite verifying new test-hooks markers are rejected from production packages.

### Manual Checks Required Outside Sandbox (Real Windows Desktop / VM)
1. **Real GUI 5-second readiness on live WebView2:** Install a `1.0.0` app, upgrade to `1.0.1` via installer or self-update, open the window normally and leave it open >5 seconds, verify `updater\health.json` transitions to `"ready": true, "consecutiveFailures": 0`, then launch 3+ more times and verify `1.0.1` remains active.
2. **Real GUI quick-close (<5s) test:** Upgrade to a new version, open it, wait for the UI to render, click the window `X` button within 2 seconds twice in a row; verify `1.0.1` does NOT roll back and `updater\health.json` stays `"ready": false, "consecutiveFailures": 0`, then leave it open >5 seconds and verify `"ready": true`.
3. **Real GUI white-screen / missing `index.html` rollback:** Install a broken `1.0.1` with `index.html` removed (or broken entry), start twice (even closing normally via `X`), and verify the 3rd launch rolls back to `1.0.0`.
4. **Real GUI offline `remoteUrl` test:** Disconnect network on a `remoteUrl` app upgraded to `1.0.1`, start 3 times offline (closing via `X` or staying open >5s), verify it does NOT roll back; reconnect network, start once for >5s, and verify `"ready": true`.
5. **Unsandboxed test verification:** Run `cargo test -p wavical-launcher --test launcher_tests`, `cargo test -p wavical-cli --test package_tests`, `cargo test -p wavical-audit -- --include-ignored` outside the sandbox to confirm the sandbox-blocked tests (`mklink /J`, HKCU registry, loopback HTTP, WebView2 GUI, `makensis`, `New-SelfSignedCertificate`, `cargo deny`) pass.

---

## 6. Uncertainties & Security Assumptions

- **WebView2 `NavigationCompleted` vs. JS runtime white screens:** Rust detects HTTP 404/non-200 on the main document (`/` or `/index.html`), browser error/blank URLs (`about:blank`, `chrome-error://`, `edge://`), and WebView2 renderer process crashes (`RendererProcessFailed`). A page that returns HTTP 200 with valid HTML and loads cleanly, but whose own JavaScript throws an unhandled exception and renders an empty `<div>`, cannot be distinguished from a legitimately minimal page purely from Rust without trusting page-originated signals (which Requirement 2 forbids: "Rust decides this. The page cannot trigger it.").
- **`remoteUrl` offline probe behind corporate HTTP proxies:** `probe_remote_origin_reachable` uses a direct TCP connect to the `remoteUrl` host:port (2s timeout). In environments where direct TCP is blocked and only an OS-configured HTTP proxy can reach the remote host, the probe may classify the host as offline (causing `excuse_launch` instead of `mark_app_ready`, so the app still runs and never rolls back, though `previous` stays preserved until direct reachability succeeds).
- **Security assumptions:**
  - `updater/health.json` is written atomically via temp file + rename inside the validated `updater/` directory; the shell refuses any `--updater-dir` or `--installed-version` that does not match the canonical `.../updater/versions/<v>/` directory containing `current_exe` and `asset_root`.
  - No webview IPC method or JS global can invoke `mark_app_ready` or `excuse_launch`.
  - `#![forbid(unsafe_code)]` is maintained across every crate and test file, and no new crate dependencies were added.
  - Test-hooks readiness env vars (`WAVICAL_TEST_READINESS_SCENARIO`, `WAVICAL_TEST_READY_DELAY_MS`) are compiled strictly under `#[cfg(feature = "test-hooks")]` and blocked from production packages by both `ensure_production_shell_binary` and `scripts/verify-package.js`.
