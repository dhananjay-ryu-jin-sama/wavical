# Wavical Phase 5.5 — R6 Report: Single-Instance Named-Pipe Hang Fix, Startup Failure Separation, and E2E Release Rebuild Enforcement

## 1. Executive Summary

Work Package **R6** eliminates the Windows named-pipe deadlock in `crates/wavical-native/src/single_instance.rs` (which caused `tests/audit/tests/part6_native_rest.rs::test_part6_single_instance_named_pipe_and_args` to hang indefinitely on Windows), adds strict deadlines and nonblocking I/O across both client and server sides of single-instance IPC, adds `SingleInstance::Unresponsive` handling and immediate listener startup in `crates/wavical-shell/src/lib.rs`, separates the three distinct startup failure modes that previously shared `handle_missing_runtime_and_exit`, and hardens `scripts/e2e-phase5-build.ps1` to always rebuild release binaries rather than reusing stale or debug builds.

All changes preserve zero new `unsafe` code (`#![deny(unsafe_code)]` in `wavical-native`, `#![forbid(unsafe_code)]` in `wavical-shell`), zero new crate/npm dependencies, and no weakening or skipping of existing audit tests.

---

## 2. Root Cause Analysis & Reproduction (Step 1)

### 2.1 Library Traps Confirmed in `interprocess 2.4.6` Source

Inspecting `interprocess-2.4.6` in the local Cargo registry confirmed four critical Windows Named Pipe behaviors:

1. **Unbounded `WaitNamedPipeW(..., FOREVER)` via `local_socket::Stream::connect()`:**
   - `os/windows/named_pipe/local_socket/stream.rs` ignores `ConnectOptions::wait_mode(...)` and calls `DuplexPipeStream::<Bytes>::connect_by_path(path)`, which passes `ConnectWaitMode::Unbounded` -> `WaitNamedPipeW(path, WaitTimeout::FOREVER)`.
   - By contrast, `DuplexPipeStream::<pipe_mode::Bytes>::connect_by_path_with_wait_mode(path, ConnectWaitMode::Timeout(dur))` (in `os/windows/named_pipe/stream/impl/ctor.rs`) honours bounded timeouts via `connect_spin_loop` + `WaitNamedPipeW(..., WaitTimeout::from_duration_clamped(remain))`.
2. **I/O timeouts are unsupported on Windows Named Pipes:**
   - `set_recv_timeout` and `set_send_timeout` unconditionally return `io::ErrorKind::Unsupported`. Nonblocking I/O (`PIPE_NOWAIT` via `set_nonblocking(true)` / `ListenerNonblockingMode::Both`) with explicit deadline polling is required.
3. **`PIPE_NOWAIT` zero-byte reads/writes and `downgrade_eof`:**
   - `os/windows/named_pipe/stream/impl/recv_bytes.rs` wraps `read_exsync` in `downgrade_eof`, which maps both `ERROR_NO_DATA` (`232`, no bytes ready yet under `PIPE_NOWAIT`) and `ERROR_BROKEN_PIPE` (`109`) to `Ok(0)`. Similarly, a full nonblocking pipe buffer on write can yield `Ok(0)` or `WouldBlock`.
4. **Limbo (`linger_pool`) and `ConnectNamedPipe` `ERROR_NO_DATA` trap:**
   - Dropping a `PipeStream` whose `needs_flush` flag was marked dirty on write sends the `OwnedHandle` to `interprocess`'s background `linger_pool`, which calls blocking `FlushFileBuffers(h)`. Against an unresponsive server, that pins the client handle open indefinitely.
   - Conversely, if a client closes its handle immediately via `evade_limbo()` before the server has called `ConnectNamedPipe`, Windows returns `ERROR_NO_DATA` to `ConnectNamedPipe`, and `interprocess`'s `block_on_connect_clearing_empty_conns` calls `DisconnectNamedPipe` and discards the unread buffered payload.
   - Combining a **1-byte server ACK (`b'K'`)** (written after parsing the payload, followed by `assume_flushed()` on the server stream) with client-side waiting up to the 3 s total deadline followed by `evade_limbo()` solves both traps cleanly: normal handoffs complete in ~5–10 ms with zero lost messages and zero handles leaked into `linger_pool`.

### 2.2 Watchdog Reproduction of the Hang (Before Fix)

A diagnostic watchdog test (`repro_single_instance_hang_with_watchdog`) instrumented the exact `test_part6_single_instance_named_pipe_and_args` sequence (`Primary` with no listener -> `Secondary` connects & writes -> `server.stop()` -> `drop(server)`) with a 3-second watchdog thread.

**Key Sandbox Observation:** Inside the restricted Windows AppContainer sandbox, `WaitNamedPipeW` returned `ERROR_FILE_NOT_FOUND` (`os error 2`) in ~116 µs even after `CreateFileW` returned `ERROR_PIPE_BUSY`, which masked the hang inside the sandbox. Running the exact compiled test binary outside the AppContainer sandbox immediately reproduced the hang on the exact blocking call:

```text
running 1 test
[repro] entering stage: 1_primary_check_single_instance
[repro] entering stage: 2_secondary_check_single_instance
[repro] entering stage: 3_server_stop_calls_Stream_connect
WATCHDOG FIRED after 3.0201225s! Blocked at stage: 3_server_stop_calls_Stream_connect
```

Confirmed: the blocking call was `Stream::connect(name)` inside `SingleInstanceServer::stop()`, which called `WaitNamedPipeW(..., FOREVER)` while the single pipe instance created by `Primary` had already been consumed by `Secondary` and no listener thread was running to accept it.

---

## 3. Detailed Changes Made

### 3.1 `crates/wavical-native/src/single_instance.rs` (Fixes #2–#6)

- **Exported protocol/deadline constants:**
  - `MAX_SINGLE_INSTANCE_PAYLOAD_BYTES = 1024 * 1024` (1 MiB)
  - `STOP_WAKE_TIMEOUT = 500 ms`
  - `SECONDARY_HANDOFF_TIMEOUT = 3 s`
  - `LISTENER_CLIENT_TIMEOUT = 2 s`
  - `STOP_AND_RELEASE_TIMEOUT = 3 s`
- **Added `SingleInstance::Unresponsive`:** Returned whenever a secondary launch's connect or write exceeds the 3-second deadline.
- **Fixed `SingleInstanceServer::stop(&self)`:**
  - Stores the unspawned `Listener` inside `Mutex<Option<Listener>>` and tracks active listener execution via `listener_running: Arc<AtomicBool>` (cleared deterministically by an RAII `RunningGuard` on thread exit).
  - Sets `stopped = true` and immediately drops any unspawned `Listener` without connecting at all.
  - Only performs a bounded **500 ms** wake connect (`connect_with_deadline`) if `listener_running` is `true`, immediately closing the wake stream via `evade_limbo()`.
- **Fixed `SingleInstanceServer::stop_and_release(&mut self)`:**
  - Calls `self.stop()` and joins `self.listener_thread`.
  - Because the listener uses `ListenerNonblockingMode::Both` and polls `stopped` every 10 ms inside both `accept()` and `read_exact_with_deadline()`, even a stalled client connected to the listener causes the thread to drop both the client stream and `listener` and exit within ~10–20 ms (well under the 3 s limit), with zero detached threads holding pipe handles and the pipe name immediately reusable.
- **Fixed Secondary Launch (`check_single_instance`):**
  - Binds listeners with `ListenerNonblockingMode::Both`.
  - Caps serialized arguments at 1 MiB via `serialize_capped_args` (truncating trailing args cleanly to stay within `<= 1 MiB` valid JSON `Vec<String>` rather than sending oversized frames or bypassing single-instance enforcement).
  - Connects on Windows via `DuplexPipeStream::<pipe_mode::Bytes>::connect_by_path_with_wait_mode(..., ConnectWaitMode::Timeout(remaining))` (with an AppContainer fallback probe using `Timeout(Duration::ZERO)` if `WaitNamedPipeW` returns `NotFound` while `CreateFileW` reports `ERROR_PIPE_BUSY`).
  - Sets `set_nonblocking(true)` and writes the 4-byte LE length + payload via `write_all_with_deadline` handling partial writes, `WouldBlock`, `Interrupted`, and zero-byte `Ok(0)` writes under a single shared 3 s deadline.
  - Waits for the 1-byte listener ACK up to the remaining 3 s deadline, then always calls `close_client_stream` (`evade_limbo()` on Windows).
  - Returns `SingleInstance::Unresponsive` on connect/write timeout.
- **Fixed Listener (`spawn_listener` / `run_listener_loop`):**
  - Polls nonblocking `accept()` checking `stopped` every 10 ms.
  - Checks `stopped` immediately after `accept()` so a wake-up connect exits cleanly.
  - Reads length header + payload with a shared **2 s total deadline** per client (`read_exact_with_deadline`), checking `stopped` on every iteration and handling partial reads, `WouldBlock`, `Interrupted`, and `Ok(0)`.
  - Rejects payloads > 1 MiB, malformed JSON, or timed-out clients, drops the client stream (`assume_flushed()` on Windows), and continues accepting the next client.
  - Sends `HANDOFF_ACK_BYTE` (`b'K'`) after valid delivery and calls `assume_flushed()` before dropping so the server handle never lingers in `linger_pool`.
- **Watchdog Unit Tests Added (each wrapped in an independent watchdog thread):**
  1. `test_single_instance_handoff` — normal handoff delivers exact forwarded args.
  2. `test_primary_without_listener_secondary_stop_and_drop_return` — primary with no listener: secondary returns, then `stop()` and `drop` return immediately (< 500 ms).
  3. `test_multiple_secondaries_against_non_accepting_primary_return_within_deadline` — multiple concurrent secondaries against a non-accepting primary each return `SingleInstance::Unresponsive` within the 3 s deadline.
  4. `test_stalled_and_partial_clients_do_not_block_next_client` — both a silent client (sends nothing) and a partial-message client (length=64, 6 bytes sent) are dropped after ~2 s and the subsequent normal client is served cleanly.
  5. `test_stop_and_release_with_stalled_client_releases_pipe_immediately` — `stop_and_release()` with an actively connected stalled client returns well within 3 s, and the same `app_id` immediately becomes `Primary` again (even before the stalled client drops its handle) and serves subsequent handoffs.
  6. `test_secondary_payload_capped_at_one_mib` — verifies single > 1 MiB arg and multi-arg > 1 MiB payloads are capped to valid JSON `<= 1 MiB`.

### 3.2 `crates/wavical-native/src/crash_recovery.rs`

- Added three dedicated native error dialogs (all safe `rfd::MessageDialog`, zero `unsafe`):
  - `show_window_creation_failed_dialog(app_name, error_detail)`
  - `show_webview_creation_failed_dialog(app_name, error_detail)`
  - `show_unresponsive_instance_dialog(app_name)` — exact required wording: `"<App name> is already running but not responding. Close it in Task Manager and try again."`

### 3.3 `crates/wavical-shell/src/lib.rs` (Fixes #6, #7, and ALSO B)

- **Distinct Startup Failure Exit Codes & Messages (ALSO B + Fix #6):**
  - Defined public constants and structured `StartupFailure` enum:
    - `EXIT_CODE_WEBVIEW2_MISSING = 1` (`handle_missing_runtime_and_exit`)
    - `EXIT_CODE_WINDOW_CREATION_FAILED = 2` (`handle_window_creation_failed_and_exit`)
    - `EXIT_CODE_WEBVIEW_CREATION_FAILED = 3` (`handle_webview_creation_failed_and_exit`)
    - `EXIT_CODE_SINGLE_INSTANCE_UNRESPONSIVE = 4` (`handle_unresponsive_instance_and_exit`)
  - Every failure logs the real underlying error via `tracing::error!`, prints its own distinct stderr message, shows its own distinct native dialog unless suppressed (`cfg!(test)` or `WAVICAL_HEADLESS_TEST` set via `should_suppress_error_dialogs_with`), and exits with its own non-zero code.
  - Replaced the misrouted `handle_missing_runtime_and_exit` calls at window creation (`create_window_with_size`) and WebView creation (`WebViewBuilder::build`) with their respective handlers, and ensured any acquired `single_instance_server` calls `stop_and_release()` before `process::exit(...)`.
  - Added handling for `Ok(SingleInstance::Unresponsive)`: never starts a second copy, logs the timeout, prints/shows `"<App name> is already running but not responding. Close it in Task Manager and try again."` (no dialog when `WAVICAL_HEADLESS_TEST` is set), and exits with code `4`.
- **Earlier Listener Startup in `wavical-shell` (Fix #7):**
  - Previously, `spawn_listener` waited until after `EventLoopBuilder::with_user_event().build()` and `event_loop.create_proxy()` because the callback needed `EventLoopProxy<UserEvent>`.
  - Now, `wavical-shell` starts `server.spawn_listener(...)` **immediately** inside the `Ok(SingleInstance::Primary(mut server))` branch using an `Arc<Mutex<DeferredFocusProxy>>` (holding `proxy: Option<EventLoopProxy<UserEvent>>` and `pending_focus: bool`).
  - Any secondary launch arriving during `EventLoop` initialization is accepted immediately rather than sitting on an unaccepted pipe, and sets `pending_focus = true`, which is flushed as `UserEvent::FocusWindow` the instant `event_loop.create_proxy()` completes. This avoids initializing Win32 GUI/COM state on secondary launches (which exit with code 0) while eliminating the unaccepted-pipe window on primary launches.
- **Cleanups & Unit Tests:**
  - Fixed a Rust 1.101 `clippy::unnecessary_cast` (`window.hwnd() as isize` -> `window.hwnd()`) on line 2202 so `cargo clippy --workspace -- -D warnings` passes cleanly.
  - Added `test_r6_startup_failures_have_distinct_exit_codes_and_messages` verifying all 4 exit codes are non-zero and distinct, real error text is preserved, the unresponsive message matches verbatim, and dialog suppression works in test builds and under `WAVICAL_HEADLESS_TEST`.

### 3.4 `tests/audit/tests/part6_native_rest.rs`

- Preserved `test_part6_single_instance_named_pipe_and_args` with all original assertions intact (not weakened, skipped, or ignored) and wrapped it in a 10-second watchdog thread so any future hang fails loudly instead of stalling the test suite.

### 3.5 `scripts/e2e-phase5-build.ps1` and `scripts/scripts.test.js` (ALSO A)

- Replaced `Resolve-Binary` (which picked prebuilt `target\release` or fell back to `target\debug` without rebuilding) with `Resolve-ReleaseBinary`:
  - Unless explicit `-WavicalBin`, `-LauncherBin`, or `-ProdShellBin` paths are passed, always rebuilds `wavical.exe` (`wavical-cli`), `wavical-launcher.exe` (`wavical-launcher`), and production `wavical-shell.exe` (`wavical-shell`) in separate `cargo build --release --locked -p <pkg> --bin <bin>` invocations.
  - Resolves ONLY `target\release\<bin>.exe` and never falls back to `target\debug`.
- Added assertions in `scripts/scripts.test.js` verifying the release rebuild invocations and absence of any `target\debug` fallback, plus Windows PowerShell 5.1 AST parsing.

---

## 4. Verification Results (Real Command Output)

### 4.1 Formatting & Clippy

- `cargo fmt --all --check` -> **PASS** (exit code 0)
- `cargo clippy --workspace -j 2 -- -D warnings` -> **PASS** (exit code 0)
- `cargo clippy -p wavical-native --all-targets -j 2 -- -D warnings` -> **PASS** (exit code 0)
- `cargo clippy -p wavical-audit --test part6_native_rest -j 2 -- -D warnings` -> **PASS** (exit code 0)

### 4.2 `wavical-native` Unit Tests (Inside Sandbox & Real Windows Named Pipes)

- Inside sandbox (`cargo test -p wavical-native`): **46 passed; 0 failed** (`finished in 6.00s`).
- Outside AppContainer sandbox (real Windows `WaitNamedPipeW`, compiled binary `wavical_native-*.exe single_instance::tests::`):
  ```text
  running 6 tests
  test single_instance::tests::test_single_instance_handoff ... ok
  test single_instance::tests::test_stop_and_release_with_stalled_client_releases_pipe_immediately ... ok
  test single_instance::tests::test_secondary_payload_capped_at_one_mib ... ok
  test single_instance::tests::test_primary_without_listener_secondary_stop_and_drop_return ... ok
  test single_instance::tests::test_stalled_and_partial_clients_do_not_block_next_client ... ok
  test single_instance::tests::test_multiple_secondaries_against_non_accepting_primary_return_within_deadline ... ok

  test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 40 filtered out; finished in 6.01s
  ```

### 4.3 `test_part6_single_instance_named_pipe_and_args` — 10 Consecutive Runs (Real Windows Named Pipes)

Executed the compiled `part6_native_rest` audit binary 10 times in a row outside the AppContainer sandbox:

```text
=== Run 1/10 ===
test test_part6_single_instance_named_pipe_and_args ... ok  (finished in 3.00s)
=== Run 2/10 ===
test test_part6_single_instance_named_pipe_and_args ... ok  (finished in 3.00s)
=== Run 3/10 ===
test test_part6_single_instance_named_pipe_and_args ... ok  (finished in 3.00s)
=== Run 4/10 ===
test test_part6_single_instance_named_pipe_and_args ... ok  (finished in 3.00s)
=== Run 5/10 ===
test test_part6_single_instance_named_pipe_and_args ... ok  (finished in 3.00s)
=== Run 6/10 ===
test test_part6_single_instance_named_pipe_and_args ... ok  (finished in 3.00s)
=== Run 7/10 ===
test test_part6_single_instance_named_pipe_and_args ... ok  (finished in 3.00s)
=== Run 8/10 ===
test test_part6_single_instance_named_pipe_and_args ... ok  (finished in 3.00s)
=== Run 9/10 ===
test test_part6_single_instance_named_pipe_and_args ... ok  (finished in 3.00s)
=== Run 10/10 ===
test test_part6_single_instance_named_pipe_and_args ... ok  (finished in 3.00s)
```

### 4.4 `wavical-shell` & E2E Build Script Tests

- `cargo test -p wavical-shell --lib test_r6_startup_failures` -> **1 passed; 0 failed**.
- `node --test --test-name-pattern "e2e-phase5" scripts/scripts.test.js` -> **PASS** (Windows PowerShell 5.1 AST check + ALSO A assertions + live PS 5.1 diagnostics/HTTP server check).

---

## 5. Manual Checks & Security Assumptions

### Manual / Non-Automated Checks
1. **Live GUI native dialogs:** Automated tests suppress `rfd::MessageDialog` via `cfg!(test)` / `WAVICAL_HEADLESS_TEST`. Manually verify on desktop Windows (without `WAVICAL_HEADLESS_TEST`) that:
   - Launching a second instance while the primary is frozen displays `"<App name> is already running but not responding. Close it in Task Manager and try again."` and exits with code `4` without spawning a second window.
   - Simulating missing WebView2 (`WAVICAL_SIMULATE_NO_WEBVIEW2=1` in debug build) shows the WebView2 missing dialog and exits with code `1`.
   - Triggering window/WebView creation failure shows their respective non-WebView2-missing dialogs and exits with code `2` / `3`, with the real error recorded in `shell.log`.
2. **Full `scripts/e2e-phase5-build.ps1` end-to-end bundle run:** Not re-run here because `makensis.exe` is blocked inside the sandbox (`os error 623`) and release builds take several minutes; run on your dev PC without `-WavicalBin`/`-LauncherBin`/`-ProdShellBin` to verify all three release binaries rebuild automatically.

### Security Assumptions
- Forwarded single-instance arguments remain strictly bounded to `<= 1 MiB` on both sender and receiver, preventing memory exhaustion from malicious local peers.
- A stalled or slow local client connecting to the named pipe can occupy the listener for at most 2 seconds before being dropped, preventing permanent single-instance DoS or updater restart hangs.
- When the primary instance is unresponsive, secondary launches fail closed (exit code `4`) rather than spawning a second concurrent instance that could corrupt shared WebView2 profile data or pending update state.
- No `unsafe` code was added anywhere in R6; all Windows named-pipe timeout and nonblocking operations use safe APIs provided by `interprocess 2.4.6`.
