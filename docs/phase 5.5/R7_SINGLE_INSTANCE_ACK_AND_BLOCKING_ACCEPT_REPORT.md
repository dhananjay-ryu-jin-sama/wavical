# Wavical Phase 5.5 — R7 Report: Three-State Handoff ACK Detection, Blocking Accept, Audit Test Upgrade, and Repo Hygiene

## 1. Executive Summary

Work Package **R7** refines the R6 single-instance named-pipe implementation in `crates/wavical-native/src/single_instance.rs` and `tests/audit/tests/part6_native_rest.rs`, and cleans tracked build/log outputs out of the git index:

1. **Three-state handoff ACK handling (`HandoffAckOutcome`)** in `check_single_instance()` — cleanly distinguishing **ACK received** (`Secondary`), **primary closed pipe without ACK** (`Secondary` with log line for backward compatibility with older Wavical versions), and **deadline expired with no ACK** (`Unresponsive`) using 100% safe Rust (zero `unsafe`, zero new dependencies).
2. **Audit & unit test upgrades** — `test_part6_single_instance_named_pipe_and_args` now starts a real listener and asserts both `SingleInstance::Secondary` and exact argument delivery; a new audit test (`test_part6_single_instance_primary_without_listener_returns_unresponsive`) and updated unit tests assert that the **first** secondary against a primary with no listener returns `SingleInstance::Unresponsive` within the deadline.
3. **Zero-polling blocking `accept()` (`ListenerNonblockingMode::Stream`)** — eliminated the 10 ms idle accept polling loop while keeping accepted client streams nonblocking, with an upgraded wake-consumption protocol in `stop()` / `stop_and_release()` verified across 50 consecutive idle stop-and-release cycles and concurrent stalled + queued clients.
4. **Repository hygiene** — added `/out/`, `/test-workspace.txt`, `/test-audit.txt`, and `/e2e-build.txt` to `.gitignore` and ran `git rm -r --cached` on them while keeping all files intact on disk and preserving git history.

---

## 2. Deep Technical Findings

### 2.1 Telling "Closed Pipe" Apart from "No Data Yet" on Windows Without `unsafe`

In `interprocess 2.4.6` on Windows, `PipeStream::read()` wraps `ReadFileEx` in `interprocess::os::windows::downgrade_eof`, which converts **both**:
- `ERROR_NO_DATA` (`232`) when a nonblocking (`PIPE_NOWAIT`) pipe currently has no unread bytes available, and
- `ERROR_BROKEN_PIPE` (`109`) / `ERROR_PIPE_NOT_CONNECTED` (`233`) when the server has closed its handle

into `Ok(0)`. Therefore `read()` alone cannot distinguish a frozen primary (pipe still open, no data yet) from an older Wavical primary that read the arguments and closed the pipe without sending an ACK byte.

However, `PipeStream::write()` calls `c_wrappers::write_exsync` **without** `downgrade_eof`. Empirical probing outside the AppContainer sandbox against real Windows `npfs.sys` confirmed exact, deterministic separation using a zero-byte write (`stream.write(&[])`):

```text
[probe State_D_no_listener_server_open]        read=Ok(0) (byte=0)  | write(&[])=Ok(0)
[probe State_A_accepted_server_open]           read=Ok(0) (byte=0)  | write(&[])=Ok(0)
[probe State_B_older_primary_closed_no_ack]    read=Ok(0) (byte=0)  | write(&[])=Err(Os { code: 232, kind: BrokenPipe, message: "The pipe is being closed." })
[probe State_C_current_primary_ack_then_closed] read=Ok(1) (byte=75) | write(&[])=Err(Os { code: 232, kind: BrokenPipe, message: "The pipe is being closed." })
```

Using this safe probe inside `wait_for_handoff_ack()`:
- **`stream.read(&mut ack)` returns `Ok(1..)` with `b'K'` (75):** returns `HandoffAckOutcome::Acked` → `SingleInstance::Secondary`.
- **`stream.read(&mut ack)` returns `Ok(0)`:** probes `stream.write(&[])`:
  - `Ok(_)` → server handle is still open ("no data yet"); sleep briefly and retry until the 3-second total deadline → `HandoffAckOutcome::TimedOut` → `SingleInstance::Unresponsive`.
  - `Err(err)` where `is_pipe_closed_error(&err)` (`BrokenPipe`, `ConnectionReset`, or Windows OS errors `109` / `232` / `233`) → performs one final `stream.read(&mut ack)` check to guard against a server writing `b'K'` and closing between `read()` and `write(&[])`; if no ACK byte is buffered, returns `HandoffAckOutcome::ClosedWithoutAck` → logs an informational message and returns `SingleInstance::Secondary`.
- On non-Windows (`#[cfg(not(windows))]`), nonblocking Unix domain sockets return `Err(WouldBlock)` for "no data yet" and `Ok(0)` exclusively for peer EOF, mapping cleanly to the same three outcomes.
- After `wait_for_handoff_ack()` finishes, `close_client_stream(stream)` calls `stream.evade_limbo()` on Windows, clearing `needs_flush` so the 0-byte probe write never sends the handle to `interprocess::linger_pool`.

### 2.2 Blocking `accept()` (`ListenerNonblockingMode::Stream`) and Eliminating the `ERROR_NO_DATA` Wake Race

Switching from `ListenerNonblockingMode::Both` to `ListenerNonblockingMode::Stream` makes `listener.accept()` block in Windows `ConnectNamedPipe` (0% idle CPU) while automatically setting `set_nonblocking(true)` on every accepted client stream.

A subtle race in `interprocess 2.4.6` (`os/windows/named_pipe/listener.rs::block_on_connect_clearing_empty_conns`) had to be solved explicitly:
- If `stop()` connects to the pipe and immediately closes its wake handle **before** the listener thread enters `ConnectNamedPipe` (possible right after `spawn_listener()` starts), `ConnectNamedPipe` sees `ERROR_NO_DATA`, and `interprocess` calls `DisconnectNamedPipe` and loops back into blocking `ConnectNamedPipe` indefinitely.
- **Fix:** `stop()` calls `wake_running_listener_until(now + 500 ms)` which holds each wake stream open via `wait_for_wake_consumed()` until either `listener_running` becomes `false` or `stream.write(&[])` observes `is_pipe_closed_error` (confirming the listener accepted and dropped the wake stream). `stop_and_release()` also continues nudging up to the 3-second budget if severe thread-scheduling lag delayed listener startup past 500 ms before joining `listener_thread`.
- Verified across **50 consecutive idle `spawn_listener` → `stop_and_release()` cycles** reusing the same `app_id` (alternating 0 ms immediate stop and 5 ms idle stop) plus a concurrent **stalled client + queued client** `stop_and_release()` test.

---

## 3. Files Changed

- `crates/wavical-native/src/single_instance.rs`
  - Added `HandoffAckOutcome` (`Acked`, `ClosedWithoutAck`, `TimedOut`) and `is_pipe_closed_error()`.
  - Updated `wait_for_handoff_ack()` and `check_single_instance()` to handle all three outcomes (logging `ClosedWithoutAck`, returning `Unresponsive` on `TimedOut`).
  - Switched listener creation to `ListenerNonblockingMode::Stream` (blocking `accept()`, nonblocking accepted streams).
  - Updated `stop()` and `stop_and_release()` with `wake_running_listener_until()` and `wait_for_wake_consumed()` so blocking `accept()` wakes deterministically with zero `ERROR_NO_DATA` drop races.
  - Updated and expanded watchdog unit tests (9 single-instance tests total, 49 `wavical-native` unit tests total):
    - `test_single_instance_handoff`
    - `test_primary_without_listener_first_secondary_returns_unresponsive_and_stop_returns`
    - `test_multiple_secondaries_against_non_accepting_primary_return_within_deadline`
    - `test_older_primary_closing_without_ack_returns_secondary`
    - `test_frozen_primary_holding_pipe_open_without_ack_returns_unresponsive`
    - `test_stalled_and_partial_clients_do_not_block_next_client`
    - `test_stop_and_release_with_stalled_client_releases_pipe_immediately` (with both stalled and queued clients)
    - `test_stop_and_release_idle_listener_50_times`
    - `test_secondary_payload_capped_at_one_mib`
- `tests/audit/tests/part6_native_rest.rs`
  - Updated `test_part6_single_instance_named_pipe_and_args` to start a listener, keep `assert!(matches!(secondary, SingleInstance::Secondary))`, assert exact argument delivery (`assert_eq!(delivered, args2)`), and release cleanly under a 10 s watchdog.
  - Added `test_part6_single_instance_primary_without_listener_returns_unresponsive` (10 s watchdog) verifying that the **first** secondary against a primary with no listener returns `SingleInstance::Unresponsive` within the deadline and `stop()`/`drop` return immediately.
- `.gitignore`
  - Added `/out/`, `/test-workspace.txt`, `/test-audit.txt`, and `/e2e-build.txt`.
  - Ran `git rm -r --cached` on all four paths (32 cached entries removed from index; all files preserved on disk; git history untouched).

---

## 4. Real Verification Output (All Cargo Builds/Tests Run with `-j 2`; Pipe Tests Run Outside Sandbox)

- **`cargo fmt --all --check`:** exited with code `0`.
- **`cargo clippy --workspace -j 2 -- -D warnings`:** exited with code `0`.
- **`cargo clippy -p wavical-native --all-targets -j 2 -- -D warnings`:** exited with code `0`.
- **`cargo clippy -p wavical-audit --test part6_native_rest -j 2 -- -D warnings`:** exited with code `0`.
- **All `wavical-native` tests (outside sandbox, real Windows pipes):**
  ```text
  running 49 tests
  ...
  test single_instance::tests::test_older_primary_closing_without_ack_returns_secondary ... ok
  test single_instance::tests::test_single_instance_handoff ... ok
  test single_instance::tests::test_stop_and_release_with_stalled_client_releases_pipe_immediately ... ok
  test single_instance::tests::test_stop_and_release_idle_listener_50_times ... ok
  test single_instance::tests::test_secondary_payload_capped_at_one_mib ... ok
  test single_instance::tests::test_primary_without_listener_first_secondary_returns_unresponsive_and_stop_returns ... ok
  test single_instance::tests::test_frozen_primary_holding_pipe_open_without_ack_returns_unresponsive ... ok
  test single_instance::tests::test_multiple_secondaries_against_non_accepting_primary_return_within_deadline ... ok
  test single_instance::tests::test_stalled_and_partial_clients_do_not_block_next_client ... ok

  test result: ok. 49 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.01s
  ```
- **`part6_native_rest` single-instance audit tests + 10 consecutive runs (outside sandbox, real Windows pipes):**
  ```text
  running 2 tests
  test test_part6_single_instance_named_pipe_and_args ... ok
  test test_part6_single_instance_primary_without_listener_returns_unresponsive ... ok
  test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 19 filtered out; finished in 3.00s

  === Run 1/10 ===  test test_part6_single_instance_named_pipe_and_args ... ok (0.01s)
  === Run 2/10 ===  test test_part6_single_instance_named_pipe_and_args ... ok (0.01s)
  === Run 3/10 ===  test test_part6_single_instance_named_pipe_and_args ... ok (0.01s)
  === Run 4/10 ===  test test_part6_single_instance_named_pipe_and_args ... ok (0.01s)
  === Run 5/10 ===  test test_part6_single_instance_named_pipe_and_args ... ok (0.01s)
  === Run 6/10 ===  test test_part6_single_instance_named_pipe_and_args ... ok (0.01s)
  === Run 7/10 ===  test test_part6_single_instance_named_pipe_and_args ... ok (0.01s)
  === Run 8/10 ===  test test_part6_single_instance_named_pipe_and_args ... ok (0.01s)
  === Run 9/10 ===  test test_part6_single_instance_named_pipe_and_args ... ok (0.01s)
  === Run 10/10 === test test_part6_single_instance_named_pipe_and_args ... ok (0.01s)
  ```
- **`.gitignore` + `git rm -r --cached`:**
  - All 32 cached entries under `out/`, `test-workspace.txt`, `test-audit.txt`, and `e2e-build.txt` removed from the git index.
  - Verified on disk: `out`, `test-workspace.txt`, `test-audit.txt`, `e2e-build.txt` all report `exists_on_disk=True` and match `.gitignore:46-49`.

---

## 5. Manual Checks & Security Assumptions

- **Manual checks:** Launch a real packaged/installed Wavical app (without `WAVICAL_HEADLESS_TEST`), suspend/freeze the primary process, and verify that the **very first** secondary launch shows `"<App name> is already running but not responding. Close it in Task Manager and try again."` and exits with code `4` after ~3 seconds (no second window opens). Also verify cross-version handoff if testing against an older pre-R6 Wavical binary (logs the closed-without-ACK message and exits with code `0`).
- **Security assumptions:**
  - Zero `unsafe` code added; closed-pipe detection relies solely on safe `PipeStream::write(&[])` (`WriteFileEx(..., 0)` without `downgrade_eof`).
  - A frozen or non-accepting primary now triggers fail-closed `SingleInstance::Unresponsive` on the **very first** secondary launch instead of silently succeeding into the kernel pipe buffer.
  - Blocking `accept()` eliminates idle polling overhead while preserving the 2 s per-client read bound, 500 ms `stop()` wake bound, and < 3 s `stop_and_release()` guarantee with immediate pipe-name release.
