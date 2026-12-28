# Wavical Phase 5.5 — R5: Static C Runtime, PE Import Verification & Split Clean-PC E2E Report

- **Date:** 2026-12-28
- **Baseline Commit:** `2c3431e`
- **Scope:** Phase 5.5 — R5 only (static MSVC C runtime via `.cargo/config.toml`, `RUSTFLAGS` guard in `prepack.js`, PE import-table enforcement in `verify-package.js` and `wavical package`, `wavical@1.2.2` regression tests, split `e2e-phase5-build.ps1` / `e2e-phase5-vm.ps1` with pure PowerShell 5.1 HTTP update server, real-window production installer verification, and target-machine diagnostics banner)
- **Phase 4 Updater Compatibility:** Verified unchanged. The locked Phase 4/5 installed layout (`updater/versions/<v>/`, `current`, `previous`, `health.json`, `pending_update.json`, `rollout-bucket`) and `prepare_launch` / `apply_pending_update` behaviour were not modified.
- **Hard Rules Verified:**
  - `#![forbid(unsafe_code)]` enforced everywhere, including the new pure-Rust PE import-table parser (`crates/wavical-cli/src/pe_imports.rs`).
  - Zero new crate or npm dependencies added (`Cargo.toml` and `Cargo.lock` untouched).
  - Production `wavical-shell.exe` isolation preserved: `scripts/e2e-phase5-build.ps1` always rebuilds `test-hooks` into isolated `target\e2e-test-hooks-shell\` and verifies production `wavical-shell.exe` SHA-256 invariance before and after.
  - Zero credentials committed, logged, or placed in bundle outputs: throwaway Ed25519 private keys are created in `$env:TEMP` outside the repo and deleted in `finally {}`; only public keys (`release.pub`, `wrong.pub`) are copied into the bundle.
  - No publishing, tagging, pushing, or signing with real credentials performed.

---

## 1. Summary of Changes by Requirement

### Requirement 1 — Static MSVC C Runtime (`.cargo/config.toml` & `RUSTFLAGS` Guard in `prepack.js`)
- **Added [`.cargo/config.toml`](../../.cargo/config.toml):**
  ```toml
  [target.x86_64-pc-windows-msvc]
  rustflags = ["-C", "target-feature=+crt-static"]
  ```
  This deliberate project setting replaces the earlier "no crt-static" rule so all dev, CI, and release `x86_64-pc-windows-msvc` builds statically link the MSVC C runtime (`libcmt.lib` / `libvcruntime.lib` / `libucrt.lib`) and never depend on `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`, `MSVCP*.dll`, or `api-ms-win-crt-*.dll` on clean Windows machines without the Visual C++ Redistributable.
- **Confirmed Full Workspace Linking:** Built the entire workspace (`cargo build --workspace -j 2` under VS 2022 BuildTools `vcvars64.bat`, MSVC toolchain), including `aws-lc-sys v0.46.0`, `libsqlite3-sys v0.39.1` (`rusqlite` bundled), `wry v0.57.0`, `tao v0.37.3`, `wavical-cli`, `wavical-shell`, `wavical-launcher`, `wavical-ai`, `wavical-audit`, and `wavical-supply-chain-bench` — **exit code 0**, zero linker errors.
- **Verified Zero Dynamic CRT Imports on Freshly Built Binaries:**
  - `target/debug/wavical.exe`: 13 OS DLLs only (`advapi32.dll`, `kernel32.dll`, `oleaut32.dll`, `api-ms-win-core-synch-l1-2-0.dll`, `psapi.dll`, `user32.dll`, `shell32.dll`, `ntdll.dll`, `pdh.dll`, `powrprof.dll`, `bcryptprimitives.dll`, `ws2_32.dll`, `crypt32.dll`)
  - `target/debug/wca.exe`: 13 OS DLLs only
  - `target/debug/wavical-shell.exe`: 17 OS DLLs only
  - `target/debug/wavical-launcher.exe`: 6 OS DLLs only
  - `target/e2e-test-hooks-shell/debug/wavical-shell.exe`: 17 OS DLLs only
- **Updated [`scripts/prepack.js`](../../scripts/prepack.js):**
  - Added `FORBIDDEN_RUSTFLAGS_ENV_VARS` (`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS`) and `assertNoRustflagsOverride(env)`.
  - `prepack()` refuses immediately if any of these variables is present in the environment (even if set to an empty string `""`), because Cargo ignores `[target.<triple>].rustflags` in `.cargo/config.toml` whenever `RUSTFLAGS` is set.
  - Added automated tests in [`scripts/scripts.test.js`](../../scripts/scripts.test.js) and verified CLI refusal (`$env:RUSTFLAGS = ""; node scripts/prepack.js` -> exit `1`).

---

### Requirement 2 — PE Import Table Enforcement (`verify-package.js`, `wavical package`, and `wavical@1.2.2` Tests)
- **Added pure-Rust PE32 / PE32+ import parser [`crates/wavical-cli/src/pe_imports.rs`](../../crates/wavical-cli/src/pe_imports.rs):**
  - `#![forbid(unsafe_code)]`, zero new dependencies, zero panicking indexing / `unwrap` on binary bytes (strict bounds checks and `checked_*` / `saturating_*` arithmetic).
  - Parses both the standard Import Directory Table (`IMAGE_DIRECTORY_ENTRY_IMPORT`, data directory index `1`) and Delay-Load Import Directory Table (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`, data directory index `13`, supporting both RVA and VA descriptors).
  - Rejects any executable importing DLLs matching `vcruntime*`, `msvcp*`, or `api-ms-win-crt-*` (case-insensitive).
  - Includes unit tests covering clean PE32+, all forbidden prefixes (`VCRUNTIME140.dll`, `vcruntime140_1.dll`, `MSVCP140.dll`, `msvcp140_atomic_wait.dll`, `api-ms-win-crt-runtime-l1-1-0.dll`, `API-MS-WIN-CRT-HEAP-L1-1-0.dll`), delay-loaded `VCRUNTIME140.dll`, and truncated/malformed PE inputs.
- **Wired into [`crates/wavical-cli/src/package.rs`](../../crates/wavical-cli/src/package.rs) (and exported from [`crates/wavical-cli/src/lib.rs`](../../crates/wavical-cli/src/lib.rs)):**
  - `ensure_production_shell_binary` now runs `pe_imports::ensure_no_dynamic_crt_imports`.
  - `run_package_with_options` checks `launcher_bin` before staging, recursively checks **every `.exe`** in `out/staging` (`ensure_dir_has_no_dynamic_crt_exes` — covering `<AppName>.exe`, `<appId>-shell.exe`, bundled launcher, any `.exe` in `dist/` or `runtime/`), and checks the compiled NSIS `setup.exe` when produced.
- **Updated [`scripts/verify-package.js`](../../scripts/verify-package.js):**
  - Added pure-Node PE32 / PE32+ import parser (`readPeImports`, `isForbiddenCrtDll`, `checkNoDynamicCrtImports`, `collectShippedExecutables`) checking both standard and delay-load import directories.
  - `verifyPackageDir` inspects `wavical.exe`, `wavical-shell.exe`, `wavical-shell-dev.exe`, `wavical-launcher.exe`, and **any other `.exe`** found in `bin/` or `package.json` `files`, failing immediately if any imports `vcruntime*`, `msvcp*`, or `api-ms-win-crt-*`.
- **Added Tests Failing on Published `wavical@1.2.2` Binaries:**
  - Rust integration tests in [`crates/wavical-cli/tests/package_tests.rs`](../../crates/wavical-cli/tests/package_tests.rs):
    - `test_package_rejects_dynamic_crt_shell_launcher_and_extra_exe`: proves `wavical package` rejects dynamic-CRT shells, launchers, and extra `dist/*.exe` files for `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`, `MSVCP140.dll`, and `api-ms-win-crt-runtime-l1-1-0.dll`.
    - `test_package_rejects_published_wavical_1_2_2_binaries`: resolves the audited published `wavical@1.2.2` tarball (SHA-256 `2b2ed6d0b8ba32343453cb3bb68cd72bce0f09169b15bfce1bccd82b7c7280c3`), verifies all three binary SHA-256 hashes against `docs/audits/A10_release_1.2.2.md`, asserts `ensure_no_dynamic_crt_imports` rejects `bin/wavical.exe`, `bin/wavical-shell.exe`, and `bin/wavical-shell-dev.exe`, and asserts `wavical package` refuses `wavical@1.2.2`'s `bin/wavical-shell.exe`.
  - Node tests in [`scripts/scripts.test.js`](../../scripts/scripts.test.js):
    - Tests `verifyPackageDir` rejection when any of CLI, production shell, dev shell, launcher, or an extra `bin/extra-tool.exe` imports dynamic CRT DLLs.
    - Tests `checkNoDynamicCrtImports` and `verifyPackageDir` failing on the real published `wavical@1.2.2` binaries (`wavical.exe`, `wavical-shell.exe`, `wavical-shell-dev.exe`).

---

### Requirement 3, 4 & 5 — Split `e2e-phase5-build.ps1` / `e2e-phase5-vm.ps1`, Pure PowerShell 5.1 Update Server, Real-Window Checks & Machine Diagnostics
- **Created [`scripts/e2e-phase5-build.ps1`](../../scripts/e2e-phase5-build.ps1) (runs on dev PC):**
  - Refuses if `RUSTFLAGS` (or cargo rustflags overrides) is set.
  - **Always rebuilds** the isolated `test-hooks` shell (`target\e2e-test-hooks-shell\debug\wavical-shell.exe`) by deleting any pre-existing binary before `cargo build -p wavical-shell --bin wavical-shell --features test-hooks --target-dir target\e2e-test-hooks-shell`, verifying the rebuilt file timestamp, and confirming shipped production `wavical-shell.exe` SHA-256 did not change.
  - Verifies static-CRT PE imports on `wavical.exe`, `wavical-launcher.exe`, production `wavical-shell.exe`, and the rebuilt `test-hooks` shell via `scripts/verify-package.js`.
  - Creates one self-contained bundle folder (default `out\e2e-phase5-bundle\`) containing:
    - `e2e-phase5-vm.ps1` (ready to run directly from the copied folder)
    - `bins\` (`wavical-launcher.exe`, `wavical-launcher-v2.exe`, `wavical-shell-test-hooks.exe`)
    - `initial\` (`e2e-1.0.0\`, `portable-1.0.0\`)
    - `updates\` (6 pre-signed immutable scenarios pointing to fixed `http://127.0.0.1:<Port>/<scenario>/...`: `1.0.1`, `1.0.2-tampered`, `1.0.2-wrong-key`, `1.0.3-crash`, `1.0.4-launcher-v2`, `portable-1.0.1`)
    - `keys\` (`release.pub`, `wrong.pub`; private keys live only in `$env:TEMP` during build and are deleted in `finally {}`)
    - `installers\` (`wp6-e2e-app-1.0.0-setup[-UNSIGNED].exe`, `wp6-e2e-app-1.0.5-setup[-UNSIGNED].exe`)
    - `bundle-meta.json` and `SHA256SUMS.txt` (SHA-256 of every file in the bundle).
- **Rewrote [`scripts/e2e-phase5-vm.ps1`](../../scripts/e2e-phase5-vm.ps1) (runs on clean Windows PC with ONLY Windows PowerShell 5.1):**
  - Zero dependencies on Rust, Node, NSIS, or Visual Studio (verified by AST parse under real Windows PowerShell 5.1 and static forbidden-command scan in `scripts/scripts.test.js`).
  - **Requirement 5 — Startup Diagnostics Banner (`Write-MachineDiagnostics`):** prints PowerShell version, Windows version (`ProductName`, Windows 11 build hint, `DisplayVersion`/`ReleaseId`, `CurrentBuild.UBR`, CLR OSVersion), WebView2 Runtime version (checking HKLM WOW6432Node, HKLM Native, HKCU), and whether `VCRUNTIME140.dll` (and `VCRUNTIME140_1.dll`) exists in `System32`.
  - **Requirement 3 — Pure PowerShell 5.1 Fixed-Port Update Server (`Start-PowerShellUpdateServer`):** uses `System.Net.Sockets.TcpListener` on `127.0.0.1:<Port>` (no admin rights or URLACL required) bound synchronously on the main thread so a port conflict fails immediately with a clear error message naming the port, then serves `updates\` read-only from a background PowerShell Runspace (`GET`/`HEAD`, `Connection: close`, path-containment check). Uses `.NET WebClient` (with `$ProgressPreference = "SilentlyContinue"`) for the startup HTTP probe to avoid Windows PowerShell 5.1 `Invoke-WebRequest` progress-bar console errors when output is redirected.
  - **Requirement 4 — Real-Window Production Installer Steps:**
    - Launches the unmodified production `<AppName>.exe` **without** `WAVICAL_HEADLESS_TEST` so a real native GUI window opens.
    - `Start-ProductionAppAndWaitForWindow` waits for `$appId-shell` to create a real window (`MainWindowHandle -ne [IntPtr]::Zero`) and **fails immediately** if no window appears within the timeout.
    - Step 12: installs `1.0.0` silently (`/S`), launches the real window, and waits for `updater\health.json` to report `activeVersion == "1.0.0"` and `ready == true`.
    - Step 13: upgrades `1.0.0 -> 1.0.5` silently while the `1.0.0` real window is running and verifies `current == 1.0.5`, `previous == 1.0.0`, and preserved user data.
    - Step 14: starts upgraded `1.0.5` with a real window, waits for `health.json` to report `1.0.5` with `ready == true`, then gracefully closes (`CloseMainWindow()` + wait for process exit) and starts it **4 more times**, failing if any launch fails to show a real window, runs from the wrong version folder, or leaves `1.0.5`.
    - Step 15: uninstalls `1.0.5` while running (`/S /REMOVE_DATA=1`) and verifies files, Start Menu shortcut, user data, and HKCU registry diff are clean.
- **Updated docs references:** updated [`docs/PACKAGING.md`](../../docs/PACKAGING.md) and [`docs/UPDATER.md`](../../docs/UPDATER.md) to reflect the two-script split.

---

## 2. Files Created or Changed

| File | Action | Purpose |
| --- | --- | --- |
| `.cargo/config.toml` | Created | Enable `-C target-feature=+crt-static` for `x86_64-pc-windows-msvc` across dev, CI, and release builds |
| `crates/wavical-cli/src/pe_imports.rs` | Created | Pure-Rust `#![forbid(unsafe_code)]` PE32/PE32+ import + delay-import table parser rejecting `vcruntime*`, `msvcp*`, `api-ms-win-crt-*` |
| `crates/wavical-cli/src/lib.rs` | Modified | Export `pub mod pe_imports;` |
| `crates/wavical-cli/src/package.rs` | Modified | Enforce static-CRT PE import checks on shell, launcher, all staged `.exe` files, and compiled NSIS `setup.exe` |
| `crates/wavical-cli/tests/package_tests.rs` | Modified | Add dynamic-CRT refusal tests for shell/launcher/extra `dist/*.exe` and regression test failing on published `wavical@1.2.2` binaries |
| `scripts/prepack.js` | Modified | Refuse to run if `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, or `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS` is set |
| `scripts/verify-package.js` | Modified | Read PE import + delay-import tables for CLI, both shells, launcher, and any other shipped `.exe`; fail on `vcruntime*`, `msvcp*`, `api-ms-win-crt-*` |
| `scripts/scripts.test.js` | Modified | Add tests for `RUSTFLAGS` refusal, PE import enforcement across all exes, published `wavical@1.2.2` failure, and live Windows PowerShell 5.1 AST + diagnostics + HTTP server + port-conflict checks |
| `scripts/e2e-phase5-build.ps1` | Created | Dev-PC E2E bundle builder (always rebuilds isolated `test-hooks` shell, checks static CRT, creates single self-contained VM folder with hashes) |
| `scripts/e2e-phase5-vm.ps1` | Modified | Clean-PC Windows PowerShell 5.1-only E2E verifier with startup diagnostics banner, fixed-port PowerShell HTTP server, and real-window production `1.0.0 -> 1.0.5` + 4x restart checks |
| `docs/PACKAGING.md` | Modified | Update manual VM checklist to reference split `e2e-phase5-build.ps1` and `e2e-phase5-vm.ps1` |
| `docs/UPDATER.md` | Modified | Update Section 8 note to reference split `e2e-phase5-build.ps1` and `e2e-phase5-vm.ps1` |
| `docs/phase 5.5/R5_STATIC_CRT_AND_CLEAN_VM_E2E_REPORT.md` | Created | Detailed R5 implementation, verification output, sandbox blockers, and manual VM checklist report |

---

## 3. Real Command Verification Output

All Cargo/rustc commands were run with VS 2022 BuildTools (`C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat`) initialized and `.cargo/config.toml` active (`-C target-feature=+crt-static`).

### 3.1 Formatting, Clippy, Version Sync & Workspace Build
- `node scripts/sync-version.js --check`: **PASS** (`Version check passed: 1.3.0 (Cargo.toml == package.json)`)
- `cargo fmt --all --check`: **PASS** (exit 0)
- `cargo clippy --workspace -j 2 -- -D warnings`: **PASS** (exit 0)
- `cargo clippy -p wavical-shell --all-features --lib --bins -j 2 -- -D warnings`: **PASS** (exit 0)
- `cargo clippy -p wavical-cli --test package_tests -j 2 -- -D warnings`: **PASS** (exit 0)
- `cargo build --workspace -j 2` (with `+crt-static` in `.cargo/config.toml`, including `aws-lc-sys v0.46.0` and `libsqlite3-sys v0.39.1`): **PASS** (exit 0)

### 3.2 PE Static-CRT Import Verification & `verify-package.js`
- **Freshly built `+crt-static` binaries verified via `verifyPackageDir` (CLI, prod shell, dev shell, launcher):**
  ```text
  IMPORTS wavical.exe => advapi32.dll, kernel32.dll, oleaut32.dll, api-ms-win-core-synch-l1-2-0.dll, psapi.dll, user32.dll, shell32.dll, ntdll.dll, pdh.dll, powrprof.dll, bcryptprimitives.dll, ws2_32.dll, crypt32.dll
  IMPORTS wavical-shell.exe => bcryptprimitives.dll, user32.dll, kernel32.dll, oleaut32.dll, api-ms-win-core-synch-l1-2-0.dll, advapi32.dll, ole32.dll, api-ms-win-core-winrt-l1-1-0.dll, ntdll.dll, shell32.dll, shlwapi.dll, dwmapi.dll, gdi32.dll, comctl32.dll, imm32.dll, ws2_32.dll, crypt32.dll
  IMPORTS wavical-shell-dev.exe => bcryptprimitives.dll, kernel32.dll, api-ms-win-core-synch-l1-2-0.dll, advapi32.dll, ole32.dll, api-ms-win-core-winrt-l1-1-0.dll, oleaut32.dll, ntdll.dll, user32.dll, gdi32.dll, dwmapi.dll, shell32.dll, shlwapi.dll, comctl32.dll, imm32.dll, combase.dll, ws2_32.dll, crypt32.dll
  IMPORTS wavical-launcher.exe => bcryptprimitives.dll, KERNEL32.dll, USER32.dll, SHELL32.dll, ntdll.dll, api-ms-win-core-synch-l1-2-0.dll
  PE static-CRT import check OK (4 executable(s): no vcruntime*/msvcp*/api-ms-win-crt-* imports).
  Version check OK: wavical 1.3.0 (2c3431e-dirty) / wavical-shell 1.3.0 (2c3431e-dirty) / wavical-shell-dev 1.3.0 (2c3431e-dirty) / wavical-launcher 1.3.0 (2c3431e-dirty)
  Help, option, and dev-marker isolation checks OK.
  License check OK: LICENSE-APACHE, LICENSE-MIT
  Docs parity check OK (README.md & CHANGELOG.md match wavical --help).
  VERIFY_REAL_4_BINS_PASS version=1.3.0
  ```
- **Stale pre-R5 dynamic-CRT `bin/` check (`node scripts/verify-package.js --skip-previous-check`):**
  ```text
  error: Dynamic C runtime import detected in "wavical.exe" (C:\Dhananjay\code\Arka-Wavical\wavical\bin\wavical.exe): imports forbidden DLL(s) [VCRUNTIME140.dll, api-ms-win-crt-math-l1-1-0.dll, api-ms-win-crt-string-l1-1-0.dll, api-ms-win-crt-heap-l1-1-0.dll, api-ms-win-crt-utility-l1-1-0.dll, api-ms-win-crt-time-l1-1-0.dll, api-ms-win-crt-runtime-l1-1-0.dll, api-ms-win-crt-convert-l1-1-0.dll, api-ms-win-crt-environment-l1-1-0.dll, api-ms-win-crt-stdio-l1-1-0.dll, api-ms-win-crt-locale-l1-1-0.dll]. Build with .cargo/config.toml (+crt-static) and unset RUSTFLAGS.
  ```
- **`RUSTFLAGS` refusal CLI checks:**
  - `$env:RUSTFLAGS = ""; node scripts/prepack.js` -> exit `1`: `error: Refusing prepack: environment variable RUSTFLAGS is set, which overrides .cargo/config.toml (+crt-static). Unset RUSTFLAGS before running prepack.`
  - `$env:RUSTFLAGS = "-C target-feature=-crt-static"; pwsh -File .\scripts\e2e-phase5-build.ps1 -Unsigned` -> exit `1`: `Refusing to build E2E bundle: environment variable RUSTFLAGS is set, which overrides .cargo/config.toml (+crt-static). Unset RUSTFLAGS and retry.`

### 3.3 Packaging & PowerShell 5.1 Script Test Suite (`node --test scripts/scripts.test.js`)
```text
# tests 14
# suites 4
# pass 13
# fail 0
# cancelled 0
# skipped 1
# todo 0
```
- All new R5 tests passed:
  - `refuses to run prepack when RUSTFLAGS or cargo rustflags overrides are set` (**PASS**)
  - `rejects PE executables importing vcruntime*, msvcp*, or api-ms-win-crt-* across CLI, shells, launcher, and extra shipped exes` (**PASS**)
  - `fails on the published wavical@1.2.2 binaries (VCRUNTIME140 / api-ms-win-crt-* imports)` (**PASS**)
  - `keeps e2e-phase5-vm.ps1 free of dev-tool dependencies and parses cleanly in Windows PowerShell 5.1` (**PASS**, including live Windows PowerShell 5.1 diagnostics banner + HTTP server `GET 200 OK` + fixed-port-in-use error check)
- 1 honest `# SKIP`: `passes on the real built release binaries when present in target/release and target/dev-shell/release` (only debug binaries compiled in `target/debug`).

### 3.4 New Rust PE Import & `wavical@1.2.2` Tests
- `cargo test -p wavical-cli --lib pe_imports`: **2 passed; 0 failed** (`test_malformed_pe_fails_without_panicking`, `test_parse_clean_pe_and_reject_forbidden_crt_and_delay_imports`)
- `cargo test -p wavical-cli --test package_tests -- test_package_rejects_dynamic_crt test_package_rejects_published_wavical_1_2_2`: **2 passed; 0 failed** (`test_package_rejects_dynamic_crt_shell_launcher_and_extra_exe`, `test_package_rejects_published_wavical_1_2_2_binaries`)

### 3.5 Full Workspace Test Run (`cargo test --workspace --exclude wavical-audit -j 2 --no-fail-fast`)
**Total: 577 passed, 34 failed (all 34 sandbox-blocked, matching R4), 1 ignored — 0 code regressions.**
- **All-green targets:**
  - `wavical-ai`: `lib` (58/58), `mock_tests` (12/12)
  - `wavical-cli`: `allowlist_suggest_tests` (1/1), `build_tests` (10/10), `cli_tests` (5/5), `f3_diagnostics_tests` (3/3), `f4_build_modes_tests` (5/5), `init_ai_tests` (13/13), `r1_packaged_config_parity_tests` (3/3), `r2_readiness_and_rollback_tests` (8/8), `r3_updater_end_to_end_tests` (7/7), `runtime_tests` (18/18), `signer_tests` (2/2), `vendor_and_extract_tests` (3/3)
  - `wavical-config`: `lib` (61/61), `readme_config_test` (1/1)
  - `wavical-ipc`: `lib` (108/108)
  - `wavical-native`: `lib` (41/41)
  - `wavical-netpolicy`: `lib` (4/4), `policy_tests` (14/14)
  - `wavical-protocol`: `lib` (42/42)
  - `wavical-shell`: `lib` (39/39), `backend_bridge_tests` (12/12), `backend_fast_tests` (7/7), `f3_bridge_diagnostics_tests` (3/3), `f4_shell_manifest_tests` (1/1), `hardening_tests` (6/6, 1 ignored), `network_modes_tests` (9/9), `r1_window_config_drift_guard_tests` (2/2), `remote_ui_tests` (2/2), `updater_tests` (3/3), `wp8_attack_suite` (1/1)
  - `wavical-supply-chain-bench`: `supply_chain_bench` (1/1)
- **Sandbox-blocked targets (34 failures across 12 targets — identical to R4):**
  - `wavical-ai`: `chat_tests` (8), `cloud_tests` (4), `engine_lifecycle_tests` (4), `rag_tests` (2) — sandbox loopback/job-object restrictions.
  - `wavical-cli`: `lib` (1 HKCU `Software\Classes` `0x80070005`), `backend_build_tests` (1 offline `npm ci`), `dev_tests` (2 dev server localhost), `e2e_tests` (1 dev server localhost), `f2_dev_shell_tests` (1 WebView2 in sandbox), `package_tests` (6 `makensis.exe` `os error 623`, 1 `New-SelfSignedCertificate` `0x80070005`).
  - `wavical-launcher`: `launcher_tests` (2 `mklink /J` `Access is denied`).
  - `wavical-shell`: `node_backend_integration_tests` (1 child-process job object in sandbox).

### 3.6 Audit Suite (`cargo test -p wavical-audit --no-fail-fast -j 2 -- --include-ignored`)
**Total: 142 passed, 5 sandbox-blocked failures (identical to R4):**
- `part1_protocol`: 12/12 PASS
- `part2_ipc`: 13/13 PASS
- `part3_shell`: 17/18 (1 sandbox live WebView2)
- `part4_cli`: 17/18 (1 sandbox `cargo deny` read-only `db.lock`)
- `part5_native_core`: 19/20 (1 sandbox `fs::hard_link` denied)
- `part6_native_rest`: 18/20 (2 sandbox HKCU `0x80070005`)
- `part7_redteam`: 20/20 PASS
- `part8_phase3`: 21/21 PASS
- `part9_network_modes`: 5/5 PASS

### 3.7 Live Windows PowerShell 5.1 Probe Output (`Write-MachineDiagnostics` + `Start-PowerShellUpdateServer`)
```text
=== Target Machine Diagnostics ===
PowerShell Version: 5.1.26100.10248 (Desktop)
Windows Version:    Windows 10 Home Single Language (Windows 11 build 26300) 26H2 (Build 26300.10253; CLR=Microsoft Windows NT 10.0.26300.0)
WebView2 Version:   159.0.4402.78 (HKLM WOW6432Node)
VCRUNTIME140.dll:   YES (C:\WINDOWS\System32\VCRUNTIME140.dll) [VCRUNTIME140_1.dll: YES]

PS51_HTTP_OK body={"ok":true}
PS51_PORT_CONFLICT_OK: Fixed update server port 18429 on 127.0.0.1 is already in use or cannot be bound (Exception calling "Start" with "0" argument(s): "Only one usage of each socket address (protocol/network address/port) is normally permitted"). Close the process listening on port 18429 (or rebuild the bundle with -Port <other>) and re-run.
```

### 3.8 Build Script Run (`scripts/e2e-phase5-build.ps1 -Unsigned`)
```text
=== Wavical Phase 5 / 5.5 E2E Bundle Builder ===
Repo root:  C:\Dhananjay\code\Arka-Wavical\wavical
Out dir:    C:\Dhananjay\code\Arka-Wavical\wavical\out\e2e-phase5-bundle
Fixed port: 18425 (http://127.0.0.1:18425)
CLI:        C:\Dhananjay\code\Arka-Wavical\wavical\target\debug\wavical.exe
Launcher:   C:\Dhananjay\code\Arka-Wavical\wavical\target\debug\wavical-launcher.exe
Prod shell: C:\Dhananjay\code\Arka-Wavical\wavical\target\debug\wavical-shell.exe
[1/7] Rebuilding isolated test-hooks shell (never reusing old binary)...
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 44s
  Rebuilt test-hooks shell cleanly; production wavical-shell.exe untouched.
[2/7] Checking static CRT PE imports on all binaries...
  [CRT OK] OK (13 DLLs): C:\Dhananjay\code\Arka-Wavical\wavical\target\debug\wavical.exe
  [CRT OK] OK (6 DLLs): C:\Dhananjay\code\Arka-Wavical\wavical\target\debug\wavical-launcher.exe
  [CRT OK] OK (17 DLLs): C:\Dhananjay\code\Arka-Wavical\wavical\target\debug\wavical-shell.exe
  [CRT OK] OK (17 DLLs): C:\Dhananjay\code\Arka-Wavical\wavical\target\e2e-test-hooks-shell\debug\wavical-shell.exe
[3/7] Creating clean bundle folder at 'C:\Dhananjay\code\Arka-Wavical\wavical\out\e2e-phase5-bundle'...
[4/7] Generating throwaway Ed25519 signing keys (private keys stay in TEMP only)...
[5/7] Building initial 1.0.0 layouts and signed update payloads...
  Built scenario '1.0.1' (v1.0.1 -> http://127.0.0.1:18425/1.0.1/manifest.json)
  Built scenario '1.0.2-tampered' (v1.0.2 -> http://127.0.0.1:18425/1.0.2-tampered/manifest.json)
  Built scenario '1.0.2-wrong-key' (v1.0.2 -> http://127.0.0.1:18425/1.0.2-wrong-key/manifest.json)
  Built scenario '1.0.3-crash' (v1.0.3 -> http://127.0.0.1:18425/1.0.3-crash/manifest.json)
  Built scenario '1.0.4-launcher-v2' (v1.0.4 -> http://127.0.0.1:18425/1.0.4-launcher-v2/manifest.json)
  Built scenario 'portable-1.0.1' (v1.0.1 -> http://127.0.0.1:18425/portable-1.0.1/manifest.json)
[6/7] Packaging unmodified production 1.0.0 and 1.0.5 NSIS installers...
Exception: wavical package 1.0.0 failed (1): ... error: I/O error: {Illegal System DLL Relocation} ... (os error 623)
```
Partial `out\e2e-phase5-bundle` created before the sandbox-blocked `makensis.exe` failure was cleaned up so no incomplete bundle remains in the working tree.

---

## 4. What the Sandbox Blocked

1. **`makensis.exe` (`os error 623: {Illegal System DLL Relocation}`):** Blocked `scripts/e2e-phase5-build.ps1` step `[6/7]` (packaging unmodified production `1.0.0` and `1.0.5` NSIS installers) and 6 NSIS runtime tests in `wavical-cli::package_tests`.
2. **HKCU registry & certificate store (`HRESULT 0x80070005` / `Access is denied`):** Blocked 1 unit test in `wavical-cli::lib`, 1 throwaway code-sign test in `wavical-cli::package_tests` (`New-SelfSignedCertificate`), and 2 file-association tests in `wavical-audit::part6_native_rest`.
3. **NTFS junctions (`mklink /J`) & hard links (`fs::hard_link`):** Blocked 2 tests in `wavical-launcher::launcher_tests` and 1 test in `wavical-audit::part5_native_core`.
4. **Live GUI / WebView2 windowing & clean-PC VM execution:** Blocked `wavical-cli::f2_dev_shell_tests` (1), `wavical-audit::part3_shell` (1), and live GUI execution of `scripts/e2e-phase5-vm.ps1` steps 12–15.
5. **Loopback dev-server / engine child-process job-object & offline `npm ci` / `cargo deny` lock:** Blocked `wavical-ai` (`chat_tests` 8, `cloud_tests` 4, `engine_lifecycle_tests` 4, `rag_tests` 2), `wavical-cli` (`backend_build_tests` 1, `dev_tests` 2, `e2e_tests` 1), `wavical-shell` (`node_backend_integration_tests` 1), and `wavical-audit::part4_cli` (1 `cargo deny` read-only `db.lock`).

---

## 5. Automated vs. Manual Checks

### Automated in This Session
- Full workspace build and link with `.cargo/config.toml` (`+crt-static`) including `aws-lc-sys` and `libsqlite3-sys`.
- PE import-table inspection verifying zero `vcruntime*`/`msvcp*`/`api-ms-win-crt-*` imports across freshly built `wavical.exe`, `wca.exe`, `wavical-shell.exe`, `wavical-shell-dev.exe`, `wavical-launcher.exe`, and `e2e-test-hooks-shell/debug/wavical-shell.exe`.
- Negative verification that both `verify-package.js` and `wavical package` fail on the audited published `wavical@1.2.2` binaries (`wavical.exe`, `wavical-shell.exe`, `wavical-shell-dev.exe`) and on synthetic dynamic-CRT PE binaries (including delay-load imports and extra shipped `.exe`s).
- `prepack.js` and `e2e-phase5-build.ps1` refusal when `RUSTFLAGS` (even empty `""`) or cargo rustflags overrides are set.
- Windows PowerShell 5.1 AST parse of both `e2e-phase5-build.ps1` and `e2e-phase5-vm.ps1`, forbidden dev-tool scan of `e2e-phase5-vm.ps1`, and live Windows PowerShell 5.1 execution of `Write-MachineDiagnostics`, `Start-PowerShellUpdateServer`, and fixed-port conflict refusal.
- `scripts/e2e-phase5-build.ps1 -Unsigned` steps `[1/7]`–`[5/7]` (fresh test-hooks rebuild, CRT verification, throwaway keys, 6 signed update scenarios).
- Full `cargo fmt --all --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, `cargo test -p wavical-audit -- --include-ignored`, and `node --test scripts/scripts.test.js`.

### Manual Checks Required on Unsandboxed Dev PC + Clean Windows VM
1. **Run `scripts/e2e-phase5-build.ps1 -Unsigned` on your unsandboxed dev PC** (with NSIS installed and `RUSTFLAGS` unset) so steps `[1/7]`–`[7/7]` complete end-to-end and emit `out\e2e-phase5-bundle\` with `installers\wp6-e2e-app-1.0.0-setup-UNSIGNED.exe`, `installers\wp6-e2e-app-1.0.5-setup-UNSIGNED.exe`, `bundle-meta.json`, and `SHA256SUMS.txt`.
2. **Copy `out\e2e-phase5-bundle\` to a clean Windows 10/11 VM (no Visual C++ Redistributable, no Rust/Node/NSIS/VS — only Windows PowerShell 5.1)** and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\e2e-phase5-vm.ps1
   ```
   Verify:
   - Startup banner prints Windows version, WebView2 version, and `VCRUNTIME140.dll: NO (missing in System32)` on a truly clean Windows image.
   - All 15 steps report `[PASS]` (`15 passed, 0 failed, 0 NOT RUN`, exit `0`).
   - Production `1.0.0` visibly opens a real window and writes `updater\health.json` with `activeVersion: "1.0.0", ready: true`.
   - Upgraded production `1.0.5` visibly opens a real window, reaches `ready: true`, and survives 4 subsequent close+reopen cycles staying on `1.0.5`.
   - Uninstall while running leaves zero files, shortcuts, or HKCU entries.
3. **Run unsandboxed `cargo test --workspace` and `cargo test -p wavical-audit -- --include-ignored`** to confirm the 34 workspace / 5 audit sandbox-blocked tests pass outside the sandbox.
4. **When cutting the next release (`npm pack`):** run `npm pack` cleanly (with `RUSTFLAGS` unset) so `bin/*.exe` are refreshed with `+crt-static` binaries and pass `node scripts/verify-package.js --tarball wavical-<version>.tgz`.

---

## 6. Uncertainties & Security Assumptions

- **Existing untracked `bin/*.exe` in local workspace:** `bin/*.exe` are gitignored pre-R5 build artifacts from `dd67144-dirty` that still import `VCRUNTIME140.dll`. They were intentionally not overwritten because R5 did not ask to run `npm pack` / refresh release `bin/`, and running `node scripts/verify-package.js --skip-previous-check` against `bin/` correctly rejects them until rebuilt via `prepack.js` / `npm pack`.
- **Published `wavical@1.2.2` test availability offline:** Both `package_tests.rs` and `scripts.test.js` resolve the audited `wavical@1.2.2` tarball (SHA-256 `2b2ed6d0b8ba32343453cb3bb68cd72bce0f09169b15bfce1bccd82b7c7280c3`) from `WAVICAL_1_2_2_TARBALL`, the local npm `_cacache`, or `npm pack wavical@1.2.2`. On an air-gapped machine with neither cache nor network, `scripts.test.js` marks the test `# SKIP` (while the synthetic dynamic-CRT PE tests still always run).
- **Real-window detection (`MainWindowHandle`):** `Start-ProductionAppAndWaitForWindow` requires `MainWindowHandle -ne [IntPtr]::Zero` on the running `<appId>-shell` process. This confirms a real top-level Win32 window was created; visual pixel rendering is additionally guarded by Rust's `wavical://` HTTP 200 + `PageLoadEvent::Finished` + 5-second stability check (`health.json` `ready=true`).
- **Pre-signed bundle manifest expiry:** Manifests generated by `e2e-phase5-build.ps1` expire 14 days after build time (within Phase 4's 30-day maximum). Rebuild the bundle if reusing it after 14 days.
- **Security assumptions:**
  - `pe_imports.rs` and `verify-package.js` inspect both standard (`IMAGE_DIRECTORY_ENTRY_IMPORT`) and delay-load (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`) PE import tables with strict bounds and descriptor-count limits (`MAX_PE_SECTIONS = 256`, `MAX_IMPORT_DESCRIPTORS = 4096`). Runtime `LoadLibrary` calls are outside static PE import tables, and `/DEPENDENTLOADFLAG:0x800` remains linked on both `wavical-launcher` and `wavical-shell`.
  - Throwaway Ed25519 private keys in `e2e-phase5-build.ps1` are generated strictly inside `$env:TEMP` outside the repo and deleted in `finally {}`; only public keys (`release.pub`, `wrong.pub`) enter the bundle.

