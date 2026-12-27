# Wavical Phase 5 — Work Package Build & Verification Report (`WP1`–`WP8`)

- **Generated:** 2026-12-17
- **Baseline:** `wavical@1.2.2` (`c111dab`)
- **Host Environment Notes:**
  - OS: Windows (`x86_64-pc-windows-msvc`)
  - Visual Studio 2026 Community (`MSVC 14.52.37025`, Windows Kits `10.0.26100.0`) is installed, **but** `14.52.37025\lib\x64` only contains static CRT libs (`libcmt.lib`) and is missing `msvcrt.lib` and `legacy_stdio_definitions.lib` for `x64`.
  - `signtool.exe` is installed (`Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe`).
  - NSIS (`makensis.exe`) is **not** installed on this host.

---

## Summary Matrix

| WP | Scope | Code / Docs Status | Automated Checks Passed | Blocked / Failed on This Host |
|---|---|---|---|---|
| **WP1** | Research & Decisions | Complete | `git status --short` clean (`docs/WAVICAL_PHASE_5_DECISIONS.md` only) | None (doc-only WP) |
| **WP2** | App Identity, `wavical-launcher`, Resource Embedding | Complete | `fmt`, `clippy -D warnings`, `wavical-config` (55+1), `wavical-ipc` (107), `wavical-protocol` (42), `wavical-launcher` (7/7 release + 9/9 debug), overhead measured (`median=43 ms`) | `wavical-shell --lib` and `wavical-audit` failed at link (`LNK1181: legacy_stdio_definitions.lib`) |
| **WP3** | `wavical package`, Portable Zip, Update Payload | Complete | `fmt`, `clippy -D warnings`, `cargo check -p wavical-cli --tests`, `wavical-launcher` (8/8), `wavical-config` (55+1), `wavical-ipc` (107), `wavical-protocol` (42) | `package_tests` execution blocked at link (`LNK1181: legacy_stdio_definitions.lib` via `wavical-ai` -> `aws-lc-sys`/`libsqlite3-sys`) |
| **WP4** | NSIS Installer, Uninstaller, WebView2, File Assoc, Upgrade Handoff | Complete | `fmt`, `clippy -D warnings`, `cargo check -p wavical-cli --tests`, `wavical-launcher` (9/9, incl. `apply_installer_handoff`), `wavical-config` (55+1), `wavical-ipc` (107), `wavical-protocol` (42) | `makensis.exe` compilation & live VM install/upgrade/uninstall HKCU diff not run (`makensis` not installed) |
| **WP5** | Code Signing (`wavical sign`, `verify-signature`, CI, `WAVICAL_SIGN_NPM=1`) | Complete | `node --check scripts/prepack.js`, `fmt`, `clippy -D warnings`, `cargo check -p wavical-cli --tests` | `package_tests` throwaway-cert sign/verify/tamper test execution blocked at link (`LNK1181: legacy_stdio_definitions.lib`) |
| **WP6** | VM End-to-End Script (`scripts/e2e-phase5-vm.ps1`) | Complete | PowerShell AST parse check (`0 errors`) | User's local run failed because `cargo build --release` lacked MSVC `link.exe`/`msvcrt.lib`/`legacy_stdio_definitions.lib`, causing script to fall back to pre-Phase-5 `bin\wavical.exe` (`1.2.2`) |
| **WP7** | Benchmark (`FieldNote`: Wavical vs. Electron vs. Tauri) | Complete (pending VM run) | PowerShell AST (`run.ps1`, `package-all.ps1`), `node --check` (7 JS files), `fmt`, `wavical-config` (55+1), `wavical-ipc` (107), `wavical-launcher` (9), `wavical-protocol` (42) | `clippy` & `wavical-audit` failed at link (`link.exe` not found / `LNK1181`), `bin\wavical.exe build-safe` failed (`1.2.2` lacks `app` field), and live packaging/run blocked by missing MSVC `x64` CRT & `makensis.exe` |
| **WP8** | Integration, Attack Bench, Docs, Self-Review & Mutation Proofs | Complete | `fmt`, `clippy -D warnings`, `wavical-config` (55+1), `wavical-ipc` (108), `wavical-launcher` (9), `wavical-protocol` (42), `attack-bench-phase5.ps1` (7/7 launcher attacks PASS), 3/3 launcher/IPC mutation proofs | `wavical-audit` & `package_tests` execution blocked at link (`LNK1181: legacy_stdio_definitions.lib`); installer-in-Downloads, running-app upgrade/uninstall, 2nd-user ACL & leftover-diff require VM with MSVC CRT + `makensis.exe` |

---

## Detailed Per-WP Breakdown

### WP1 — Research & Decisions
- **Deliverable:** [docs/WAVICAL_PHASE_5_DECISIONS.md](../WAVICAL_PHASE_5_DECISIONS.md)
- **What was done:** Researched and documented with sources & dates (`2026-12-16`):
  1. Installer comparison (Inno Setup, NSIS, WiX v6/v7, Rust stub) → recommended **NSIS v3.11** (`zlib/libpng` license, `/S`, `!finalize`) and deferring **MSI** to Phase 6.
  2. Code signing trade-offs (Microsoft Artifact Signing vs OV vs EV; pricing, India individual vs company eligibility, GitHub Actions, RFC 3161 timestamping, SmartScreen).
  3. `#![forbid(unsafe_code)]` Rust crates (`winresource = "0.1.34"`, `windows-registry = "0.100.0"`, `winsafe = "0.0.29"`).
  4. Safe launcher self-replacement on Windows (rename-and-swap via `<AppName>.exe.old`).
  5. WebView2 detection GUID (`{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`), official `fwlink` URLs (`LinkId=2124703`, `linkid=2124701`), Authenticode verification, and Microsoft redistribution terms.
  6. `electron-builder` & `tauri-bundler` layout/updater comparison.
  7. Benchmark method & pinned versions (Electron `v45.7.0`, Tauri `v2.13.1`, `RAMMap`/`EmptyStandbyList.exe`, `WorkingSet64`/`PrivateMemorySize64`).
- **Pass:** `git status --short` confirmed only `docs/WAVICAL_PHASE_5_DECISIONS.md` was created.
- **Fail / Not Verified:** None (no feature code or `Cargo.toml` changes).

---

### WP2 — App Identity & `wavical-launcher`
- **Deliverables:**
  - [crates/wavical-config/src/lib.rs](../../crates/wavical-config/src/lib.rs) (`AppIdentityConfig`: `app.name`, `app.version`, `app.publisher`, `app.icon`, `app.description`, `app.appUserModelId`)
  - [docs/phase 1/WAVICAL_PHASE_1_CONFIG_SCHEMA.md](../phase%201/WAVICAL_PHASE_1_CONFIG_SCHEMA.md)
  - [crates/wavical-ipc/src/updater_launch.rs](../../crates/wavical-ipc/src/updater_launch.rs) (`prepare_launch_state`, `apply_pending_update_state`, `mark_app_ready_state`, `resolve_contained_version_dir`, `validate_safe_version_dir_name`)
  - [crates/wavical-shell/src/updater.rs](../../crates/wavical-shell/src/updater.rs), [Cargo.toml](../../crates/wavical-shell/Cargo.toml), [build.rs](../../crates/wavical-shell/build.rs), [main.rs](../../crates/wavical-shell/src/main.rs)
  - [crates/wavical-launcher/](../../crates/wavical-launcher/) (`Cargo.toml`, `build.rs`, `src/lib.rs`, `src/main.rs`, `tests/launcher_tests.rs`)
- **Pass Cases:**
  - `cargo fmt --all --check` → exit `0`.
  - `cargo clippy --workspace -- -D warnings` → exit `0`.
  - `cargo test --release -p wavical-launcher -- --nocapture` → **7/7 passed**:
    - `test_layout_attacks_refused` (`..\..\evil`, `../evil`, `C:\Windows\System32`, `\\server\share\evil`, `CON`, `:stream`, missing `9.9.9`)
    - `test_junction_escape_in_versions_refused` (`mklink /J` junction outside `versions/`)
    - `test_tampered_shell_and_asset_refused_and_falls_back_to_previous`
    - `test_two_strike_health_rollback_through_launcher`
    - `test_launcher_self_replace_keeps_old_until_cleanup`
    - `test_file_association_arg_sanitization`
    - `test_spaces_ampersand_non_ascii_paths_pruning_logging_and_overhead` → measured release launcher overhead: **`median=43 ms`, `min=36 ms`, `max=162 ms`** (10 runs).
  - `cargo test -p wavical-protocol -p wavical-config -p wavical-ipc -p wavical-launcher` → **55+1** (`wavical-config`), **107** (`wavical-ipc`), **7** (`wavical-launcher`), **42** (`wavical-protocol`) all passed.
- **Fail / Blocked Cases (with Root Cause):**
  - `cargo test -p wavical-shell --lib` and `cargo test -p wavical-audit -- --include-ignored` compiled cleanly to linking, then failed with `LINK : fatal error LNK1181: cannot open input file 'legacy_stdio_definitions.lib'`.
  - **Root Cause:** This host's VS `14.52.37025\lib\x64` lacks `msvcrt.lib` and `legacy_stdio_definitions.lib` for `x64`. Adding `RUSTFLAGS="-C target-feature=+crt-static"` fixed pure/launcher crates (`libcmt.lib`), but `aws-lc-sys` / `libsqlite3-sys` still request `legacy_stdio_definitions.lib`.

---

### WP3 — `wavical package`, Portable Zip & Update Payload
- **Deliverables:**
  - [crates/wavical-config/src/lib.rs](../../crates/wavical-config/src/lib.rs) (`PortableUpdaterMode`: `"off"` | `"in-place"`, default `"off"`)
  - [crates/wavical-cli/src/package.rs](../../crates/wavical-cli/src/package.rs) (`run_package`, `ensure_production_shell_binary`, `find_wavical_launcher`)
  - [crates/wavical-cli/src/lib.rs](../../crates/wavical-cli/src/lib.rs) (`wavical package [--unsigned] [--bundle-runtime] [--portable-only]`)
  - [crates/wavical-cli/tests/package_tests.rs](../../crates/wavical-cli/tests/package_tests.rs)
- **Pass Cases:**
  - `cargo fmt --all --check` → exit `0`.
  - `cargo clippy --workspace -- -D warnings` → exit `0`.
  - `cargo check -p wavical-cli --tests` (with `+crt-static`) → exit `0`.
  - `cargo test -p wavical-launcher -p wavical-config -p wavical-ipc -p wavical-protocol` → **8/8** (`wavical-launcher`, including `test_portable_flag_uses_local_data_dir`), **55+1** (`wavical-config`), **107** (`wavical-ipc`), **42** (`wavical-protocol`) all passed.
- **Fail / Blocked Cases:**
  - Executing `cargo test -p wavical-cli --test package_tests` compiled cleanly, then failed at link with `LNK1181: cannot open input file 'legacy_stdio_definitions.lib'` (same host MSVC SDK gap via `wavical-ai`).

---

### WP4 — NSIS Installer, Uninstaller, WebView2 & Upgrade Handoff
- **Deliverables:**
  - [crates/wavical-cli/src/nsis.rs](../../crates/wavical-cli/src/nsis.rs) (per-user `RequestExecutionLevel user`, `$LOCALAPPDATA\Programs\<appId>`, 200-char path limit, Start Menu `.lnk` + built-in COM `SetLnkAppUserModelId`, optional Desktop shortcut `/o`, HKCU uninstall entry, HKCU-only file associations via `build_association_keys`, WebView2 check + user prompt + Authenticode verification, `--offline-webview2`, `/S` & `/REMOVE_DATA=1`, running-app check)
  - [crates/wavical-launcher/src/lib.rs](../../crates/wavical-launcher/src/lib.rs) & [main.rs](../../crates/wavical-launcher/src/main.rs) (`--install-handoff <version>` / `apply_installer_handoff`)
- **Pass Cases:**
  - `cargo fmt --all --check` → exit `0`.
  - `cargo clippy --workspace -- -D warnings` → exit `0`.
  - `cargo test -p wavical-launcher -p wavical-config -p wavical-ipc -p wavical-protocol` → **9/9** (`wavical-launcher`, including `test_installer_upgrade_handoff_preserves_previous_and_updates_current`), **55+1**, **107**, **42** all passed.
  - `cargo check -p wavical-cli --tests` → exit `0`.
- **Fail / Not Run on This Host:**
  - `makensis.exe` compilation and live Windows VM install/upgrade/uninstall HKCU diff not run (NSIS is not installed on this host, and `package_tests` binary link is blocked by `LNK1181`).

---

### WP5 — Code Signing (`wavical sign`, `verify-signature`, CI)
- **Deliverables:**
  - [crates/wavical-cli/src/codesign.rs](../../crates/wavical-cli/src/codesign.rs) (`sign_file`, `verify_signature`, `check_no_private_keys_in_project`, `validate_thumbprint`, `find_signtool`)
  - [crates/wavical-cli/src/lib.rs](../../crates/wavical-cli/src/lib.rs) (`wavical sign <file>`, `wavical verify-signature <file>`)
  - [crates/wavical-cli/src/package.rs](../../crates/wavical-cli/src/package.rs) & [nsis.rs](../../crates/wavical-cli/src/nsis.rs) (signing order: launcher & shell → `!uninstfinalize` uninstaller → installer)
  - [.github/workflows/release-stable.yml](../../.github/workflows/release-stable.yml) (protected `production` signing step + dry-run throwaway cert)
  - [scripts/prepack.js](../../scripts/prepack.js) (optional `WAVICAL_SIGN_NPM=1` binary signing)
  - [crates/wavical-cli/tests/package_tests.rs](../../crates/wavical-cli/tests/package_tests.rs) (`test_codesign_refuses_private_keys_and_invalid_thumbprints`, `test_throwaway_cert_sign_verify_tamper_and_secret_hygiene`)
- **Pass Cases:**
  - `node --check scripts/prepack.js` → exit `0`.
  - `cargo fmt --all --check` → exit `0`.
  - `cargo clippy --workspace -- -D warnings` → exit `0`.
  - `cargo check -p wavical-cli --tests` → exit `0`.
- **Fail / Blocked Cases:**
  - `package_tests` execution (including the throwaway self-signed cert test) is blocked at link time on this host by `LNK1181: legacy_stdio_definitions.lib`.

---

### WP6 — VM End-to-End Verification (`scripts/e2e-phase5-vm.ps1`)
- **Deliverable:** [scripts/e2e-phase5-vm.ps1](../../scripts/e2e-phase5-vm.ps1)
- **Pass Cases:**
  - PowerShell AST check (`Parser::ParseFile`) → `PowerShell syntax OK (0 errors)`.
  - Inside user's run of `e2e-phase5-vm.ps1`:
    - `[PASS] Pre-install clean state`
    - `[PASS] Generated Ed25519 signing keys outside repo`
- **Fail Cases Observed in User's Run & Root Causes:**
  1. `cargo build --release -p wavical-cli -p wavical-launcher -p wavical-shell` failed with `error: linker 'link.exe' not found` because it was run in a non-VS PowerShell and this machine's VS `14.52.37025` install is missing `msvcrt.lib` / `legacy_stdio_definitions.lib` for `x64`.
  2. Because `target\release\wavical.exe` did not exist, `e2e-phase5-vm.ps1` fell back to `.\bin\wavical.exe` (pre-Phase-5 **`wavical@1.2.2`**), causing:
     - `unknown field 'app'` in `wavical.config.js`
     - `unrecognized subcommand 'package'`
     - `[FAIL] Packaged 1.0.0 installer :: Missing ...\wp6-e2e-app-1.0.0-setup-UNSIGNED.exe`
  - **Fix applied to script:** Updated `Resolve-WavicalExe` in [scripts/e2e-phase5-vm.ps1](../../scripts/e2e-phase5-vm.ps1#L44) to check `.\target\release\wavical.exe` and `.\target\debug\wavical.exe` before `.\bin\wavical.exe`.

---

### WP7 — Benchmark (`FieldNote`: Wavical vs. Electron `45.7.0` vs. Tauri `2.13.1`)
- **Deliverables:**
  - [benchmarks/reference-app/SPEC.md](../../benchmarks/reference-app/SPEC.md) & [benchmarks/reference-app/shared/](../../benchmarks/reference-app/shared/index.html) (neutral 3-page app: `index.html`, `data.html`, `tools.html`, `dayjs@1.11.13` CDN, `http://127.0.0.1:18420/api/items` fetch, native file-open dialog, native notification, shared `icon.png`/`icon.ico`).
  - Implementations: [wavical/](../../benchmarks/reference-app/wavical/wavical.config.js), [electron/](../../benchmarks/reference-app/electron/package.json), [tauri/](../../benchmarks/reference-app/tauri/package.json) (`#![forbid(unsafe_code)]` in Tauri Rust sources).
  - Harness: [benchmarks/test-api-server.js](../../benchmarks/test-api-server.js), [benchmarks/package-all.ps1](../../benchmarks/package-all.ps1), [benchmarks/run.ps1](../../benchmarks/run.ps1) (≥ 10 runs, `EmptyStandbyList.exe` cache clear + 3 s settle, `WorkingSet64` & `PrivateMemorySize64` at 60 s, `first_paint` & `interactive` marks, JSON with `median`/`min`/`max`).
  - Docs: [docs/BENCHMARK.md](../BENCHMARK.md) (machine spec template, tool/framework versions, method, exact commands, and empty results table awaiting `benchmarks/results.json`).
- **Pass Cases:**
  - PowerShell AST check (`benchmarks\run.ps1`, `benchmarks\package-all.ps1`) → `PS OK`.
  - `node --check` on all 7 JS files (`test-api-server.js`, `app.js`, `bridge.js`, `main.js`, `preload.js`) → `JS OK`.
  - `cargo fmt --all --check` → exit `0`.
  - `$env:RUSTFLAGS="-C target-feature=+crt-static"; cargo test -p wavical-launcher -p wavical-config -p wavical-ipc -p wavical-protocol` → **55+1** (`wavical-config`), **107** (`wavical-ipc`), **9** (`wavical-launcher`), **42** (`wavical-protocol`) all passed.
- **Fail / Blocked on This Host:**
  - `cargo clippy --workspace -- -D warnings` and `cargo test -p wavical-audit -- --include-ignored` failed at link (`error: linker 'link.exe' not found`; host VS `14.52.37025\lib\x64` also lacks `msvcrt.lib`/`legacy_stdio_definitions.lib`).
  - `bin\wavical.exe build-safe` failed (`unknown field 'app'`) because `bin\wavical.exe` is pre-Phase-5 `1.2.2`.
  - Live packaging (`package-all.ps1`) and 10-run benchmark (`run.ps1`) not executed here due to missing MSVC `x64` CRT and `makensis.exe`.

---

### WP8 — Integration, Attack Bench, Docs, Self-Review & Mutation Proofs
- **Deliverables:**
  - Hostile self-review fixes: `/DEPENDENTLOADFLAG:0x800` DLL search-order hardening in [crates/wavical-launcher/build.rs](../../crates/wavical-launcher/build.rs) & [crates/wavical-shell/build.rs](../../crates/wavical-shell/build.rs); `{launcher_exe}` running-process close in [crates/wavical-cli/src/nsis.rs](../../crates/wavical-cli/src/nsis.rs) + assertions in [package_tests.rs](../../crates/wavical-cli/tests/package_tests.rs); pointer-traversal unit test `test_pointer_traversal_and_unsafe_version_dir_rejected` in [updater_launch.rs](../../crates/wavical-ipc/src/updater_launch.rs).
  - Attack bench: [scripts/attack-bench-phase5.ps1](../../scripts/attack-bench-phase5.ps1).
  - Docs: [docs/PACKAGING.md](../PACKAGING.md) (incl. Combined Phase 5 Manual Checklist), [docs/UPDATER.md](../UPDATER.md), [docs/SECURITY_MODEL.md](../SECURITY_MODEL.md), [README.md](../../README.md) (`Shipping your app`), [CHANGELOG.md](../../CHANGELOG.md).
- **Pass Cases:**
  - `cargo fmt --all --check` → exit `0`.
  - `cargo clippy --workspace -- -D warnings` (with MSVC `Hostx86\x64` PATH/LIB + `+crt-static`) → exit `0` (`0` warnings).
  - `cargo test -p wavical-launcher -p wavical-config -p wavical-ipc -p wavical-protocol` → **55+1** (`wavical-config`), **108** (`wavical-ipc`), **9** (`wavical-launcher`), **42** (`wavical-protocol`) all passed.
  - `.\scripts\attack-bench-phase5.ps1` → **7/7** automated launcher attack cases passed (planted `version.dll`, junction in `versions\`, `current` = `..\..\evil` / `C:\Windows\System32` / `\\server\share\evil`, tampered `index.html`, tampered shell).
  - **Mutation proofs:** Disabling pointer-traversal check (`updater_launch.rs`), shell SHA-256 check (`wavical-launcher`), and asset SHA-256 check (`wavical-launcher`) each caused the matching test to fail, then passed after restore.
- **Blocked / Manual on VM:**
  - `cargo test -p wavical-audit -- --include-ignored` & `package_tests` execution (including dev-shell exclusion, signature verification, and HKCU-only mutation proofs) blocked at link by `LNK1181: legacy_stdio_definitions.lib`.
  - Installer-in-`Downloads\` (`version.dll` + `App & Test (日本語)`), running-app upgrade/uninstall, 2nd-user ACL write test, and leftover-diff check require VM with MSVC CRT + `makensis.exe`.

---

## How to Unblock & Run Everything Cleanly

1. **Fix MSVC C++ `x64` CRT on this machine (or use a clean Windows VM / GitHub Actions `windows-latest`):**
   - Open **Visual Studio Installer** → **Modify** → ensure **Desktop development with C++** is installed with **MSVC v143/v145 - VS C++ x64/x86 build tools** and **Windows 11 SDK** (provides `link.exe`, `msvcrt.lib`, and `legacy_stdio_definitions.lib`).
   - Install **NSIS** (`winget install NSIS.NSIS`); `.lnk` `AppUserModelID` uses NSIS's built-in `Win\COM.nsh`, `Win\Propkey.nsh`, and `System` plugin with no external DLLs.
2. **Run full Rust test & audit suite (from Developer PowerShell for VS):**
   ```powershell
   cargo fmt --all --check
   cargo clippy --workspace -- -D warnings
   cargo test --workspace
   cargo test -p wavical-audit -- --include-ignored
   ```
3. **Build release binaries & run WP6 VM E2E:**
   ```powershell
   cargo build --release -p wavical-cli -p wavical-launcher -p wavical-shell
   powershell -ExecutionPolicy Bypass -File .\scripts\e2e-phase5-vm.ps1 -Unsigned -WavicalBin .\target\release\wavical.exe
   ```
4. **Package & run WP7 Benchmark (in elevated PowerShell with `EmptyStandbyList.exe` for cold-cache clearing):**
   ```powershell
   .\benchmarks\package-all.ps1
   .\benchmarks\run.ps1 -Runs 10 -InstallApps -OutputPath .\benchmarks\results.json
   ```
5. **Run WP8 Attack Bench against the built installer:**
   ```powershell
   .\scripts\attack-bench-phase5.ps1 -InstallerExe .\out\<appId>-<version>-setup-UNSIGNED.exe
   ```
