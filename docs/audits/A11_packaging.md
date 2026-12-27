# Audit Report A11: Phase 5 Packaging & Distribution

- **Target:** Phase 5 packaging pipeline (`wavical package`, `wavical-launcher`, NSIS installer, code signing, update payload, WP7 benchmark, WP8 attack bench & mutation proofs)
- **Baseline Commit:** `47adb09` (`1.3.4 - add phase 5 packaging, distribution, and updater launch support`)
- **Date:** 2026-12-17
- **Host Environment Limitations:**
  - Visual Studio `14.52.37025\lib\x64` on this host lacks `msvcrt.lib` and `legacy_stdio_definitions.lib` for `x64` (using `vcvarsx86_amd64.bat` + `RUSTFLAGS="-C target-feature=+crt-static"` builds and tests `wavical-launcher`, `wavical-config`, `wavical-ipc`, and `wavical-protocol`, but `wavical-cli` fails at link with `LNK1181: cannot open input file 'legacy_stdio_definitions.lib'` via `aws-lc-sys` / `libsqlite3-sys`).
  - `bin/wavical.exe` (`01-12-2026`) is pre-Phase-5 `1.2.2` and lacks `package`, `sign`, `verify-signature`, and `app` config support.
  - NSIS (`makensis.exe`) is not installed on this host, and no clean Windows VM was available.

---

## 1. PASS / FAIL Summary Table

| # | Audit Item | Status | Evidence |
|---|---|---|---|
| 1 | Drift (Plan ↔ Code, Commands, Config, Deps) | **PASS (with minor drift)** | `package`, `sign`, `verify-signature`, `app.*`, `updater.portable`, `#![forbid(unsafe_code)]`, `winresource 0.1.34`, `winsafe 0.0.29`, `windows-registry 0.100.0` match plan/decisions. Minor drift: `package.rs` does not emit launcher binary in `update/<version>.zip`, and `wavical.config.js` has no expected `mode` field. |
| 2 | Package Outputs (Unpack, SHA-256, Signing, Hygiene) | **NOT RUN (Code Audited)** | `package.rs` / `codesign.rs` / `lib.rs` enforce production-only shell markers, `-UNSIGNED` labelling, and key hygiene; live `wavical package` output unpacking & `signtool`/`verify-signature` blocked by `LNK1181` on `wavical-cli` and missing `makensis.exe`. |
| 3 | Layout & Updater Round-Trip | **PARTIAL PASS** | Code layout matches Plan §1.2 and `updater.rs` expectations; `wavical-ipc` (108/108), `wavical-protocol` (42/42), and `wavical-launcher` (9/9) passed. Live `package_tests` blocked by `LNK1181`. |
| 4 | Launcher Attacks (WP8 Task 1 Re-run) | **PASS** | Built fresh `target\release\wavical-launcher.exe`; re-ran `scripts/attack-bench-phase5.ps1`: **7/7** automated launcher attacks passed. `cargo test -p wavical-launcher`: **9/9** passed (`median=56 ms`). |
| 5 | Installer (Per-user, Silent, Upgrade, Uninstall Diff) | **NOT RUN (Code Audited)** | `nsis.rs` enforces `RequestExecutionLevel user`, `$LOCALAPPDATA\Programs\<appId>`, 200-char limit, `/S`, `/REMOVE_DATA=1`, HKCU-only keys, and `!uninstfinalize`. **Finding:** `apply_installer_handoff` does not save `current` to `previous` before overwriting `current`. VM execution not run. |
| 6 | Update Path (Tamper, Wrong Key, Crash, Self-Update) | **NOT RUN (Unit-Tested)** | `wavical-ipc` (108/108) and `wavical-launcher` (9/9) unit/integration tests pass for 2-strike rollback and launcher self-replace. Full VM E2E (`e2e-phase5-vm.ps1`) not run. |
| 7 | Benchmark Honesty (`BENCHMARK.md` vs Raw JSON) | **PASS (Pending Run)** | `benchmarks/results.json` does not exist; `docs/BENCHMARK.md` honestly leaves results empty. Pinned versions match `electron/package.json` and `tauri/package.json`; `benchmarks/run.ps1` implements reproducible >=10-run method. |
| 8 | Mutation Proofs (WP8 Task 4) | **PARTIAL PASS (2 Survivors)** | Ran `cargo mutants` on `wavical-launcher` (`validate_updater_layout`): **8 caught, 2 survived** (lines 137 & 150 `\|\|` -> `&&` in `validate_updater_layout`, indicating missing junction tests on `updater/` and `updater/versions/`). `wavical-cli` mutation proofs blocked by `LNK1181`. |

---

## 2. Findings by Severity

### Medium
1. **Installer upgrade handoff does not update `updater/previous` (`crates/wavical-launcher/src/lib.rs:609-620`)**
   - `apply_installer_handoff` validates `new_version` and writes `updater/current`, but unlike `apply_pending_update_state` (`crates/wavical-ipc/src/updater_launch.rs:173-181`), it does not copy the prior `current` version into `updater/previous`.
   - On the next launch, `cleanup_after_successful_start` (`crates/wavical-launcher/src/lib.rs:491-522`) deletes any version directory that is neither `current` nor `previous`, removing the just-upgraded-from version and preventing rollback to it.
2. **2 Mutation Survivors in `validate_updater_layout` (`crates/wavical-launcher/src/lib.rs:137, 150`)**
   - `cargo mutants` survivors:
     - `crates/wavical-launcher/src/lib.rs:137:48: replace || with && in validate_updater_layout`
     - `crates/wavical-launcher/src/lib.rs:150:52: replace || with && in validate_updater_layout`
   - `test_junction_escape_in_versions_refused` tests a junction inside `versions/` (`versions/2.0.0`), but no test places a junction/symlink at `updater/` or `updater/versions/` itself.

### Low / Informational
3. **`wavical package` does not populate `launcherExe` / `launcherSha256` for launcher self-update (`crates/wavical-cli/src/package.rs:440-442`)**
   - `package.rs` hardcodes `launcher_version: Some(1)`, `launcher_exe: None`, `launcher_sha256: None`, and `update/<version>.zip` only archives `versions/<version>/`. Triggering `maybe_self_replace_launcher` in a real update requires manually bundling the launcher binary and editing `package.json`.
4. **`package.rs` copies `dist/` verbatim without re-filtering `.env*` or `*.map` (`crates/wavical-cli/src/package.rs:154-207`)**
   - `wavical build*` (`copy_and_hash_assets_filtered`) excludes `.env*` and `*.map`, so normal builds are clean, but `copy_dir_safely` in `package.rs` does not independently reject `.env*` or `*.map` if manually placed in `dist/`.
5. **WebView2 bootstrapper Authenticode check uses substring match on `Subject` (`crates/wavical-cli/src/nsis.rs:194`)**
   - Checks `$sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation'`. While `Status -eq 'Valid'` enforces a trusted Windows Authenticode chain, matching exact `CN=Microsoft Corporation` or root/EKU is tighter.
6. **Plan §1.3 minor drift (`crates/wavical-cli/src/package.rs:302-325, 511`)**
   - `wavical.config.js` has no expected `mode` field, so `package.rs` validates `manifest.mode` (`open | safe | ultra-safe`) and checks conflict with `window.remoteUrl` rather than comparing against a config-level mode. Also, `--unsigned` writes `out/update/manifest-UNSIGNED.json` (Plan §1.3 says `manifest.json`).

---

## 3. Detailed Verification Evidence

### Commands Executed & Observed Results
1. `cargo fmt --all --check` → **EXIT 0** (0 formatting issues).
2. `cmd /c "call \"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsx86_amd64.bat\" >nul && set RUSTFLAGS=-C target-feature=+crt-static && cargo test -p wavical-launcher -- --nocapture"` → **EXIT 0** (`launcher_tests`: **9 passed, 0 failed**; `LAUNCHER_OVERHEAD_MS median=56 min=38 max=116`).
3. `cmd /c "call \"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsx86_amd64.bat\" >nul && set RUSTFLAGS=-C target-feature=+crt-static && cargo test -p wavical-ipc -p wavical-config -p wavical-protocol"` → **EXIT 0** (`wavical-config`: **55 + 1 passed**; `wavical-ipc`: **108 passed**; `wavical-protocol`: **42 passed**).
4. `powershell -ExecutionPolicy Bypass -File .\scripts\attack-bench-phase5.ps1 -LauncherBin .\target\release\wavical-launcher.exe -ShellBin .\bin\wavical-shell.exe` → **EXIT 0** (**7/7 automated launcher attacks PASS**; 3 installer/multi-user cases `[MANUAL]`):
   - `Planted version.dll next to launcher` → `ExitCode=1` (**PASS**)
   - `Junction swapped into versions\` → `ExitCode=1` (**PASS**)
   - `current pointer = '..\..\evil'` → `ExitCode=1` (**PASS**)
   - `current pointer = 'C:\Windows\System32'` → `ExitCode=1` (**PASS**)
   - `current pointer = '\\server\share\evil'` → `ExitCode=1` (**PASS**)
   - `Tampered asset (index.html)` → `ExitCode=1` (**PASS**)
   - `Tampered shell binary` → `ExitCode=1` (**PASS**)
5. `cargo mutants -p wavical-launcher -F "verify_version_dir|validate_updater_layout|resolve_and_verify_launch|maybe_self_replace_launcher|apply_installer_handoff" --no-times` → **8 caught, 2 survived** (cancelled after 10 mutants evaluated due to ~25s/mutant runtime).
6. `cargo build --release -p wavical-launcher && cargo build --release -p wavical-cli --bin wavical` → `wavical-launcher` succeeded; `wavical-cli` failed at link with `LNK1181: cannot open input file 'legacy_stdio_definitions.lib'`.

---

## 4. NOT RUN List (With Exact Commands)

Run these on a clean Windows 10/11 VM with complete **Desktop development with C++** (MSVC `x64` CRT libs), standard **NSIS** (`makensis.exe`, using built-in `Win\COM.nsh`/`Win\Propkey.nsh`/`System` plugin), and **`signtool.exe`**:

1. **Build release binaries & run `wavical-cli` / `wavical-audit` tests (incl. `package_tests`):**
   ```powershell
   cargo build --release -p wavical-cli -p wavical-launcher -p wavical-shell
   cargo test -p wavical-cli --test package_tests
   cargo test -p wavical-audit -- --include-ignored
   ```
2. **Audit unpacked `wavical package` outputs (SHA-256, `verify-signature`, `signtool verify /pa /v`):**
   ```powershell
   .\target\release\wavical.exe build-safe
   .\target\release\wavical.exe package
   .\target\release\wavical.exe verify-signature .\out\<appId>-<version>-setup.exe
   signtool verify /pa /v .\out\<appId>-<version>-setup.exe
   ```
3. **WP6 End-to-End VM Install → Signed Update → Tamper → Rollback → Uninstall Leftover Diff:**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\e2e-phase5-vm.ps1 -Unsigned -WavicalBin .\target\release\wavical.exe
   ```
4. **WP8 Installer Attack Bench (Downloads `version.dll`, running-app upgrade/uninstall, 2nd-user ACL):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\attack-bench-phase5.ps1 -InstallerExe .\out\<appId>-<version>-setup-UNSIGNED.exe
   ```
5. **WP7 Benchmark Execution (Elevated PowerShell with `EmptyStandbyList.exe`):**
   ```powershell
   .\benchmarks\package-all.ps1
   .\benchmarks\run.ps1 -Runs 10 -InstallApps -OutputPath .\benchmarks\results.json
   ```
6. **Remaining WP8 Mutation Proofs (`wavical-cli` `package.rs`, `codesign.rs`, `nsis.rs`):**
   ```powershell
   cargo mutants -p wavical-cli --file crates/wavical-cli/src/package.rs --file crates/wavical-cli/src/codesign.rs --file crates/wavical-cli/src/nsis.rs
   ```

---

## 5. Verdict

**CONDITIONAL / PARTIAL PASS (NOT READY FOR FINAL SIGN-OFF ON THIS HOST):**
- The **launcher security boundary** (`wavical-launcher`, `wavical-ipc`, `wavical-protocol`, `wavical-config`) is **verified** against all 7 automated WP8 attack cases and unit/integration tests, and `BENCHMARK.md` is honest and free of fabricated data.
- **Blocking gaps before final Phase 5 sign-off:**
  1. Fix the 2 **Medium** findings (`apply_installer_handoff` preserving `updater/previous`, and adding junction tests for `updater/` and `updater/versions/` to kill the 2 `cargo-mutants` survivors).
  2. Execute the **NOT RUN** VM verification commands (`wavical package` output inspection & signature verification, `e2e-phase5-vm.ps1`, `attack-bench-phase5.ps1 -InstallerExe`, `benchmarks/run.ps1`, and `wavical-cli` mutation proofs) in an environment with the full MSVC `x64` CRT and NSIS installed.
