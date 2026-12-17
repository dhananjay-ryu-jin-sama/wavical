# Wavical Phase 5 Benchmark (Wavical vs. Electron vs. Tauri)

**Status:** Pending user benchmark run (results table intentionally empty until `benchmarks/results.json` is provided).

---

## 1. Machine Specification (Template)

Fill in from `benchmarks/results.json` (`machine` object) after running on the target Windows machine:

| Parameter | Value |
|---|---|
| **Device Model** | *\<fill from target machine\>* |
| **Processor (CPU)** | *\<fill from `machine.cpu`\>* |
| **System Memory (RAM)** | *\<fill from `machine.totalRamGB`\>* |
| **Storage** | *\<fill from target machine\>* |
| **Operating System & Build** | *\<fill from `machine.os` / `machine.osBuild`\>* |
| **WebView2 Runtime Version** | *\<fill from target machine\>* |
| **Standby Cache Cleared?** | *\<fill from `standbyCacheCleared`\>* |

---

## 2. Tool & Framework Versions

| Component | Version |
|---|---|
| **Wavical** | `1.2.2` (Phase 5 packaging) |
| **Electron** | `45.7.0` (`electron-builder` `26.18.0`) |
| **Tauri** | `2.13.1` (`@tauri-apps/cli@2.13.1`, `@tauri-apps/api@2.13.0`, `@tauri-apps/plugin-dialog@2.9.0`, `@tauri-apps/plugin-notification@2.8.1`) |
| **Rust / Cargo** | `rustc 1.99.0` / `cargo 1.99.0` |
| **Node.js / npm** | `v26.13.0` / `11.20.0` |
| **CDN Library** | `dayjs@1.11.13` (`https://cdn.jsdelivr.net/npm/dayjs@1.11.13/dayjs.min.js`) |

---

## 3. Reference Application & Method

- **App Spec:** [benchmarks/reference-app/SPEC.md](../benchmarks/reference-app/SPEC.md) (`FieldNote`, neutral 3-page desktop app with identical HTML/CSS/JS/icons across all three frameworks).
- **Capabilities Exercised:** 3 HTML pages (`index.html`, `data.html`, `tools.html`), 1 pinned CDN script (`dayjs@1.11.13`), 1 `fetch()` to local test API (`http://127.0.0.1:18420/api/items`), 1 native file-open dialog, and 1 native OS notification.
- **Cold-Run Cache Clearing (per WP1):** Before each cold run, `benchmarks/run.ps1` invokes `EmptyStandbyList.exe standbylist` (when running elevated with `EmptyStandbyList.exe` on `PATH` or `C:\Tools\`) followed by a 3-second settle pause.
- **Startup Marks:** `benchmarks/test-api-server.js` records high-resolution `t0` right before `Start-Process`. The page posts `first_paint` on initial `requestAnimationFrame` and `interactive` once DOM, `dayjs`, and initial `/api/items` fetch complete.
- **Idle Memory (60 s):** After 60 seconds idle, `benchmarks/run.ps1` walks the full process tree from the launched PID (`Win32_Process`) and sums `WorkingSet64` and `PrivateMemorySize64`.
- **Sample Size:** `10` runs per framework (`-Runs 10`), reporting **median (min / max)**.

---

## 4. Exact Commands

### A. Build & Package All Three Apps
```powershell
.\benchmarks\package-all.ps1
```

### B. Run Benchmark Suite (Elevated PowerShell Recommended for Standby Cache Clearing)
```powershell
.\benchmarks\run.ps1 -Runs 10 -InstallApps -OutputPath .\benchmarks\results.json
```

---

## 5. Results (Empty — Fill Only from `benchmarks/results.json`)

| Metric | Wavical | Electron (`45.7.0`) | Tauri (`2.13.1`) | Notes |
|---|---|---|---|---|
| **Installer Size (MB)** | | | | |
| **Installed Folder Size (MB)** | | | | |
| **Idle Working Set @ 60s (MB) — median (min / max)** | | | | |
| **Idle Private Bytes @ 60s (MB) — median (min / max)** | | | | |
| **Cold Start to First Paint (ms) — median (min / max)** | | | | |
| **Time to Interactive (ms) — median (min / max)** | | | | |

---

## 6. Notes Where Wavical Loses

*\<To be filled strictly from measured `benchmarks/results.json` after execution.\>*
