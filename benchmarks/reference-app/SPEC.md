# Neutral Reference App Specification (`FieldNote`)

- **App Name:** `FieldNote`
- **App ID:** `bench-fieldnote`
- **Version:** `1.0.0`
- **Publisher:** `BenchLab` (neutral placeholder; no real company branding)
- **Window:** `960 × 680`, title `FieldNote — Reference Benchmark`

## Feature Set (Identical Across Wavical, Electron, and Tauri)

1. **Three Pages (HTML views with shared navigation):**
   - `index.html` (**Overview**): Displays app status, formats current timestamp with the CDN library, performs an initial `fetch()` to the local test API (`http://127.0.0.1:18420/api/items`), and posts `first_paint` and `interactive` performance marks to `http://127.0.0.1:18420/api/mark`.
   - `data.html` (**API Feed**): Fetches `http://127.0.0.1:18420/api/items`, renders the returned items table, and formats timestamps using `dayjs`.
   - `tools.html` (**Native Tools**): Provides two native OS actions:
     - **Open File Dialog** (filters: `.txt`, `.md`, `.json`) displaying the selected file name/status.
     - **Send Notification** (`title: "FieldNote"`, `body: "Benchmark notification test"`).
2. **One CDN Library:**
   - `https://cdn.jsdelivr.net/npm/dayjs@1.11.13/dayjs.min.js` (pinned exact version `1.11.13`).
3. **One Local Test API Fetch:**
   - `GET http://127.0.0.1:18420/api/items` (served by `benchmarks/test-api-server.js`).
   - `POST http://127.0.0.1:18420/api/mark` (used by `run.ps1` to record `first_paint` and `interactive` timestamps without framework-specific stdout/CDP hooks).
4. **Identical Assets:**
   - `index.html`, `data.html`, `tools.html`, `styles.css`, `app.js`, `icon.png`, and `icon.ico` are byte-for-byte identical across all three implementations.
   - Only `bridge.js` differs per framework to adapt the native file-open dialog and native notification API.

## Documented Unavoidable Framework Differences

| Area | Wavical | Electron (`45.7.0`) | Tauri (`2.13.1`) |
|---|---|---|---|
| **Web Engine** | OS WebView2 (Edge/Chromium) | Bundled Chromium (M156) + Node.js (`v24.22.0+`) | OS WebView2 (Edge/Chromium) |
| **Native Bridge (`bridge.js`)** | `window.wavical.invoke('dialog.openFile' / 'notify.send')` | `contextBridge` (`window.benchBridge.openFileDialog` / `sendNotification` via `ipcRenderer.invoke`) | `window.__TAURI__.dialog.open` / `window.__TAURI__.notification.sendNotification` |
| **File Open Return Value** | Returns `{ cancelled, grantId, fileName }` (opaque grant model; path is not exposed to webview) | Returns `{ cancelled, fileName, filePath }` via `dialog.showOpenDialog` | Returns `{ cancelled, fileName, filePath }` via `plugin-dialog` |
| **Security Policy** | `safe` mode with `wavical.allowlist.json` (`cdn.jsdelivr.net` + `localExceptions` for `http://127.0.0.1:18420`) | `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true` | Tauri `capabilities/default.json` (`core:default`, `dialog:allow-open`, `notification:allow-notify`) |
| **Windows Installer** | NSIS (`wavical package --unsigned`, per-user `$LOCALAPPDATA\Programs\bench-fieldnote`) | NSIS via `electron-builder` (`perMachine: false`, `$LOCALAPPDATA\Programs\FieldNote`) | NSIS via `tauri-bundler` (`installMode: currentUser`, `$LOCALAPPDATA\FieldNote`) |
