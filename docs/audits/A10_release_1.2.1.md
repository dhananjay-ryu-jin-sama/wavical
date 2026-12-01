# Audit Report A10: Release Candidate Artifact (`wavical-1.2.1.tgz`)

- **Target Artifact:** `wavical-1.2.1.tgz` (packed cleanly from commit `678d849` / tag `v1.2.1`; `12,425,259` bytes; tarball SHA-256 `af4d9141b03687d8882bc41f789cc7f805bbd2f367262e4ddb59d5b54fd0d804`)
- **Registry Context:** `wavical@1.2.1` published on npm (`2026-12-01`).
- **Mode:** AUDIT ONLY (inspection of unpacked `.tgz`, binary string scan, README config validation, offline & online F6 reference-app E2E, built-app checks, and package hygiene)
- **Date:** 2026-12-01

---

## 1. Summary Table

| # | Audit Item | Status | Summary |
|---|---|---|---|
| 1 | Tarball unpack & `bin/checksums.txt` | **PASS** | All 10 files unpacked cleanly; `bin/checksums.txt` matches all 3 `.exe` SHA-256 hashes verbatim. |
| 2 | Provenance (`--version`, git tag, clean tree) | **PASS** | All 3 binaries report `1.2.1 (678d849)` (clean commit, `v1.2.1` tag). |
| 3 | Not stale (`npm pack wavical@1.2.0`) | **PASS** | All 3 binaries differ from `wavical@1.2.0` (`4fcf9eed...`, `33b7fdba...`, `012586fa...`). |
| 4 | Features present & shell isolation | **PASS** | CLI `--help` lists all 18 subcommands (`+ help`); `wavical-shell.exe` excludes all dev, CDP, probe, and `test-hooks` flags/markers; `wavical-shell-dev.exe` keeps `--remote-debugging-port` and excludes all `--test-proxy`, `--test-spki`, `test-hooks`, and `test-probe` flags/markers. |
| 5 | Docs vs binary (`README.md` & `CHANGELOG.md`) | **PASS** | 0 CLI/flag parity mismatches; all `README.md` ```javascript config blocks validate cleanly via `wavical_config::validate_config`. |
| 6 | Install test & F6 reference-app harness | **PASS** | `npm install wavical-1.2.1.tgz` succeeded; `verify-package.js` offline F6 E2E passed **7/7** and `e2e-reference-app.js --online` passed **7/7**. |
| 7 | Built-app check (`build*` outputs) | **PASS** | `build --allow-open`, `build-safe`, and `build-ultra-safe` emit valid `wavical-manifest.json` modes and exclude all `wavical-shell*.exe` binaries. |
| 8 | Package hygiene | **PASS** | Exactly 10 files (`LICENSE-APACHE`, `LICENSE-MIT` present, `Copyright (c) 2026 Dhananjay`), 0 source maps/`.env`/fixtures/private keys, 12.4 MB packed / 28.4 MB unpacked. |

---

## 2. Detailed Evidence

### Item 1: Unpack & Checksums — **PASS**

| File | Size (bytes) | SHA-256 |
|---|---:|---|
| `CHANGELOG.md` | 7,985 | `2a36ad60296a6dbbe16d5f9f47c092cc84803a5df9610ac7ef2f1de5b0407ae8` |
| `LICENSE-APACHE` | 11,228 | `b1ba7e18b7f0c63fb8d02697490f19e942b123ce71dd58621e641fddb4dd7b43` |
| `LICENSE-MIT` | 1,066 | `6238e0d06853947010738e65a7837c054e1634f794942b07181e88074ba0c13f` |
| `README.md` | 17,222 | `18533494d1ed4c3d15033b1d52e6345e9bd207cce9b9373de39239668ee00e0d` |
| `bin/checksums.txt` | 250 | `46509cb9ee2d8bf0486b5db3d9766897f2f0c174c1b67affaa5b01ec200d9539` |
| `bin/wavical-shell-dev.exe` | 8,188,416 | `ecdf569b9df5429cba7ed36896619856009576e27b23b9c1d80114a1fa5d6144` |
| `bin/wavical-shell.exe` | 7,922,176 | `00baf2bacefdae5abb97c41e98a76e7b6d842dff1a6ec369141788a71451083f` |
| `bin/wavical.exe` | 12,217,856 | `c2fca0f885fff61e43e2fc56e9b8379d7320f9594b02b90efa1f88893a3a67fe` |
| `bin/wavical.js` | 2,005 | `3d897cacac3c0bf0f47ef4f92440a541ac6482f74a3a3c78dab4e51de968b359` |
| `package.json` | 1,767 | `e9f148a06450ea1ac6d0974e1cf08ad669b1e0ec6e2161941645aff79366733e` |

### Item 2: Provenance — **PASS**
- Unpacked binary `--version` outputs:
  - `wavical 1.2.1 (678d849)`
  - `wavical-shell 1.2.1 (678d849)`
  - `wavical-shell-dev 1.2.1 (678d849)`
- Published `wavical@1.2.1` tarball on npm matches all three SHA-256 hashes verbatim.

### Item 4: Shell & Test-Hook Isolation — **PASS**
- `bin/wavical-shell.exe`:
  - `--help` contains `--network-mode`, `--remote-url`; excludes `--dev`, `--dev-url`, `--record`, `--listen-stdin`, `--remote-debugging-port`, `--probe-port-file`, `--test-proxy`, `--test-spki`.
  - Binary scan confirms `WAVICAL_DEV_SHELL_CHANNEL_V1_MARKER=false`, `WAVICAL_DEV_SESSION_TOKEN=false`, `WAVICAL_TEST_PROBE_V1_MARKER=false`, `WAVICAL_TEST_HOOKS_V1_MARKER=false`, `--test-proxy=false`, `--test-spki=false`, `WAVICAL_DEV_TEST_PROXY=false`, `WAVICAL_DEV_TEST_SPKI=false`, `--ignore-certificate-errors-spki-list=false`.
- `bin/wavical-shell-dev.exe`:
  - `--help` retains `--remote-debugging-port` and excludes `--test-proxy` and `--test-spki`.
  - Binary scan confirms `WAVICAL_DEV_SHELL_CHANNEL_V1_MARKER=true`, `WAVICAL_DEV_SESSION_TOKEN=true`, `--remote-debugging-port=true`, and `WAVICAL_TEST_HOOKS_V1_MARKER=false`, `WAVICAL_TEST_PROBE_V1_MARKER=false`, `--test-proxy=false`, `--test-spki=false`, `WAVICAL_DEV_TEST_PROXY=false`, `WAVICAL_DEV_TEST_SPKI=false`, `--ignore-certificate-errors-spki-list=false`.

### Item 6: F6 Reference-App E2E — **PASS (7/7 offline, 7/7 online)**
- Offline (`node scripts/verify-package.js --tarball wavical-1.2.1.tgz`, using `target/dev-shell-test-hooks` for `dev`/`dev-safe` and shipped `wavical-shell-dev.exe` for `dev-ultra-safe`):
  - `cli: npx wavical --version matches tarball version`: PASS (15,696 ms)
  - `dev (open) + hot reload (offline)`: PASS (13,258 ms)
  - `dev-safe (offline)`: PASS (6,274 ms)
  - `dev-ultra-safe (offline)`: PASS (4,974 ms)
  - `build --allow-open (offline)`: PASS (14,625 ms)
  - `build-safe (offline)`: PASS (7,556 ms)
  - `build-ultra-safe (offline)`: PASS (5,100 ms)
- Online (`node scripts/e2e-reference-app.js --tarball wavical-1.2.1.tgz --online`, using shipped `wavical-shell-dev.exe` for all dev modes):
  - `cli: npx wavical --version matches tarball version`: PASS (17,433 ms)
  - `dev (open) + hot reload (online)`: PASS (13,573 ms)
  - `dev-safe (online)`: PASS (11,778 ms)
  - `dev-ultra-safe (online)`: PASS (5,752 ms)
  - `build --allow-open (online)`: PASS (9,142 ms)
  - `build-safe (online)`: PASS (10,667 ms)
  - `build-ultra-safe (online)`: PASS (6,218 ms)

---

## 3. Verdict

**PASS:** Clean `678d849` (`v1.2.1`) tarball `wavical-1.2.1.tgz` verified across all technical, security, license, docs, and E2E checks.
