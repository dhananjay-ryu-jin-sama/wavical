# Audit Report A10: Release Candidate Artifact (`wavical-1.2.2.tgz`)

- **Target Artifact:** `wavical-1.2.2.tgz` (packed cleanly from commit `c111dab`; `12,425,135` bytes; tarball SHA-256 `2b2ed6d0b8ba32343453cb3bb68cd72bce0f09169b15bfce1bccd82b7c7280c3`)
- **Registry Context:** `wavical@1.2.1` is published on npm; `wavical@1.2.2` is audited and ready for `git tag v1.2.2` + `npm publish --access=public`.
- **Mode:** AUDIT ONLY (inspection of unpacked `.tgz`, binary string scan, README config & audit validation, offline & online F6 reference-app E2E, built-app checks, and package hygiene)
- **Date:** 2026-12-01

---

## 1. Summary Table

| # | Audit Item | Status | Summary |
|---|---|---|---|
| 1 | Tarball unpack & `bin/checksums.txt` | **PASS** | All 10 files unpacked cleanly; `bin/checksums.txt` matches all 3 `.exe` SHA-256 hashes verbatim. |
| 2 | Provenance (`--version`, clean build commit) | **PASS** | All 3 binaries report `1.2.2 (c111dab)` (`dirty=false`). Ready for `git tag v1.2.2` + `npm publish --access=public`. |
| 3 | Not stale (`npm pack wavical@1.2.1`) | **PASS** | All 3 binaries differ from `wavical@1.2.1` (`c2fca0f8...`, `00baf2ba...`, `ecdf569b...`). |
| 4 | Features present & shell isolation | **PASS** | CLI `--help` lists all 18 subcommands (`+ help`); `wavical-shell.exe` excludes all dev, CDP, probe, and `test-hooks` flags/markers; `wavical-shell-dev.exe` keeps `--remote-debugging-port` and excludes all `--test-proxy`, `--test-spki`, `test-hooks`, and `test-probe` flags/markers. |
| 5 | Docs vs binary (`README.md` & `CHANGELOG.md`) | **PASS** | `README.md` (`18,350` bytes, standard Markdown without GitHub-only alerts) and `CHANGELOG.md` (`8,812` bytes) present and non-empty; 0 CLI/flag parity mismatches; all `README.md` ```javascript config blocks validate cleanly via `wavical_config::validate_config`. |
| 6 | Install test & F6 reference-app harness | **PASS** | `npm install wavical-1.2.2.tgz` succeeded; `verify-package.js` offline F6 E2E passed **7/7** and `e2e-reference-app.js --online` passed **7/7**. |
| 7 | Built-app check (`build*` outputs) | **PASS** | `build --allow-open`, `build-safe`, and `build-ultra-safe` emit valid `wavical-manifest.json` modes and exclude all `wavical-shell*.exe` binaries. |
| 8 | Package hygiene | **PASS** | Exactly 10 files (`LICENSE-APACHE`, `LICENSE-MIT` present, `Copyright (c) 2026 Dhananjay`), 0 source maps/`.env`/fixtures/private keys, 12.4 MB packed / 28.4 MB unpacked. |

---

## 2. Detailed Evidence

### Item 1: Unpack & Checksums — **PASS**

| File | Size (bytes) | SHA-256 |
|---|---:|---|
| `CHANGELOG.md` | 8,812 | `0c1f01145e11382cf22ca57860119ab35b87e333ed41b402c75bbc0a18847bce` |
| `LICENSE-APACHE` | 11,228 | `b1ba7e18b7f0c63fb8d02697490f19e942b123ce71dd58621e641fddb4dd7b43` |
| `LICENSE-MIT` | 1,066 | `6238e0d06853947010738e65a7837c054e1634f794942b07181e88074ba0c13f` |
| `README.md` | 18,350 | `f4c2acdd617c688cad18baa03921cdf1322aa5e00a8c94ae313b7c0549d3ebb9` |
| `bin/checksums.txt` | 250 | `defecee50751ca4a5432fafa46a99fc9125d16b0353f02cac995516d27dddeb9` |
| `bin/wavical-shell-dev.exe` | 8,186,368 | `75535c6e6035c0ac0f583cc8e8110e1b8e764aaccf3cb663e2fa522974aefbf6` |
| `bin/wavical-shell.exe` | 7,920,640 | `678fac52072ad528d8beafa6971b4c159bd9b849cfac2b01409997c9c7980b98` |
| `bin/wavical.exe` | 12,217,344 | `24939acc790e7637db503cf09e7161844e57c7282b8debd471fa1e82749295e3` |
| `bin/wavical.js` | 2,005 | `3d897cacac3c0bf0f47ef4f92440a541ac6482f74a3a3c78dab4e51de968b359` |
| `package.json` | 1,767 | `092c50cf359d31f7cd5a2773fcda711a0546146ab7b68a937b638b1de34aeec0` |

### Item 2: Provenance — **PASS**
- Unpacked binary `--version` outputs:
  - `wavical 1.2.2 (c111dab)`
  - `wavical-shell 1.2.2 (c111dab)`
  - `wavical-shell-dev 1.2.2 (c111dab)`
- `prepack.js` skips rebuilding when `npm_command === "publish"`, preserving these exact A10-audited binaries when running `npm publish --access=public`.

### Item 4: Shell & Test-Hook Isolation — **PASS**
- `bin/wavical-shell.exe`:
  - `--help` contains `--network-mode`, `--remote-url`; excludes `--dev`, `--dev-url`, `--record`, `--listen-stdin`, `--remote-debugging-port`, `--probe-port-file`, `--test-proxy`, `--test-spki`.
  - Binary scan confirms `WAVICAL_DEV_SHELL_CHANNEL_V1_MARKER=false`, `WAVICAL_DEV_SESSION_TOKEN=false`, `WAVICAL_TEST_PROBE_V1_MARKER=false`, `WAVICAL_TEST_HOOKS_V1_MARKER=false`, `--test-proxy=false`, `--test-spki=false`, `WAVICAL_DEV_TEST_PROXY=false`, `WAVICAL_DEV_TEST_SPKI=false`, `--ignore-certificate-errors-spki-list=false`.
- `bin/wavical-shell-dev.exe`:
  - `--help` retains `--remote-debugging-port` and excludes `--test-proxy` and `--test-spki`.
  - Binary scan confirms `WAVICAL_DEV_SHELL_CHANNEL_V1_MARKER=true`, `WAVICAL_DEV_SESSION_TOKEN=true`, `--remote-debugging-port=true`, and `WAVICAL_TEST_HOOKS_V1_MARKER=false`, `WAVICAL_TEST_PROBE_V1_MARKER=false`, `--test-proxy=false`, `--test-spki=false`, `WAVICAL_DEV_TEST_PROXY=false`, `WAVICAL_DEV_TEST_SPKI=false`, `--ignore-certificate-errors-spki-list=false`.

### Item 6: F6 Reference-App E2E — **PASS (7/7 offline, 7/7 online)**
- Offline (`node scripts/verify-package.js --tarball wavical-1.2.2.tgz`, using `target/dev-shell-test-hooks` for `dev`/`dev-safe` and shipped `wavical-shell-dev.exe` for `dev-ultra-safe`):
  - `cli: npx wavical --version matches tarball version`: PASS (14,520 ms)
  - `dev (open) + hot reload (offline)`: PASS (15,345 ms)
  - `dev-safe (offline)`: PASS (6,971 ms)
  - `dev-ultra-safe (offline)`: PASS (5,480 ms)
  - `build --allow-open (offline)`: PASS (13,171 ms)
  - `build-safe (offline)`: PASS (6,887 ms)
  - `build-ultra-safe (offline)`: PASS (5,686 ms)
- Online (`node scripts/e2e-reference-app.js --tarball wavical-1.2.2.tgz --online`, using shipped `wavical-shell-dev.exe` for all dev modes):
  - `cli: npx wavical --version matches tarball version`: PASS (13,206 ms)
  - `dev (open) + hot reload (online)`: PASS (11,550 ms)
  - `dev-safe (online)`: PASS (9,845 ms)
  - `dev-ultra-safe (online)`: PASS (5,090 ms)
  - `build --allow-open (online)`: PASS (8,330 ms)
  - `build-safe (online)`: PASS (10,367 ms)
  - `build-ultra-safe (online)`: PASS (5,537 ms)

---

## 3. Verdict

**PASS — READY FOR TAG + PUBLISH:** All technical, security, license, README/docs, and offline/online F6 E2E checks pass on clean `wavical-1.2.2.tgz` (`c111dab`). Run `git tag v1.2.2` followed by `npm publish --access=public`.
