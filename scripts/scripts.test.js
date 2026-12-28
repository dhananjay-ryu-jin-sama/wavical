"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { describe, it } = require("node:test");

const { cleanTargetDir } = require("./clean-target");
const {
  FORBIDDEN_RUSTFLAGS_ENV_VARS,
  assertNoRustflagsOverride,
  getPrepackBuildInvocations,
  prepack,
  validatePrepackBuildInvocations,
} = require("./prepack");
const { parseWorkspaceVersion, syncVersion } = require("./sync-version");
const {
  DEV_BINARY_MARKERS,
  TEST_HOOKS_BINARY_MARKERS,
  TEST_PROBE_BINARY_MARKERS,
  checkNoDynamicCrtImports,
  parseA10HashesFromMarkdown,
  readPeImports,
  verifyPackageDir,
} = require("./verify-package");

const ROOT_DIR = path.resolve(__dirname, "..");

function createFakeExecutable(filePath, nodeScriptSource) {
  if (process.platform === "win32") {
    throw new Error("createFakeExecutable requires a compiled binary on Windows");
  }
  fs.writeFileSync(filePath, `#!/usr/bin/env node\n${nodeScriptSource}\n`, {
    mode: 0o755,
  });
}

function buildFakeBinSet(
  tmp,
  binDir,
  {
    cliHelp,
    prodShellHelp,
    devShellHelp,
    prodMarker = "",
    devMarker = DEV_BINARY_MARKERS[0],
    launcherVersion = "wavical-launcher 1.2.0 (deadbee)",
    packageHelpExit = 0,
    dynamicCrtFor = [],
  }
) {
  const cliName = process.platform === "win32" ? "wavical.exe" : "wavical";
  const shellName =
    process.platform === "win32" ? "wavical-shell.exe" : "wavical-shell";
  const devShellName =
    process.platform === "win32" ? "wavical-shell-dev.exe" : "wavical-shell-dev";
  const launcherName =
    process.platform === "win32" ? "wavical-launcher.exe" : "wavical-launcher";

  const cliPath = path.join(binDir, cliName);
  const shellPath = path.join(binDir, shellName);
  const devShellPath = path.join(binDir, devShellName);
  const launcherPath = path.join(binDir, launcherName);

  if (process.platform === "win32") {
    const fakeCliRs = path.join(tmp, "fake_cli.rs");
    const fakeShellRs = path.join(tmp, "fake_shell.rs");
    const fakeDevShellRs = path.join(tmp, "fake_dev_shell.rs");
    const fakeLauncherRs = path.join(tmp, "fake_launcher.rs");

    fs.writeFileSync(
      fakeCliRs,
      `fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("wavical 1.2.0 (deadbee)");
    } else if args.len() >= 3 && args[1] == "package" && args[2] == "--help" {
        if ${packageHelpExit} != 0 {
            eprintln!("package help error");
            std::process::exit(${packageHelpExit});
        }
        println!("Usage: wavical package [OPTIONS] [DIR]");
    } else {
        println!(${JSON.stringify(cliHelp)});
    }
}\n`,
      "utf8"
    );
    fs.writeFileSync(
      fakeShellRs,
      `fn main() {
    let args: Vec<String> = std::env::args().collect();
    let _marker = ${JSON.stringify(prodMarker)};
    if !_marker.is_empty() && args.iter().any(|a| a == "--never") {
        println!("{}", _marker);
    }
    if args.iter().any(|a| a == "--version") {
        println!("wavical-shell 1.2.0 (deadbee)");
    } else {
        println!(${JSON.stringify(prodShellHelp)});
    }
}\n`,
      "utf8"
    );
    fs.writeFileSync(
      fakeDevShellRs,
      `fn main() {
    let args: Vec<String> = std::env::args().collect();
    let _marker = ${JSON.stringify(devMarker)};
    if args.iter().any(|a| a == "--never") {
        println!("{}", _marker);
    }
    if args.iter().any(|a| a == "--version") {
        println!("wavical-shell-dev 1.2.0 (deadbee)");
    } else {
        println!(${JSON.stringify(devShellHelp)});
    }
}\n`,
      "utf8"
    );
    fs.writeFileSync(
      fakeLauncherRs,
      `fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!(${JSON.stringify(launcherVersion)});
    }
}\n`,
      "utf8"
    );

    // On Windows, AV scanners may briefly hold a read lock on a freshly executed .exe;
    // renaming out of the way before rustc writes the new binary avoids transient LNK1104.
    const nonce = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    for (const p of [cliPath, shellPath, devShellPath, launcherPath]) {
      if (fs.existsSync(p)) {
        try {
          fs.renameSync(p, `${p}.old-${nonce}`);
        } catch {
          // ignore if already removed
        }
      }
    }

    const compileFake = (srcRs, outExe, key) => {
      const rustcArgs = dynamicCrtFor.includes(key)
        ? [srcRs, "-o", outExe]
        : ["-C", "target-feature=+crt-static", srcRs, "-o", outExe];
      execFileSync("rustc", rustcArgs, { stdio: "pipe" });
    };
    compileFake(fakeCliRs, cliPath, "cli");
    compileFake(fakeShellRs, shellPath, "shell");
    compileFake(fakeDevShellRs, devShellPath, "devShell");
    compileFake(fakeLauncherRs, launcherPath, "launcher");
  } else {
    createFakeExecutable(
      cliPath,
      `if (process.argv.includes('--version')) console.log('wavical 1.2.0 (deadbee)');
else if (process.argv[2] === 'package' && process.argv[3] === '--help') {
  if (${packageHelpExit} !== 0) process.exit(${packageHelpExit});
  console.log('Usage: wavical package [OPTIONS] [DIR]');
}
else console.log(${JSON.stringify(cliHelp)});`
    );
    createFakeExecutable(
      shellPath,
      `const _m = ${JSON.stringify(prodMarker)};
if (process.argv.includes('--version')) console.log('wavical-shell 1.2.0 (deadbee)');
else console.log(${JSON.stringify(prodShellHelp)});`
    );
    createFakeExecutable(
      devShellPath,
      `const _m = ${JSON.stringify(devMarker)};
if (process.argv.includes('--version')) console.log('wavical-shell-dev 1.2.0 (deadbee)');
else console.log(${JSON.stringify(devShellHelp)});`
    );
    createFakeExecutable(
      launcherPath,
      `if (process.argv.includes('--version')) console.log(${JSON.stringify(launcherVersion)});`
    );
  }

  return { cliPath, shellPath, devShellPath, launcherPath };
}

function setupTempPkgDir(tmp, { includeLicense = true } = {}) {
  const binDir = path.join(tmp, "bin");
  fs.mkdirSync(binDir, { recursive: true });
  const pkgJson = {
    name: "wavical",
    version: "1.2.0",
    bin: { wavical: "bin/wavical.js", wca: "bin/wavical.js" },
  };
  fs.writeFileSync(
    path.join(tmp, "package.json"),
    JSON.stringify(pkgJson, null, 2),
    "utf8"
  );
  fs.writeFileSync(path.join(binDir, "wavical.js"), "// wrapper\n", "utf8");
  fs.copyFileSync(path.join(ROOT_DIR, "README.md"), path.join(tmp, "README.md"));
  fs.copyFileSync(
    path.join(ROOT_DIR, "CHANGELOG.md"),
    path.join(tmp, "CHANGELOG.md")
  );
  if (includeLicense) {
    fs.copyFileSync(path.join(ROOT_DIR, "LICENSE-MIT"), path.join(tmp, "LICENSE-MIT"));
    fs.copyFileSync(path.join(ROOT_DIR, "LICENSE-APACHE"), path.join(tmp, "LICENSE-APACHE"));
  }
  return binDir;
}

describe("scripts/sync-version.js", () => {
  it("parses [workspace.package] version from Cargo.toml", () => {
    const sample = `
[workspace]
members = ["crates/a"]

[workspace.package]
version = "1.2.3"
edition = "2024"
`;
    assert.equal(parseWorkspaceVersion(sample), "1.2.3");
  });

  it("fails --check when Cargo.toml and package.json differ, and syncs when written", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-sync-test-"));
    try {
      const cargoPath = path.join(tmp, "Cargo.toml");
      const pkgPath = path.join(tmp, "package.json");

      fs.writeFileSync(
        cargoPath,
        '[workspace.package]\nversion = "1.2.0"\nedition = "2024"\n',
        "utf8"
      );
      fs.writeFileSync(
        pkgPath,
        JSON.stringify({ name: "wavical", version: "1.1.0" }, null, 2) + "\n",
        "utf8"
      );

      assert.throws(
        () =>
          syncVersion({
            rootDir: tmp,
            cargoTomlPath: cargoPath,
            packageJsonPath: pkgPath,
            check: true,
          }),
        /Version mismatch.*1\.2\.0.*1\.1\.0/
      );

      const synced = syncVersion({
        rootDir: tmp,
        cargoTomlPath: cargoPath,
        packageJsonPath: pkgPath,
        check: false,
      });
      assert.equal(synced.changed, true);
      assert.equal(synced.version, "1.2.0");

      const checked = syncVersion({
        rootDir: tmp,
        cargoTomlPath: cargoPath,
        packageJsonPath: pkgPath,
        check: true,
      });
      assert.equal(checked.changed, false);
      assert.equal(checked.version, "1.2.0");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("scripts/prepack.js", () => {
  it("builds production shell, dev shell, and launcher in separate cargo runs with separate target dirs", () => {
    const plan = getPrepackBuildInvocations();
    validatePrepackBuildInvocations(plan);

    const prod = plan.find((p) => p.binBase === "wavical-shell");
    const dev = plan.find((p) => p.binBase === "wavical-shell-dev");
    const launcher = plan.find((p) => p.binBase === "wavical-launcher");
    assert.ok(prod);
    assert.ok(dev);
    assert.ok(launcher);
    assert.ok(!prod.args.includes("dev-shell"));
    assert.ok(!prod.args.includes("wavical-shell-dev"));
    assert.ok(dev.args.includes("--features"));
    assert.ok(dev.args.includes("dev-shell"));
    assert.ok(dev.args.includes("--target-dir"));
    assert.ok(dev.args.includes("target/dev-shell"));
    assert.ok(launcher.args.includes("--release"));
    assert.ok(launcher.args.includes("--locked"));
    assert.ok(!launcher.args.includes("--features"));
  });

  it("rejects any build plan that combines wavical-shell and wavical-shell-dev in one cargo invocation", () => {
    assert.throws(
      () =>
        validatePrepackBuildInvocations([
          {
            cmd: "cargo",
            args: [
              "build",
              "--release",
              "--bin",
              "wavical-shell",
              "--bin",
              "wavical-shell-dev",
              "--features",
              "dev-shell",
            ],
          },
        ]),
      /must not be built in one cargo invocation/
    );

    assert.throws(
      () =>
        validatePrepackBuildInvocations([
          {
            cmd: "cargo",
            args: ["build", "--release", "--bin", "wavical-shell", "--features", "dev-shell"],
          },
          {
            cmd: "cargo",
            args: [
              "build",
              "--release",
              "--bin",
              "wavical-shell-dev",
              "--features",
              "dev-shell",
              "--target-dir",
              "target/dev-shell",
            ],
          },
        ]),
      /must not enable dev-shell feature/
    );
  });

  it("refuses to run prepack when RUSTFLAGS or cargo rustflags overrides are set", () => {
    for (const varName of FORBIDDEN_RUSTFLAGS_ENV_VARS) {
      assert.throws(
        () => assertNoRustflagsOverride({ [varName]: "-C opt-level=2" }),
        new RegExp(`Refusing prepack.*${varName}`)
      );
      assert.throws(
        () => assertNoRustflagsOverride({ [varName]: "" }),
        new RegExp(`Refusing prepack.*${varName}`)
      );
      assert.throws(
        () =>
          prepack({
            rootDir: ROOT_DIR,
            env: { [varName]: "-C target-feature=-crt-static" },
            runCheckedFn: () => {
              throw new Error("must not invoke cargo when RUSTFLAGS is set");
            },
            verifyPackageFn: () => {
              throw new Error("must not verify when RUSTFLAGS is set");
            },
          }),
        new RegExp(`Refusing prepack.*${varName}`)
      );
    }
    assert.doesNotThrow(() => assertNoRustflagsOverride({ PATH: "C:\\Windows" }));
  });

  it("invokes prepack with mocked runner and verifies separate shell builds", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-prepack-mock-"));
    try {
      fs.writeFileSync(
        path.join(tmp, "Cargo.toml"),
        '[workspace.package]\nversion = "1.2.0"\nedition = "2024"\n',
        "utf8"
      );
      fs.writeFileSync(
        path.join(tmp, "package.json"),
        JSON.stringify({ name: "wavical", version: "1.2.0" }),
        "utf8"
      );
      execFileSync("git", ["init"], { cwd: tmp, stdio: "pipe" });
      execFileSync("git", ["config", "user.email", "test@example.com"], {
        cwd: tmp,
        stdio: "pipe",
      });
      execFileSync("git", ["config", "user.name", "Test"], {
        cwd: tmp,
        stdio: "pipe",
      });
      execFileSync("git", ["add", "."], { cwd: tmp, stdio: "pipe" });
      execFileSync("git", ["commit", "-m", "init"], { cwd: tmp, stdio: "pipe" });

      const calls = [];
      prepack({
        rootDir: tmp,
        allowDirty: true,
        runCheckedFn: (cmd, args) => {
          calls.push({ cmd, args });
          const binIdx = args.indexOf("--bin");
          const binName = args[binIdx + 1];
          const exe = process.platform === "win32" ? `${binName}.exe` : binName;
          const targetDirIdx = args.indexOf("--target-dir");
          const outDir =
            targetDirIdx >= 0
              ? path.join(tmp, args[targetDirIdx + 1], "release")
              : path.join(tmp, "target", "release");
          fs.mkdirSync(outDir, { recursive: true });
          fs.writeFileSync(path.join(outDir, exe), "stub");
        },
        verifyPackageFn: () => ({}),
      });

      assert.equal(calls.length, 4);
      assert.ok(calls[1].args.includes("wavical-shell"));
      assert.ok(!calls[1].args.includes("wavical-shell-dev"));
      assert.ok(calls[2].args.includes("wavical-shell-dev"));
      assert.ok(calls[2].args.includes("target/dev-shell"));
      assert.ok(calls[3].args.includes("wavical-launcher"));
      assert.ok(calls[3].args.includes("--locked"));
      assert.ok(!calls[3].args.includes("--features"));
      assert.equal(
        fs.existsSync(path.join(tmp, "target")),
        false,
        "prepack must delete target/ build artifacts after copying binaries to bin/"
      );
      assert.ok(
        fs.existsSync(
          path.join(tmp, "bin", process.platform === "win32" ? "wavical-launcher.exe" : "wavical-launcher")
        ),
        "shipped binaries in bin/ must be preserved after target/ cleanup"
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("cleanTargetDir removes target/ build files while leaving logs and other files intact", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-clean-target-"));
    try {
      const dummyObj = path.join(tmp, "target", "debug", "deps", "big.rlib");
      fs.mkdirSync(path.dirname(dummyObj), { recursive: true });
      fs.writeFileSync(dummyObj, Buffer.alloc(4096, 1));
      const logFile = path.join(tmp, "test-build.log");
      fs.writeFileSync(logFile, "test output log\n", "utf8");

      const res = cleanTargetDir(tmp, { keepArtifacts: false, quiet: true });
      assert.deepEqual(res.removed, ["target"]);
      assert.ok(res.freedBytes >= 4096);
      assert.equal(fs.existsSync(path.join(tmp, "target")), false);
      assert.equal(fs.existsSync(logFile), true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("scripts/verify-package.js", () => {
  it("fails on a fake bin folder with an old --help output", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-verify-fake-"));
    try {
      const binDir = setupTempPkgDir(tmp);
      buildFakeBinSet(tmp, binDir, {
        cliHelp: "Usage: wavical <COMMAND>\n\nCommands:\n  init\n  dev\n  build\n  help",
        prodShellHelp: "Options:\n  --network-mode <M>\n  --remote-url <U>",
        devShellHelp:
          "Options:\n  --dev\n  --dev-url <U>\n  --record\n  --network-mode <M>\n  --remote-url <U>\n  --remote-debugging-port <P>",
      });

      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
          }),
        /missing required command "dev-safe"/
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("fails if production wavical-shell exposes dev flags or contains the dev marker", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-verify-neg-"));
    try {
      const binDir = setupTempPkgDir(tmp);
      const validCliHelp =
        "Usage: wavical <COMMAND>\n\nCommands:\n  init\n  dev\n  dev-safe\n  dev-ultra-safe\n  allowlist\n  vendor\n  build\n  package\n  help";
      const validDevHelp =
        "Options:\n  --dev\n  --dev-url <U>\n  --record\n  --network-mode <M>\n  --remote-url <U>\n  --remote-debugging-port <P>";

      // 1. Production shell lists --dev in --help -> rejected
      buildFakeBinSet(tmp, binDir, {
        cliHelp: validCliHelp,
        prodShellHelp: "Options:\n  --network-mode <M>\n  --remote-url <U>\n  --dev",
        devShellHelp: validDevHelp,
      });

      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
          }),
        /must NOT expose dev-only option "--dev"/
      );

      // 2. Production shell contains dev binary marker -> rejected
      buildFakeBinSet(tmp, binDir, {
        cliHelp: validCliHelp,
        prodShellHelp: "Options:\n  --network-mode <M>\n  --remote-url <U>",
        devShellHelp: validDevHelp,
        prodMarker: DEV_BINARY_MARKERS[0],
      });

      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
          }),
        /contains dev command-channel marker/
      );

      // 2b. Production shell lists --remote-debugging-port or contains test-probe marker -> rejected
      buildFakeBinSet(tmp, binDir, {
        cliHelp: validCliHelp,
        prodShellHelp:
          "Options:\n  --network-mode <M>\n  --remote-url <U>\n  --remote-debugging-port <P>",
        devShellHelp: validDevHelp,
      });
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
          }),
        /must NOT expose dev-only option "--remote-debugging-port"/
      );

      buildFakeBinSet(tmp, binDir, {
        cliHelp: validCliHelp,
        prodShellHelp: "Options:\n  --network-mode <M>\n  --remote-url <U>",
        devShellHelp: validDevHelp,
        prodMarker: TEST_PROBE_BINARY_MARKERS[0],
      });
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
          }),
        /contains test-probe marker/
      );

      // 3. Missing wavical-shell-dev -> rejected
      const devExe =
        process.platform === "win32" ? "wavical-shell-dev.exe" : "wavical-shell-dev";
      fs.rmSync(path.join(binDir, devExe));
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
          }),
        /Missing required binary/
      );

      // 4. Launcher version/commit mismatch & failing `wavical package --help` -> rejected
      buildFakeBinSet(tmp, binDir, {
        cliHelp: validCliHelp,
        prodShellHelp: "Options:\n  --network-mode <M>\n  --remote-url <U>",
        devShellHelp: validDevHelp,
        launcherVersion: "wavical-launcher 1.2.0 (0000000)",
      });
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
          }),
        /does not contain expected git commit/
      );

      buildFakeBinSet(tmp, binDir, {
        cliHelp: validCliHelp,
        prodShellHelp: "Options:\n  --network-mode <M>\n  --remote-url <U>",
        devShellHelp: validDevHelp,
        packageHelpExit: 1,
      });
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
          }),
        /package --help failed/
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("passes on the real built release binaries when present in target/release and target/dev-shell/release", (t) => {
    const releaseCli = path.join(
      ROOT_DIR,
      "target",
      "release",
      process.platform === "win32" ? "wavical.exe" : "wavical"
    );
    const releaseShell = path.join(
      ROOT_DIR,
      "target",
      "release",
      process.platform === "win32" ? "wavical-shell.exe" : "wavical-shell"
    );
    const releaseDevShell = path.join(
      ROOT_DIR,
      "target",
      "dev-shell",
      "release",
      process.platform === "win32" ? "wavical-shell-dev.exe" : "wavical-shell-dev"
    );
    const releaseLauncher = path.join(
      ROOT_DIR,
      "target",
      "release",
      process.platform === "win32" ? "wavical-launcher.exe" : "wavical-launcher"
    );

    if (
      !fs.existsSync(releaseCli) ||
      !fs.existsSync(releaseShell) ||
      !fs.existsSync(releaseDevShell) ||
      !fs.existsSync(releaseLauncher)
    ) {
      t.skip("release binaries not built in target/release and target/dev-shell/release");
      return;
    }

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-verify-real-"));
    try {
      const binDir = path.join(tmp, "bin");
      fs.mkdirSync(binDir, { recursive: true });
      fs.copyFileSync(
        path.join(ROOT_DIR, "package.json"),
        path.join(tmp, "package.json")
      );
      fs.copyFileSync(
        path.join(ROOT_DIR, "bin", "wavical.js"),
        path.join(binDir, "wavical.js")
      );
      fs.copyFileSync(
        path.join(ROOT_DIR, "README.md"),
        path.join(tmp, "README.md")
      );
      fs.copyFileSync(
        path.join(ROOT_DIR, "CHANGELOG.md"),
        path.join(tmp, "CHANGELOG.md")
      );
      fs.copyFileSync(path.join(ROOT_DIR, "LICENSE-MIT"), path.join(tmp, "LICENSE-MIT"));
      fs.copyFileSync(path.join(ROOT_DIR, "LICENSE-APACHE"), path.join(tmp, "LICENSE-APACHE"));
      fs.copyFileSync(releaseCli, path.join(binDir, path.basename(releaseCli)));
      fs.copyFileSync(
        releaseShell,
        path.join(binDir, path.basename(releaseShell))
      );
      fs.copyFileSync(
        releaseDevShell,
        path.join(binDir, path.basename(releaseDevShell))
      );
      fs.copyFileSync(
        releaseLauncher,
        path.join(binDir, path.basename(releaseLauncher))
      );

      const commit = execFileSync("git", ["rev-parse", "--short", "HEAD"], {
        cwd: ROOT_DIR,
        encoding: "utf8",
      }).trim();

      const res = verifyPackageDir({
        packageDir: tmp,
        expectedCommit: commit,
        allowDirty: true,
        writeChecksums: true,
        skipPreviousCheck: true,
        skipA10Check: true,
      });

      const currentPkg = JSON.parse(
        fs.readFileSync(path.join(ROOT_DIR, "package.json"), "utf8")
      );
      assert.equal(res.version, currentPkg.version);
      assert.ok(fs.existsSync(path.join(binDir, "checksums.txt")));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces package.json prepublishOnly never builds, refuses prepack during publish, and rejects test-hooks/missing LICENSE/untagged/A10 mismatch", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "package.json"), "utf8"));
    assert.ok(
      pkg.scripts.prepublishOnly.includes("verify-package.js") &&
        pkg.scripts.prepublishOnly.includes("--strict") &&
        pkg.scripts.prepublishOnly.includes("--verify-checksums-only") &&
        !pkg.scripts.prepublishOnly.includes("prepack") &&
        !pkg.scripts.prepublishOnly.includes("cargo"),
      `prepublishOnly must only run verify-package.js --strict --verify-checksums-only, got: ${pkg.scripts.prepublishOnly}`
    );

    let publishBuildCalls = 0;
    let publishVerifyOpts = null;
    prepack({
      rootDir: ROOT_DIR,
      npmCommand: "publish",
      runCheckedFn: () => {
        publishBuildCalls += 1;
      },
      verifyPackageFn: (opts) => {
        publishVerifyOpts = opts;
      },
    });
    assert.equal(publishBuildCalls, 0, "prepack must never rebuild during npm publish");
    assert.equal(publishVerifyOpts.writeChecksums, false);
    assert.equal(publishVerifyOpts.strict, true);
    assert.equal(publishVerifyOpts.allowDirty, false);

    assert.throws(
      () =>
        validatePrepackBuildInvocations([
          {
            cmd: "cargo",
            args: ["build", "--release", "--bin", "wavical-shell"],
          },
          {
            cmd: "cargo",
            args: [
              "build",
              "--release",
              "--bin",
              "wavical-shell-dev",
              "--features",
              "dev-shell,test-hooks",
              "--target-dir",
              "target/dev-shell",
            ],
          },
        ]),
      /must NEVER enable test-hooks or test-probe/
    );

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-strict-test-"));
    try {
      const binDir = setupTempPkgDir(tmp, { includeLicense: false });
      const validCliHelp =
        "Usage: wavical <COMMAND>\n\nCommands:\n  init\n  dev\n  dev-safe\n  dev-ultra-safe\n  allowlist\n  vendor\n  build\n  package\n  help";
      const validProdHelp = "Options:\n  --network-mode <M>\n  --remote-url <U>";
      const validDevHelp =
        "Options:\n  --dev\n  --dev-url <U>\n  --record\n  --network-mode <M>\n  --remote-url <U>\n  --remote-debugging-port <P>";

      // 1. Missing LICENSE rejected
      buildFakeBinSet(tmp, binDir, {
        cliHelp: validCliHelp,
        prodShellHelp: validProdHelp,
        devShellHelp: validDevHelp,
      });
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
            skipA10Check: true,
          }),
        /Missing LICENSE file/
      );

      fs.copyFileSync(path.join(ROOT_DIR, "LICENSE-MIT"), path.join(tmp, "LICENSE-MIT"));

      // 2. Shipped wavical-shell-dev exposing --test-proxy or marker rejected
      buildFakeBinSet(tmp, binDir, {
        cliHelp: validCliHelp,
        prodShellHelp: validProdHelp,
        devShellHelp: `${validDevHelp}\n  --test-proxy <U>`,
      });
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
            skipA10Check: true,
          }),
        /must NOT expose test-only option "--test-proxy"/
      );

      buildFakeBinSet(tmp, binDir, {
        cliHelp: validCliHelp,
        prodShellHelp: validProdHelp,
        devShellHelp: validDevHelp,
        devMarker: `${DEV_BINARY_MARKERS[0]} ${TEST_HOOKS_BINARY_MARKERS[0]}`,
      });
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
            skipA10Check: true,
          }),
        /contains test-hooks marker/
      );

      // 3. Clean git repo + tag v1.2.0 + A10 hash check
      buildFakeBinSet(tmp, binDir, {
        cliHelp: validCliHelp,
        prodShellHelp: validProdHelp,
        devShellHelp: validDevHelp,
      });
      const initialRes = verifyPackageDir({
        packageDir: tmp,
        expectedCommit: "deadbee",
        writeChecksums: true,
        skipPreviousCheck: true,
        skipDocsCheck: true,
        skipA10Check: true,
      });

      const auditsDir = path.join(tmp, "docs", "audits");
      fs.mkdirSync(auditsDir, { recursive: true });
      const a10MdPath = path.join(auditsDir, "A10_release_1.2.0.md");
      fs.writeFileSync(
        a10MdPath,
        `| File | Size (bytes) | SHA-256 |\n|---|---:|---|\n` +
          `| \`bin/wavical.exe\` | 1 | \`${initialRes.hashes["wavical.exe"] || initialRes.hashes["wavical"]}\` |\n` +
          `| \`bin/wavical-shell.exe\` | 1 | \`${initialRes.hashes["wavical-shell.exe"] || initialRes.hashes["wavical-shell"]}\` |\n` +
          `| \`bin/wavical-shell-dev.exe\` | 1 | \`${"0".repeat(64)}\` |\n` +
          `| \`bin/wavical-launcher.exe\` | 1 | \`${initialRes.hashes["wavical-launcher.exe"] || initialRes.hashes["wavical-launcher"]}\` |\n`,
        "utf8"
      );

      const parsedA10 = parseA10HashesFromMarkdown(fs.readFileSync(a10MdPath, "utf8"));
      assert.equal(parsedA10["wavical-shell-dev.exe"], "0".repeat(64));

      execFileSync("git", ["init"], { cwd: tmp, stdio: "pipe" });
      execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: tmp, stdio: "pipe" });
      execFileSync("git", ["config", "user.name", "Test"], { cwd: tmp, stdio: "pipe" });
      execFileSync("git", ["add", "."], { cwd: tmp, stdio: "pipe" });
      execFileSync("git", ["commit", "-m", "release"], { cwd: tmp, stdio: "pipe" });

      // Missing tag -> fails strict
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            allowDirty: false,
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
            strict: true,
            auditsDir,
          }),
        /required git tag "v1\.2\.0" does not exist/
      );

      execFileSync("git", ["tag", "v1.2.0"], { cwd: tmp, stdio: "pipe" });

      // Tag exists, but A10 hash mismatches -> refused
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: tmp,
            expectedCommit: "deadbee",
            allowDirty: false,
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
            strict: true,
            auditsDir,
          }),
        /differs from A10 audited hash/
      );

      // Update A10 report with matching hash, commit, re-tag -> passes strict!
      fs.writeFileSync(
        a10MdPath,
        `| File | Size (bytes) | SHA-256 |\n|---|---:|---|\n` +
          Object.entries(initialRes.hashes)
            .map(([n, h]) => `| \`bin/${n}\` | 1 | \`${h}\` |`)
            .join("\n") +
          "\n",
        "utf8"
      );
      execFileSync("git", ["add", "."], { cwd: tmp, stdio: "pipe" });
      execFileSync("git", ["commit", "-m", "a10"], { cwd: tmp, stdio: "pipe" });
      execFileSync("git", ["tag", "-f", "v1.2.0"], { cwd: tmp, stdio: "pipe" });

      const strictOk = verifyPackageDir({
        packageDir: tmp,
        expectedCommit: "deadbee",
        allowDirty: false,
        writeChecksums: false,
        skipPreviousCheck: true,
        skipDocsCheck: true,
        strict: true,
        auditsDir,
      });
      assert.equal(strictOk.version, "1.2.0");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
    }
  });

  it("rejects PE executables importing vcruntime*, msvcp*, or api-ms-win-crt-* across CLI, shells, launcher, and extra shipped exes", () => {
    function buildMinimalPe64(dlls) {
      const peOff = 0x80;
      const optSize = 240;
      const secTableOff = peOff + 24 + optSize;
      const rawDataOff = 0x400;
      const secVa = 0x1000;
      const chunks = [];
      const tableSize = (dlls.length + 1) * 20;
      const table = Buffer.alloc(tableSize);
      let cursor = tableSize;
      for (let i = 0; i < dlls.length; i++) {
        const nameBuf = Buffer.from(`${dlls[i]}\0`, "ascii");
        const nameRva = secVa + cursor;
        table.writeUInt32LE(nameRva, i * 20 + 12);
        table.writeUInt32LE(1, i * 20 + 16);
        chunks.push(nameBuf);
        cursor += nameBuf.length;
      }
      const rdata = Buffer.concat([table, ...chunks]);
      const buf = Buffer.alloc(rawDataOff + rdata.length);
      buf.write("MZ", 0, "ascii");
      buf.writeUInt32LE(peOff, 0x3c);
      buf.write("PE\0\0", peOff, "ascii");
      buf.writeUInt16LE(0x8664, peOff + 4);
      buf.writeUInt16LE(1, peOff + 6);
      buf.writeUInt16LE(optSize, peOff + 20);
      const optOff = peOff + 24;
      buf.writeUInt16LE(0x020b, optOff);
      buf.writeUInt32LE(16, optOff + 108);
      const ddOff = optOff + 112;
      buf.writeUInt32LE(secVa, ddOff + 8);
      buf.writeUInt32LE(tableSize, ddOff + 12);
      buf.write(".rdata", secTableOff, "ascii");
      buf.writeUInt32LE(rdata.length, secTableOff + 8);
      buf.writeUInt32LE(secVa, secTableOff + 12);
      buf.writeUInt32LE(rdata.length, secTableOff + 16);
      buf.writeUInt32LE(rawDataOff, secTableOff + 20);
      rdata.copy(buf, rawDataOff);
      return buf;
    }

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-pe-crt-test-"));
    try {
      const cleanExe = path.join(tmp, "clean.exe");
      fs.writeFileSync(cleanExe, buildMinimalPe64(["KERNEL32.dll", "USER32.dll"]));
      assert.deepEqual(readPeImports(cleanExe), ["KERNEL32.dll", "USER32.dll"]);
      assert.doesNotThrow(() => checkNoDynamicCrtImports(cleanExe));

      for (const badDll of [
        "VCRUNTIME140.dll",
        "VCRUNTIME140_1.dll",
        "MSVCP140.dll",
        "api-ms-win-crt-runtime-l1-1-0.dll",
      ]) {
        const badExe = path.join(tmp, `bad-${badDll}.exe`);
        fs.writeFileSync(badExe, buildMinimalPe64(["KERNEL32.dll", badDll]));
        assert.throws(
          () => checkNoDynamicCrtImports(badExe),
          new RegExp(`Dynamic C runtime import detected.*${badDll}`)
        );
      }

      // Verify verifyPackageDir fails if ANY of CLI, prod shell, dev shell, launcher, or an extra bin/*.exe has dynamic CRT
      const validCliHelp =
        "Usage: wavical <COMMAND>\n\nCommands:\n  init\n  dev\n  dev-safe\n  dev-ultra-safe\n  allowlist\n  vendor\n  build\n  package\n  help";
      const validProdHelp = "Options:\n  --network-mode <M>\n  --remote-url <U>";
      const validDevHelp =
        "Options:\n  --dev\n  --dev-url <U>\n  --record\n  --network-mode <M>\n  --remote-url <U>\n  --remote-debugging-port <P>";

      if (process.platform === "win32") {
        for (const targetKey of ["cli", "shell", "devShell", "launcher"]) {
          const pkgTmp = path.join(tmp, `pkg-${targetKey}`);
          const binDir = setupTempPkgDir(pkgTmp);
          buildFakeBinSet(pkgTmp, binDir, {
            cliHelp: validCliHelp,
            prodShellHelp: validProdHelp,
            devShellHelp: validDevHelp,
            dynamicCrtFor: [targetKey],
          });
          assert.throws(
            () =>
              verifyPackageDir({
                packageDir: pkgTmp,
                expectedCommit: "deadbee",
                writeChecksums: false,
                skipPreviousCheck: true,
                skipDocsCheck: true,
                skipA10Check: true,
              }),
            /Dynamic C runtime import detected.*(VCRUNTIME140|api-ms-win-crt-)/i
          );
        }
      }

      // Extra shipped .exe inside bin/ must also be checked and rejected
      const extraPkgTmp = path.join(tmp, "pkg-extra-exe");
      const extraBinDir = setupTempPkgDir(extraPkgTmp);
      buildFakeBinSet(extraPkgTmp, extraBinDir, {
        cliHelp: validCliHelp,
        prodShellHelp: validProdHelp,
        devShellHelp: validDevHelp,
      });
      fs.writeFileSync(
        path.join(extraBinDir, "extra-tool.exe"),
        buildMinimalPe64(["KERNEL32.dll", "MSVCP140.dll"])
      );
      assert.throws(
        () =>
          verifyPackageDir({
            packageDir: extraPkgTmp,
            expectedCommit: "deadbee",
            writeChecksums: false,
            skipPreviousCheck: true,
            skipDocsCheck: true,
            skipA10Check: true,
          }),
        /Dynamic C runtime import detected.*extra-tool\.exe.*MSVCP140\.dll/
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
    }
  });

  it("fails on the published wavical@1.2.2 binaries (VCRUNTIME140 / api-ms-win-crt-* imports)", (t) => {
    const A10_1_2_2_TGZ_SHA256 =
      "2b2ed6d0b8ba32343453cb3bb68cd72bce0f09169b15bfce1bccd82b7c7280c3";
    const CACACHE_SHA512_HEX =
      "de4bc7875761001624d81c41aec80e94c4496209a3b3b9b31bf89d913fc5ddff21c6e958ef47326f19766f21a172c713b9a095f08288408448ea1a0dd2079134";
    const sha256File = (p) =>
      crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-122-crt-"));
    try {
      let tgzPath = null;
      if (process.env.WAVICAL_1_2_2_TARBALL && fs.existsSync(process.env.WAVICAL_1_2_2_TARBALL)) {
        if (sha256File(process.env.WAVICAL_1_2_2_TARBALL) === A10_1_2_2_TGZ_SHA256) {
          tgzPath = process.env.WAVICAL_1_2_2_TARBALL;
        }
      }
      if (!tgzPath) {
        const cacheRoots = [];
        if (process.env.LOCALAPPDATA) {
          cacheRoots.push(path.join(process.env.LOCALAPPDATA, "npm-cache"));
        }
        if (process.env.HOME || process.env.USERPROFILE) {
          cacheRoots.push(path.join(process.env.HOME || process.env.USERPROFILE, ".npm"));
        }
        for (const root of cacheRoots) {
          const candidate = path.join(
            root,
            "_cacache",
            "content-v2",
            "sha512",
            CACACHE_SHA512_HEX.slice(0, 2),
            CACACHE_SHA512_HEX.slice(2, 4),
            CACACHE_SHA512_HEX.slice(4)
          );
          if (fs.existsSync(candidate) && sha256File(candidate) === A10_1_2_2_TGZ_SHA256) {
            tgzPath = candidate;
            break;
          }
        }
      }
      if (!tgzPath) {
        try {
          const out =
            process.platform === "win32"
              ? execFileSync("cmd.exe", ["/d", "/s", "/c", "npm", "pack", "wavical@1.2.2", "--silent"], {
                  cwd: tmp,
                  encoding: "utf8",
                  stdio: ["ignore", "pipe", "pipe"],
                })
              : execFileSync("npm", ["pack", "wavical@1.2.2", "--silent"], {
                  cwd: tmp,
                  encoding: "utf8",
                  stdio: ["ignore", "pipe", "pipe"],
                });
          const fname = out.trim().split(/\r?\n/).pop().trim();
          const downloaded = path.join(tmp, fname);
          if (fs.existsSync(downloaded) && sha256File(downloaded) === A10_1_2_2_TGZ_SHA256) {
            tgzPath = downloaded;
          }
        } catch {
          // Offline without cache
        }
      }

      if (!tgzPath) {
        t.skip("published wavical@1.2.2 tarball not available offline or in npm cache");
        return;
      }

      const extractDir = path.join(tmp, "unpacked");
      fs.mkdirSync(extractDir, { recursive: true });
      execFileSync("tar", ["-xzf", tgzPath, "-C", extractDir], { stdio: "pipe" });
      const pkgDir = path.join(extractDir, "package");
      const binDir = path.join(pkgDir, "bin");

      const expectedHashes = {
        "wavical.exe": "24939acc790e7637db503cf09e7161844e57c7282b8debd471fa1e82749295e3",
        "wavical-shell.exe": "678fac52072ad528d8beafa6971b4c159bd9b849cfac2b01409997c9c7980b98",
        "wavical-shell-dev.exe": "75535c6e6035c0ac0f583cc8e8110e1b8e764aaccf3cb663e2fa522974aefbf6",
      };

      for (const [name, expectedSha] of Object.entries(expectedHashes)) {
        const exePath = path.join(binDir, name);
        assert.ok(fs.existsSync(exePath), `missing published 1.2.2 binary ${name}`);
        assert.equal(sha256File(exePath), expectedSha, `${name} SHA-256 mismatch vs A10_release_1.2.2`);
        assert.throws(
          () => checkNoDynamicCrtImports(exePath),
          /Dynamic C runtime import detected.*VCRUNTIME140/i,
          `published wavical@1.2.2 ${name} MUST fail checkNoDynamicCrtImports`
        );
      }

      // Add a stub launcher so verifyPackageDir reaches the PE import check on the 1.2.2 package
      if (process.platform === "win32") {
        fs.copyFileSync(path.join(binDir, "wavical.exe"), path.join(binDir, "wavical-launcher.exe"));
        assert.throws(
          () =>
            verifyPackageDir({
              packageDir: pkgDir,
              expectedCommit: "c111dab",
              writeChecksums: false,
              skipPreviousCheck: true,
              skipDocsCheck: true,
              skipA10Check: true,
            }),
          /Dynamic C runtime import detected.*VCRUNTIME140/i
        );
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
    }
  });
});

describe("scripts/e2e-phase5-build.ps1 and scripts/e2e-phase5-vm.ps1", () => {
  it("keeps e2e-phase5-vm.ps1 free of dev-tool dependencies and parses cleanly in Windows PowerShell 5.1", (t) => {
    const buildPs1 = path.join(__dirname, "e2e-phase5-build.ps1");
    const vmPs1 = path.join(__dirname, "e2e-phase5-vm.ps1");
    assert.ok(fs.existsSync(buildPs1), "scripts/e2e-phase5-build.ps1 must exist");
    assert.ok(fs.existsSync(vmPs1), "scripts/e2e-phase5-vm.ps1 must exist");

    const vmSrc = fs.readFileSync(vmPs1, "utf8");
    // Strip comment blocks/lines so doc comments explaining "No Rust, Node, NSIS" do not false-positive
    const vmCodeOnly = vmSrc
      .replace(/<#[\s\S]*?#>/g, "")
      .split(/\r?\n/)
      .filter((l) => !l.trim().startsWith("#"))
      .join("\n");

    for (const forbidden of [/\bcargo\b/i, /\brustc\b/i, /\bnode\b/i, /\bmakensis\b/i, /\bvcvars/i]) {
      assert.equal(
        forbidden.test(vmCodeOnly),
        false,
        `e2e-phase5-vm.ps1 must not invoke dev tool matching ${forbidden}`
      );
    }

    assert.match(vmSrc, /TcpListener/, "e2e-phase5-vm.ps1 must implement its update server in PowerShell");
    assert.match(vmSrc, /VCRUNTIME140\.dll/, "e2e-phase5-vm.ps1 must report VCRUNTIME140.dll presence");
    assert.match(vmSrc, /MainWindowHandle/, "e2e-phase5-vm.ps1 must verify real production window appears");

    // ALSO A (R6): e2e-phase5-build.ps1 must rebuild all three production binaries in release
    // mode unless explicit paths are passed, and must never fall back to target\debug.
    const buildSrc = fs.readFileSync(buildPs1, "utf8");
    assert.match(
      buildSrc,
      /cargo build --release --locked -p \$Package --bin \$BinName/,
      "e2e-phase5-build.ps1 must rebuild release binaries via cargo build --release --locked"
    );
    assert.match(buildSrc, /-Package "wavical-cli" -BinName "wavical"/);
    assert.match(buildSrc, /-Package "wavical-launcher" -BinName "wavical-launcher"/);
    assert.match(buildSrc, /-Package "wavical-shell" -BinName "wavical-shell"/);
    assert.equal(
      /target\\debug\\wavical(?:-launcher|-shell)?\.exe/i.test(buildSrc),
      false,
      "e2e-phase5-build.ps1 must never fall back to target\\debug for production binaries"
    );

    if (process.platform !== "win32") {
      t.skip("Windows PowerShell 5.1 AST parser check only runs on Windows");
      return;
    }
    const winPs = path.join(
      process.env.SystemRoot || "C:\\Windows",
      "System32",
      "WindowsPowerShell",
      "v1.0",
      "powershell.exe"
    );
    const astCheck =
      "$ErrorActionPreference='Stop'; foreach ($p in @($env:P1, $env:P2)) { $tokens = $null; $errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$tokens, [ref]$errs); if ($errs.Count -gt 0) { throw ('Parse errors in ' + $p + ': ' + ($errs | Out-String)) } }; Write-Output 'PS51_AST_OK'";
    const out = execFileSync(winPs, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", astCheck], {
      encoding: "utf8",
      env: { ...process.env, P1: buildPs1, P2: vmPs1 },
    });
    assert.match(out, /PS51_AST_OK/);

    // Also exercise Write-MachineDiagnostics, Start-PowerShellUpdateServer, and port-in-use failure live in PS 5.1
    const mDiag = vmSrc.match(/function Write-MachineDiagnostics \{[\s\S]*?\r?\n\}/);
    const mSrv = vmSrc.match(
      /function Start-PowerShellUpdateServer \{[\s\S]*?\r?\n\}\r?\n\r?\nfunction Stop-PowerShellUpdateServer \{[\s\S]*?\r?\n\}/
    );
    assert.ok(mDiag && mSrv, "expected diagnostics and update-server functions in e2e-phase5-vm.ps1");

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-ps51-srv-"));
    try {
      fs.mkdirSync(path.join(tmp, "1.0.1"), { recursive: true });
      fs.writeFileSync(path.join(tmp, "1.0.1", "manifest.json"), JSON.stringify({ ok: true }), "utf8");
      const probePs1 = path.join(tmp, "probe.ps1");
      fs.writeFileSync(
        probePs1,
        [
          '$ErrorActionPreference = "Stop"',
          '$ProgressPreference = "SilentlyContinue"',
          mDiag[0],
          mSrv[0],
          "Write-MachineDiagnostics",
          "$port = 18431",
          "$srv = $null",
          "try {",
          "  $srv = Start-PowerShellUpdateServer -RootDir $env:TROOT -Port $port",
          "  $wc = New-Object System.Net.WebClient",
          '  try { $body = $wc.DownloadString("http://127.0.0.1:$port/1.0.1/manifest.json") } finally { $wc.Dispose() }',
          '  Write-Host ("PS51_HTTP_OK body=" + $body)',
          "  $caught = $false",
          "  try {",
          "    $null = Start-PowerShellUpdateServer -RootDir $env:TROOT -Port $port",
          "  } catch {",
          "    $caught = $true",
          '    Write-Host ("PS51_PORT_CONFLICT_OK: " + $_.Exception.Message)',
          "  }",
          '  if (-not $caught) { throw "Expected port conflict failure" }',
          "} finally {",
          "  Stop-PowerShellUpdateServer -Server $srv",
          "}",
        ].join("\r\n"),
        "utf8"
      );
      const liveOut = execFileSync(winPs, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", probePs1], {
        encoding: "utf8",
        env: { ...process.env, TROOT: tmp },
      });
      assert.match(liveOut, /Windows Version:/);
      assert.match(liveOut, /WebView2 Version:/);
      assert.match(liveOut, /VCRUNTIME140\.dll:/);
      assert.match(liveOut, /PS51_HTTP_OK body=\{"ok":true\}/);
      assert.match(liveOut, /PS51_PORT_CONFLICT_OK: Fixed update server port 18431/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
