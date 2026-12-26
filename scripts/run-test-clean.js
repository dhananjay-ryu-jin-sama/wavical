#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const { cleanTargetDir } = require("./clean-target");

const ROOT_DIR = path.resolve(__dirname, "..");

function runAndLog(cmd, args, logStream, cwd) {
  const header = `\n=== Running: ${cmd} ${args.join(" ")} ===\n`;
  process.stdout.write(header);
  logStream.write(header);

  const res = spawnSync(cmd, args, {
    cwd,
    encoding: "utf8",
    windowsHide: true,
    maxBuffer: 100 * 1024 * 1024,
  });

  if (res.stdout) {
    process.stdout.write(res.stdout);
    logStream.write(res.stdout);
  }
  if (res.stderr) {
    process.stderr.write(res.stderr);
    logStream.write(res.stderr);
  }
  if (res.error) {
    const errLine = `error: failed to execute ${cmd}: ${res.error.message}\n`;
    process.stderr.write(errLine);
    logStream.write(errLine);
    return 1;
  }
  return res.status ?? 1;
}

function main() {
  const logPath = path.join(ROOT_DIR, "test-build.log");
  const logStream = fs.createWriteStream(logPath, { flags: "w", encoding: "utf8" });
  const customArgs = process.argv.slice(2);
  let exitCode = 0;

  try {
    if (customArgs.length > 0) {
      const [cmd, ...args] = customArgs;
      exitCode = runAndLog(cmd, args, logStream, ROOT_DIR);
    } else {
      exitCode = runAndLog("cargo", ["test", "--workspace"], logStream, ROOT_DIR);
      if (exitCode === 0) {
        exitCode = runAndLog(
          process.execPath,
          ["--test", path.join("scripts", "scripts.test.js")],
          logStream,
          ROOT_DIR
        );
      }
    }
  } finally {
    const { freedBytes } = cleanTargetDir(ROOT_DIR);
    const footer = `\n=== Build artifacts deleted (freed ${(freedBytes / (1024 * 1024)).toFixed(1)} MB). Output log saved to ${logPath} (exit=${exitCode}) ===\n`;
    process.stdout.write(footer);
    logStream.write(footer);
    logStream.end();
  }

  process.exit(exitCode);
}

if (require.main === module) {
  main();
}
