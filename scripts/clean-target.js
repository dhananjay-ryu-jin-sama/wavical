#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");

function getDirSizeBytes(dirPath) {
  if (!fs.existsSync(dirPath)) return 0;
  let total = 0;
  const stack = [dirPath];
  while (stack.length > 0) {
    const cur = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile()) {
        try {
          total += fs.statSync(full).size;
        } catch {
          // ignore racing removals
        }
      }
    }
  }
  return total;
}

/**
 * Remove Cargo build directories (`target/`, `fuzz/target/`) after a temp/test/release build
 * finishes so only logs and intentionally shipped outputs (e.g. `bin/`) remain on disk.
 * Set `WAVICAL_KEEP_BUILD_ARTIFACTS=1` to opt out for local debugging.
 */
function cleanTargetDir(
  rootDir = path.resolve(__dirname, ".."),
  {
    subpaths = ["target", path.join("fuzz", "target")],
    keepArtifacts = process.env.WAVICAL_KEEP_BUILD_ARTIFACTS === "1",
    quiet = false,
  } = {}
) {
  if (keepArtifacts) {
    if (!quiet) {
      console.log("Keeping build artifacts (WAVICAL_KEEP_BUILD_ARTIFACTS=1).");
    }
    return { removed: [], freedBytes: 0 };
  }

  const removed = [];
  let freedBytes = 0;

  for (const rel of subpaths) {
    const full = path.join(rootDir, rel);
    if (!fs.existsSync(full)) continue;
    freedBytes += getDirSizeBytes(full);
    fs.rmSync(full, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
    removed.push(rel);
  }

  if (!quiet && removed.length > 0) {
    const mb = (freedBytes / (1024 * 1024)).toFixed(1);
    console.log(`Cleaned build artifacts (${removed.join(", ")}): freed ${mb} MB.`);
  }

  return { removed, freedBytes };
}

if (require.main === module) {
  cleanTargetDir();
}

module.exports = {
  cleanTargetDir,
  getDirSizeBytes,
};
