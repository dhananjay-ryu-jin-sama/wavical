#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { runReferenceAppE2E } = require("./e2e-reference-app");

const REQUIRED_CLI_COMMANDS = [
  "dev",
  "dev-safe",
  "dev-ultra-safe",
  "build",
  "vendor",
  "allowlist",
  "package",
];

const REQUIRED_PROD_SHELL_FLAGS = [
  "--network-mode",
  "--remote-url",
];

const FORBIDDEN_PROD_SHELL_FLAGS = [
  "--dev",
  "--dev-url",
  "--record",
  "--listen-stdin",
  "--remote-debugging-port",
  "--probe-port-file",
  "--test-proxy",
  "--test-spki",
];

const REQUIRED_DEV_SHELL_FLAGS = [
  "--dev",
  "--dev-url",
  "--record",
  "--network-mode",
  "--remote-url",
  "--remote-debugging-port",
];

const FORBIDDEN_DEV_SHELL_FLAGS = [
  "--test-proxy",
  "--test-spki",
];

const DEV_BINARY_MARKERS = [
  "WAVICAL_DEV_SHELL_CHANNEL_V1_MARKER",
  "WAVICAL_DEV_SESSION_TOKEN",
];

const TEST_PROBE_BINARY_MARKERS = [
  "WAVICAL_TEST_PROBE_V1_MARKER",
  "WAVICAL_TEST_PROBE_PORT_FILE",
];

const TEST_HOOKS_BINARY_MARKERS = [
  "WAVICAL_TEST_HOOKS_V1_MARKER",
  "WAVICAL_TEST_DUMP_WINDOW_CONFIG",
  "WAVICAL_TEST_READINESS_SCENARIO",
  "WAVICAL_TEST_READY_DELAY_MS",
  "WAVICAL_TEST_UPDATER_SCENARIO",
  "WAVICAL_TEST_UPDATER_RESULT",
  "WAVICAL_TEST_UPDATER_MANIFEST_URL_OVERRIDE",
  "WAVICAL_TEST_UPDATER_INITIAL_DELAY_MS",
  "WAVICAL_TEST_UPDATER_INTERVAL_MS",
  "WAVICAL_DEV_TEST_PROXY",
  "WAVICAL_DEV_TEST_SPKI",
  "--test-proxy",
  "--test-spki",
  "--ignore-certificate-errors-spki-list",
];

const FORBIDDEN_CRT_DLL_PREFIXES = [
  "vcruntime",
  "msvcp",
  "api-ms-win-crt-",
];

function isForbiddenCrtDll(dllName) {
  const lower = String(dllName || "").trim().toLowerCase();
  return FORBIDDEN_CRT_DLL_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

function readPeImports(filePath) {
  const buf = fs.readFileSync(filePath);
  if (buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
    throw new Error(`Invalid PE executable "${filePath}": missing MZ DOS header`);
  }
  const peOffset = buf.readUInt32LE(0x3c);
  if (peOffset + 24 > buf.length) {
    throw new Error(`Invalid PE executable "${filePath}": truncated PE header offset`);
  }
  if (
    buf[peOffset] !== 0x50 ||
    buf[peOffset + 1] !== 0x45 ||
    buf[peOffset + 2] !== 0x00 ||
    buf[peOffset + 3] !== 0x00
  ) {
    throw new Error(`Invalid PE executable "${filePath}": missing PE\\0\\0 signature`);
  }

  const numberOfSections = buf.readUInt16LE(peOffset + 6);
  const sizeOfOptionalHeader = buf.readUInt16LE(peOffset + 20);
  const optOffset = peOffset + 24;
  if (optOffset + sizeOfOptionalHeader > buf.length || sizeOfOptionalHeader < 2) {
    throw new Error(`Invalid PE executable "${filePath}": truncated optional header`);
  }

  const magic = buf.readUInt16LE(optOffset);
  let imageBase;
  let numRvaOffset;
  let dataDirsOffset;
  if (magic === 0x010b) {
    // PE32
    if (sizeOfOptionalHeader < 96) {
      throw new Error(`Invalid PE32 executable "${filePath}": optional header too small`);
    }
    imageBase = BigInt(buf.readUInt32LE(optOffset + 28));
    numRvaOffset = optOffset + 92;
    dataDirsOffset = optOffset + 96;
  } else if (magic === 0x020b) {
    // PE32+
    if (sizeOfOptionalHeader < 112) {
      throw new Error(`Invalid PE32+ executable "${filePath}": optional header too small`);
    }
    imageBase = buf.readBigUInt64LE(optOffset + 24);
    numRvaOffset = optOffset + 108;
    dataDirsOffset = optOffset + 112;
  } else {
    throw new Error(
      `Invalid PE executable "${filePath}": unsupported optional header magic 0x${magic.toString(16)}`
    );
  }

  const numDataDirs = Math.min(buf.readUInt32LE(numRvaOffset), 16);
  const sectionsOffset = optOffset + sizeOfOptionalHeader;
  if (sectionsOffset + numberOfSections * 40 > buf.length) {
    throw new Error(`Invalid PE executable "${filePath}": truncated section table`);
  }

  const sections = [];
  for (let i = 0; i < numberOfSections; i++) {
    const off = sectionsOffset + i * 40;
    sections.push({
      virtualSize: buf.readUInt32LE(off + 8),
      virtualAddress: buf.readUInt32LE(off + 12),
      sizeOfRawData: buf.readUInt32LE(off + 16),
      pointerToRawData: buf.readUInt32LE(off + 20),
    });
  }

  function rvaToOffset(rva) {
    for (const sec of sections) {
      const span = Math.max(sec.virtualSize, sec.sizeOfRawData);
      if (rva >= sec.virtualAddress && rva < sec.virtualAddress + span) {
        const delta = rva - sec.virtualAddress;
        if (delta < sec.sizeOfRawData) {
          const fileOff = sec.pointerToRawData + delta;
          if (fileOff < buf.length) {
            return fileOff;
          }
        }
      }
    }
    return -1;
  }

  function readAsciiCString(startOff) {
    if (startOff < 0 || startOff >= buf.length) {
      return null;
    }
    const maxEnd = Math.min(buf.length, startOff + 512);
    let end = startOff;
    while (end < maxEnd && buf[end] !== 0) {
      end += 1;
    }
    if (end >= maxEnd) {
      return null;
    }
    return buf.toString("ascii", startOff, end);
  }

  const imports = [];
  const seenLower = new Set();
  function recordDll(name) {
    if (!name) return;
    const key = name.toLowerCase();
    if (!seenLower.has(key)) {
      seenLower.add(key);
      imports.push(name);
    }
  }

  // Standard Import Directory Table (IMAGE_DIRECTORY_ENTRY_IMPORT = index 1)
  if (numDataDirs > 1 && dataDirsOffset + 16 <= optOffset + sizeOfOptionalHeader) {
    const importRva = buf.readUInt32LE(dataDirsOffset + 8);
    if (importRva !== 0) {
      let off = rvaToOffset(importRva);
      if (off < 0) {
        throw new Error(`Invalid PE executable "${filePath}": unmapped import table RVA 0x${importRva.toString(16)}`);
      }
      for (let count = 0; count < 4096 && off + 20 <= buf.length; count += 1) {
        const origFirstThunk = buf.readUInt32LE(off);
        const timeDateStamp = buf.readUInt32LE(off + 4);
        const forwarderChain = buf.readUInt32LE(off + 8);
        const nameRva = buf.readUInt32LE(off + 12);
        const firstThunk = buf.readUInt32LE(off + 16);
        if (
          origFirstThunk === 0 &&
          timeDateStamp === 0 &&
          forwarderChain === 0 &&
          nameRva === 0 &&
          firstThunk === 0
        ) {
          break;
        }
        if (nameRva !== 0) {
          const dllName = readAsciiCString(rvaToOffset(nameRva));
          if (dllName === null) {
            throw new Error(`Invalid PE executable "${filePath}": unreadable import DLL name at RVA 0x${nameRva.toString(16)}`);
          }
          recordDll(dllName);
        }
        off += 20;
      }
    }
  }

  // Delay-Load Import Directory Table (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = index 13)
  if (numDataDirs > 13 && dataDirsOffset + 14 * 8 <= optOffset + sizeOfOptionalHeader) {
    const delayRva = buf.readUInt32LE(dataDirsOffset + 13 * 8);
    if (delayRva !== 0) {
      let off = rvaToOffset(delayRva);
      if (off < 0) {
        throw new Error(`Invalid PE executable "${filePath}": unmapped delay-import table RVA 0x${delayRva.toString(16)}`);
      }
      for (let count = 0; count < 4096 && off + 32 <= buf.length; count += 1) {
        const attrs = buf.readUInt32LE(off);
        const szNameVal = buf.readUInt32LE(off + 4);
        const hmod = buf.readUInt32LE(off + 8);
        const iat = buf.readUInt32LE(off + 12);
        if (attrs === 0 && szNameVal === 0 && hmod === 0 && iat === 0) {
          break;
        }
        if (szNameVal !== 0) {
          let nameRva;
          if ((attrs & 1) !== 0) {
            nameRva = szNameVal;
          } else {
            const diff = BigInt(szNameVal) - imageBase;
            nameRva = diff >= 0n && diff <= 0xffffffffn ? Number(diff) : -1;
          }
          const dllName = nameRva >= 0 ? readAsciiCString(rvaToOffset(nameRva)) : null;
          if (dllName === null) {
            throw new Error(`Invalid PE executable "${filePath}": unreadable delay-import DLL name`);
          }
          recordDll(dllName);
        }
        off += 32;
      }
    }
  }

  return imports;
}

function isPeCandidate(filePath) {
  if (filePath.toLowerCase().endsWith(".exe")) {
    return true;
  }
  const fd = fs.openSync(filePath, "r");
  try {
    const hdr = Buffer.alloc(2);
    const n = fs.readSync(fd, hdr, 0, 2, 0);
    return n === 2 && hdr[0] === 0x4d && hdr[1] === 0x5a;
  } finally {
    fs.closeSync(fd);
  }
}

function checkNoDynamicCrtImports(filePath) {
  if (!isPeCandidate(filePath)) {
    if (process.platform === "win32") {
      throw new Error(`Expected Windows PE executable at "${filePath}"`);
    }
    return [];
  }
  const imports = readPeImports(filePath);
  const forbidden = imports.filter(isForbiddenCrtDll);
  if (forbidden.length > 0) {
    throw new Error(
      `Dynamic C runtime import detected in "${path.basename(filePath)}" (${filePath}): imports forbidden DLL(s) [${forbidden.join(", ")}]. Build with .cargo/config.toml (+crt-static) and unset RUSTFLAGS.`
    );
  }
  return imports;
}

function collectShippedExecutables(packageDir, binDir, pkg, requiredBins) {
  const seen = new Set();
  const result = [];
  const addPath = (p) => {
    const resolved = path.resolve(p);
    const key = process.platform === "win32" ? resolved.toLowerCase() : resolved;
    if (!seen.has(key) && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
      seen.add(key);
      result.push(resolved);
    }
  };

  for (const req of requiredBins) {
    addPath(req);
  }

  const walkExes = (dirPath) => {
    if (!fs.existsSync(dirPath) || !fs.statSync(dirPath).isDirectory()) {
      return;
    }
    for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
      const full = path.join(dirPath, entry.name);
      if (entry.isDirectory()) {
        if (
          [".git", "node_modules", "target", "tests", "benchmarks", "fuzz", "mutants.out"].includes(
            entry.name
          )
        ) {
          continue;
        }
        walkExes(full);
      } else if (entry.isFile() && entry.name.toLowerCase().endsWith(".exe")) {
        addPath(full);
      }
    }
  };

  walkExes(binDir);
  if (Array.isArray(pkg.files)) {
    for (const pattern of pkg.files) {
      if (typeof pattern !== "string" || pattern.startsWith("!")) continue;
      const clean = pattern.replace(/\/\*+$/, "").replace(/^\.\//, "");
      if (!clean || clean.includes("*")) continue;
      const candidate = path.join(packageDir, clean);
      if (fs.existsSync(candidate)) {
        const st = fs.statSync(candidate);
        if (st.isDirectory()) {
          walkExes(candidate);
        } else if (st.isFile() && candidate.toLowerCase().endsWith(".exe")) {
          addPath(candidate);
        }
      }
    }
  }

  return result;
}

function binaryFilename(base) {
  return process.platform === "win32" ? `${base}.exe` : base;
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function runCommand(cmd, args, options = {}) {
  const res = spawnSync(cmd, args, {
    encoding: "utf8",
    windowsHide: true,
    ...options,
  });
  return res;
}

function runNpm(args, options = {}) {
  if (process.platform === "win32") {
    return runCommand("cmd.exe", ["/d", "/s", "/c", "npm", ...args], options);
  }
  return runCommand("npm", args, options);
}

function getCurrentGitCommit(cwd) {
  const res = runCommand("git", ["rev-parse", "--short", "HEAD"], { cwd });
  if (res.status !== 0 || !res.stdout) {
    return null;
  }
  return res.stdout.trim();
}

function isAllowedAuditOnlyPath(relPath, expectedVersion) {
  const norm = relPath.replace(/\\/g, "/").trim();
  return (
    norm === `docs/audits/A10_release_${expectedVersion}.md` ||
    norm === `docs/audits/A10_release_${expectedVersion}.json`
  );
}

function checkStrictGitReleaseProvenance(gitRoot, expectedVersion) {
  const statusRes = runCommand("git", ["status", "--porcelain"], { cwd: gitRoot });
  if (statusRes.status !== 0) {
    throw new Error(
      `Strict verification failed: git status failed in "${gitRoot}": ${(statusRes.stderr || "").trim()}`
    );
  }
  const rawStatus = (statusRes.stdout || "").trim();
  if (rawStatus.length > 0) {
    const disallowed = rawStatus
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .filter((line) => {
        const filePart = line.replace(/^\S+\s+/, "").replace(/^"|"$/g, "");
        return !isAllowedAuditOnlyPath(filePart, expectedVersion);
      });
    if (disallowed.length > 0) {
      throw new Error(
        `Strict verification failed: git working tree is dirty:\n${disallowed.join("\n")}`
      );
    }
  }

  const headRes = runCommand("git", ["rev-parse", "HEAD"], { cwd: gitRoot });
  if (headRes.status !== 0 || !(headRes.stdout || "").trim()) {
    throw new Error("Strict verification failed: could not resolve git HEAD");
  }
  const headSha = headRes.stdout.trim();

  const tagName = `v${expectedVersion}`;
  const tagRes = runCommand("git", ["rev-parse", "--verify", `refs/tags/${tagName}^{commit}`], {
    cwd: gitRoot,
  });
  if (tagRes.status !== 0 || !(tagRes.stdout || "").trim()) {
    throw new Error(
      `Strict verification failed: required git tag "${tagName}" does not exist (run: git tag ${tagName})`
    );
  }
  const tagSha = tagRes.stdout.trim();
  if (tagSha !== headSha) {
    throw new Error(
      `Strict verification failed: git tag "${tagName}" points at ${tagSha.slice(0, 7)}, expected HEAD (${headSha.slice(0, 7)})`
    );
  }
  console.log(`Strict git tag check OK: ${tagName} -> ${headSha.slice(0, 7)} (clean tree).`);
}

function checkRequiredDocsPresent(packageDir, pkg) {
  if (Array.isArray(pkg.files) && !pkg.files.includes("README.md")) {
    throw new Error('package.json "files" must include "README.md"');
  }
  for (const docName of ["README.md", "CHANGELOG.md"]) {
    const docPath = path.join(packageDir, docName);
    if (!fs.existsSync(docPath)) {
      throw new Error(`Missing required documentation file in package: ${docPath}`);
    }
    const stat = fs.statSync(docPath);
    if (!stat.isFile() || stat.size === 0) {
      throw new Error(`Required documentation file "${docName}" in "${packageDir}" is empty`);
    }
  }
}

function checkLicenseFilesPresent(packageDir) {
  const entries = fs.readdirSync(packageDir, { withFileTypes: true });
  const licenses = entries
    .filter((e) => e.isFile() && /^LICENSE/i.test(e.name))
    .map((e) => e.name)
    .sort();
  if (licenses.length === 0) {
    throw new Error(
      `Missing LICENSE file in package "${packageDir}" (expected LICENSE, LICENSE-MIT, or LICENSE-APACHE)`
    );
  }
  for (const name of licenses) {
    const stat = fs.statSync(path.join(packageDir, name));
    if (stat.size === 0) {
      throw new Error(`License file "${name}" in "${packageDir}" is empty`);
    }
  }
  console.log(`License check OK: ${licenses.join(", ")}`);
  return licenses;
}

function parseA10HashesFromMarkdown(mdText) {
  const hashes = {};
  const lines = mdText.split(/\r?\n/);
  for (const line of lines) {
    const match = line.match(
      /\|\s*`(?:bin\/)?([^`|]+)`\s*\|\s*[^|]+\|\s*`([0-9a-f]{64})`\s*\|/i
    );
    if (match) {
      const name = path.basename(match[1].trim());
      hashes[name] = match[2].toLowerCase();
    }
  }
  return hashes;
}

function loadA10ReportHashes(auditsDir, expectedVersion) {
  const jsonPath = path.join(auditsDir, `A10_release_${expectedVersion}.json`);
  const mdPath = path.join(auditsDir, `A10_release_${expectedVersion}.md`);

  let jsonHashes = null;
  let buildCommit = null;
  if (fs.existsSync(jsonPath)) {
    const parsed = JSON.parse(fs.readFileSync(jsonPath, "utf8"));
    if (parsed.version && parsed.version !== expectedVersion) {
      throw new Error(
        `A10 report "${jsonPath}" version mismatch: expected ${expectedVersion}, got ${parsed.version}`
      );
    }
    if (typeof parsed.buildCommit === "string" && parsed.buildCommit.trim()) {
      buildCommit = parsed.buildCommit.trim();
    }
    const rawBins = parsed.binaries || parsed.hashes || {};
    jsonHashes = {};
    for (const [k, v] of Object.entries(rawBins)) {
      if (typeof v === "string" && /^[0-9a-f]{64}$/i.test(v.trim())) {
        jsonHashes[path.basename(k)] = v.trim().toLowerCase();
      }
    }
  }

  let mdHashes = null;
  if (fs.existsSync(mdPath)) {
    mdHashes = parseA10HashesFromMarkdown(fs.readFileSync(mdPath, "utf8"));
  }

  if (!jsonHashes && !mdHashes) {
    return null;
  }

  if (jsonHashes && mdHashes) {
    for (const [name, digest] of Object.entries(jsonHashes)) {
      if (mdHashes[name] && mdHashes[name] !== digest) {
        throw new Error(
          `Inconsistent A10 hashes for ${name} between ${jsonPath} (${digest}) and ${mdPath} (${mdHashes[name]})`
        );
      }
    }
  }

  return {
    source: jsonHashes ? jsonPath : mdPath,
    hashes: jsonHashes || mdHashes,
    buildCommit,
  };
}

function resolveExpectedBuildCommit({
  expectedCommit,
  gitRoot,
  auditsDir,
  expectedVersion,
  skipA10Check,
}) {
  if (expectedCommit !== undefined) {
    return expectedCommit;
  }
  if (process.env.WAVICAL_GIT_COMMIT) {
    return process.env.WAVICAL_GIT_COMMIT;
  }
  const headShort = getCurrentGitCommit(gitRoot);
  if (!headShort || skipA10Check) {
    return headShort;
  }
  const report = loadA10ReportHashes(auditsDir, expectedVersion);
  if (report && report.buildCommit && report.buildCommit !== headShort) {
    const diffRes = runCommand("git", ["diff", "--name-only", `${report.buildCommit}..HEAD`], {
      cwd: gitRoot,
    });
    if (diffRes.status === 0) {
      const changed = (diffRes.stdout || "")
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (
        changed.length > 0 &&
        changed.every((f) => isAllowedAuditOnlyPath(f, expectedVersion))
      ) {
        return report.buildCommit;
      }
    }
  }
  return headShort;
}

function verifyAgainstA10Report({
  auditsDir,
  expectedVersion,
  binaryNames,
  currentHashes,
  requireReport,
  skipA10Check,
}) {
  if (skipA10Check) {
    return;
  }
  const report = loadA10ReportHashes(auditsDir, expectedVersion);
  if (!report) {
    if (requireReport) {
      throw new Error(
        `Refusing publish/verification: missing A10 audit report for version ${expectedVersion} (expected ${path.join(auditsDir, `A10_release_${expectedVersion}.md`)} or .json)`
      );
    }
    return;
  }

  for (const name of binaryNames) {
    const auditedHash = report.hashes[name];
    if (!auditedHash) {
      throw new Error(
        `A10 report (${report.source}) does not record a SHA-256 hash for ${name}`
      );
    }
    if (auditedHash !== currentHashes[name]) {
      throw new Error(
        `Refusing publish: ${name} SHA-256 (${currentHashes[name]}) differs from A10 audited hash (${auditedHash}) in ${report.source}`
      );
    }
  }
  console.log(`A10 hash provenance check OK (${report.source}).`);
}

function parseHelpCommands(helpOutput) {
  const commands = new Set();
  const lines = helpOutput.split(/\r?\n/);
  let inCommands = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === "Commands:") {
      inCommands = true;
      continue;
    }
    if (inCommands) {
      if (!trimmed) {
        continue;
      }
      if (!line.startsWith("  ")) {
        inCommands = false;
        continue;
      }
      const match = trimmed.match(/^([a-z][a-z0-9-]*)\b/);
      if (match && match[1] !== "help") {
        commands.add(match[1]);
      }
    }
  }
  return commands;
}

function parseHelpFlags(helpOutput) {
  const flags = new Set();
  const matches = helpOutput.matchAll(/(?:^|[\s,])(--[a-z0-9][a-z0-9-]*)\b/gm);
  for (const m of matches) {
    flags.add(m[1]);
  }
  return flags;
}

/**
 * Extract CLI commands and flags mentioned in README.md and CHANGELOG.md.
 * Skips the "## ... Roadmap" table rows explicitly marked as Planned.
 */
function extractDocCliReferences(markdownText, { skipRoadmap = false } = {}) {
  const invocations = [];
  const standaloneFlags = new Set();
  const lines = markdownText.split(/\r?\n/);

  let inFence = false;
  let inRoadmap = false;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();

    if (/^##\s+/.test(trimmed)) {
      inRoadmap = skipRoadmap && /roadmap/i.test(trimmed);
    }
    if (inRoadmap && /planned/i.test(trimmed)) {
      continue;
    }

    if (trimmed.startsWith("```")) {
      inFence = !inFence;
      continue;
    }

    if (inFence) {
      if (/^(wavical|wca)\s+/.test(trimmed)) {
        invocations.push(trimmed);
      }
      continue;
    }

    const codeSpans = rawLine.matchAll(/`([^`]+)`/g);
    for (const spanMatch of codeSpans) {
      const span = spanMatch[1].trim();
      if (/^(wavical|wca)\s+/.test(span)) {
        invocations.push(span);
      } else if (/^--[a-z0-9-]+(?:\s|$)/.test(span)) {
        const flagMatch = span.match(/^(--[a-z0-9-]+)/);
        if (flagMatch) {
          standaloneFlags.add(flagMatch[1]);
        }
      }
    }
  }

  return { invocations, standaloneFlags: Array.from(standaloneFlags) };
}

function tokenizeDocInvocation(invocation) {
  // Remove quoted values, <placeholders>, and unwrap [optional] brackets
  const cleaned = invocation
    .replace(/"[^"]*"/g, " ")
    .replace(/'[^']*'/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/[\[\]]/g, " ");
  return cleaned.split(/\s+/).filter(Boolean);
}

function checkDocsParity({ cliBin, packageDir }) {
  const helpCache = new Map();

  function getHelp(cmdPath) {
    const key = cmdPath.join(" ");
    if (helpCache.has(key)) {
      return helpCache.get(key);
    }
    const res = runCommand(cliBin, [...cmdPath, "--help"]);
    if (res.status !== 0) {
      throw new Error(
        `CLI help failed for "${[path.basename(cliBin), ...cmdPath, "--help"].join(" ")}": ${(res.stderr || res.stdout || "").trim()}`
      );
    }
    const text = res.stdout || "";
    const parsed = {
      text,
      commands: parseHelpCommands(text),
      flags: parseHelpFlags(text),
    };
    helpCache.set(key, parsed);
    return parsed;
  }

  const topHelp = getHelp([]);
  const docFiles = [
    { name: "README.md", skipRoadmap: true },
    { name: "CHANGELOG.md", skipRoadmap: false },
  ];

  const allKnownFlags = new Set(topHelp.flags);
  for (const topCmd of topHelp.commands) {
    const subHelp = getHelp([topCmd]);
    for (const f of subHelp.flags) allKnownFlags.add(f);
    for (const nestedCmd of subHelp.commands) {
      const nestedHelp = getHelp([topCmd, nestedCmd]);
      for (const f of nestedHelp.flags) allKnownFlags.add(f);
    }
  }

  for (const { name, skipRoadmap } of docFiles) {
    const filePath = path.join(packageDir, name);
    if (!fs.existsSync(filePath)) {
      throw new Error(`Missing packaged documentation file: ${filePath}`);
    }
    const content = fs.readFileSync(filePath, "utf8");
    const { invocations, standaloneFlags } = extractDocCliReferences(content, {
      skipRoadmap,
    });

    for (const inv of invocations) {
      const tokens = tokenizeDocInvocation(inv);
      if (tokens.length < 2) continue;

      let idx = 1; // skip 'wavical' or 'wca'
      const cmdPath = [];

      if (!tokens[idx].startsWith("-")) {
        const topCmd = tokens[idx];
        if (!topHelp.commands.has(topCmd)) {
          throw new Error(
            `Docs parity mismatch in ${name}: command "wavical ${topCmd}" (from "${inv}") is not listed in "wavical --help"`
          );
        }
        cmdPath.push(topCmd);
        idx += 1;

        const subHelp = getHelp(cmdPath);
        if (idx < tokens.length && !tokens[idx].startsWith("-") && subHelp.commands.size > 0) {
          const subCmd = tokens[idx];
          if (!subHelp.commands.has(subCmd)) {
            throw new Error(
              `Docs parity mismatch in ${name}: subcommand "wavical ${topCmd} ${subCmd}" (from "${inv}") is not listed in "wavical ${topCmd} --help"`
            );
          }
          cmdPath.push(subCmd);
          idx += 1;
        }
      }

      const targetHelp = getHelp(cmdPath);
      for (let j = idx; j < tokens.length; j++) {
        const tok = tokens[j];
        if (tok.startsWith("--")) {
          if (!targetHelp.flags.has(tok)) {
            const cmdDesc = ["wavical", ...cmdPath].join(" ");
            throw new Error(
              `Docs parity mismatch in ${name}: flag "${tok}" (from "${inv}") is not listed in "${cmdDesc} --help"`
            );
          }
        }
      }
    }

    for (const flag of standaloneFlags) {
      if (!allKnownFlags.has(flag)) {
        throw new Error(
          `Docs parity mismatch in ${name}: flag "${flag}" does not appear in "wavical --help" or any subcommand help`
        );
      }
    }
  }
}

function writeOrVerifyChecksums({ binDir, binaryNames, writeChecksums }) {
  const checksumPath = path.join(binDir, "checksums.txt");
  const lines = [];
  const hashes = {};

  for (const name of binaryNames) {
    const filePath = path.join(binDir, name);
    const digest = sha256File(filePath);
    hashes[name] = digest;
    lines.push(`${digest}  ${name}`);
    console.log(`SHA-256 ${name}: ${digest}`);
  }

  const expectedContent = lines.join("\n") + "\n";

  if (writeChecksums) {
    fs.writeFileSync(checksumPath, expectedContent, "utf8");
    console.log(`Wrote checksums to ${checksumPath}`);
  } else {
    if (!fs.existsSync(checksumPath)) {
      throw new Error(`Missing ${checksumPath} inside package`);
    }
    const actualContent = fs.readFileSync(checksumPath, "utf8").replace(/\r\n/g, "\n");
    if (actualContent !== expectedContent) {
      throw new Error(
        `Checksum mismatch in ${checksumPath}.\nExpected:\n${expectedContent}\nActual:\n${actualContent}`
      );
    }
    console.log(`Verified checksums in ${checksumPath}`);
  }

  return hashes;
}

function extractTarball(tarballPath, destDir) {
  const res = runCommand("tar", ["-xzf", tarballPath, "-C", destDir]);
  if (res.status !== 0) {
    throw new Error(
      `Failed to extract tarball "${tarballPath}": ${(res.stderr || res.stdout || "").trim()}`
    );
  }
  const pkgDir = path.join(destDir, "package");
  if (!fs.existsSync(pkgDir)) {
    throw new Error(`Extracted tarball "${tarballPath}" does not contain a "package/" directory`);
  }
  return pkgDir;
}

function checkPreviousPublishedBinaries({
  packageName,
  currentVersion,
  currentHashes,
  binaryNames,
  previousTarball,
  previousVersion,
  skipPreviousCheck,
}) {
  if (skipPreviousCheck) {
    console.log("Skipping previous-version binary comparison (--skip-previous-check).");
    return;
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-prev-"));
  try {
    let prevPkgDir;
    let prevLabel;

    if (previousTarball) {
      prevPkgDir = extractTarball(previousTarball, tempDir);
      const prevPkgJson = JSON.parse(fs.readFileSync(path.join(prevPkgDir, "package.json"), "utf8"));
      prevLabel = `${packageName}@${prevPkgJson.version}`;
    } else {
      let targetVersion = previousVersion;
      if (!targetVersion) {
        const viewRes = runNpm(["view", packageName, "versions", "--json"], {
          timeout: 15000,
        });
        if (viewRes.status !== 0 || !viewRes.stdout) {
          console.warn(
            `WARNING: Could not query npm for previous ${packageName} versions (offline or registry unavailable); skipping byte-identical comparison.`
          );
          return;
        }
        let versions;
        try {
          versions = JSON.parse(viewRes.stdout);
        } catch {
          console.warn(
            `WARNING: Unexpected response from npm view; skipping byte-identical comparison.`
          );
          return;
        }
        if (typeof versions === "string") {
          versions = [versions];
        }
        const candidates = Array.isArray(versions)
          ? versions.filter((v) => v !== currentVersion)
          : [];
        if (candidates.length === 0) {
          console.log(`No previously published ${packageName} version found to compare against.`);
          return;
        }
        targetVersion = candidates[candidates.length - 1];
      }

      prevLabel = `${packageName}@${targetVersion}`;
      const packRes = runNpm(["pack", prevLabel, "--silent"], {
        cwd: tempDir,
        timeout: 30000,
      });
      if (packRes.status !== 0 || !packRes.stdout) {
        console.warn(
          `WARNING: Failed to download ${prevLabel} via npm pack (offline?); skipping byte-identical comparison.`
        );
        return;
      }
      const tgzName = packRes.stdout.trim().split(/\r?\n/).pop().trim();
      const tgzPath = path.join(tempDir, tgzName);
      if (!fs.existsSync(tgzPath)) {
        console.warn(
          `WARNING: Downloaded tarball ${tgzPath} not found; skipping byte-identical comparison.`
        );
        return;
      }
      prevPkgDir = extractTarball(tgzPath, tempDir);
    }

    for (const name of binaryNames) {
      const prevBinPath = path.join(prevPkgDir, "bin", name);
      if (!fs.existsSync(prevBinPath)) {
        continue;
      }
      const prevHash = sha256File(prevBinPath);
      if (prevHash === currentHashes[name]) {
        throw new Error(
          `Stale binary detected: bin/${name} is byte-identical (SHA-256 ${prevHash}) to ${prevLabel}!`
        );
      }
      console.log(`Verified bin/${name} differs from ${prevLabel} (${prevHash.slice(0, 12)}...)`);
    }
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

function verifyPackageDir({
  packageDir,
  expectedCommit,
  allowDirty = process.env.WAVICAL_ALLOW_DIRTY === "1",
  writeChecksums = true,
  previousTarball = null,
  previousVersion = null,
  skipPreviousCheck = false,
  skipDocsCheck = false,
  skipDevMarkerCheck = false,
  strict = false,
  checkA10 = false,
  skipA10Check = false,
  gitDir = null,
  auditsDir = null,
}) {
  if (strict && allowDirty) {
    throw new Error(
      "Refusing strict verification: WAVICAL_ALLOW_DIRTY=1 is not allowed in --strict mode."
    );
  }
  const pkgJsonPath = path.join(packageDir, "package.json");
  if (!fs.existsSync(pkgJsonPath)) {
    throw new Error(`Missing package.json at ${pkgJsonPath}`);
  }
  const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
  const expectedVersion = pkg.version;
  if (!expectedVersion) {
    throw new Error("package.json is missing version");
  }

  // Verify wca alias in package.json bin and bin/wavical.js
  if (!pkg.bin || !pkg.bin.wavical || !pkg.bin.wca) {
    throw new Error('package.json "bin" must define both "wavical" and "wca"');
  }

  const binDir = path.join(packageDir, "bin");
  const wrapperJs = path.join(binDir, "wavical.js");
  if (!fs.existsSync(wrapperJs)) {
    throw new Error(`Missing CLI wrapper script: ${wrapperJs}`);
  }

  const cliBinName = binaryFilename("wavical");
  const shellBinName = binaryFilename("wavical-shell");
  const devShellBinName = binaryFilename("wavical-shell-dev");
  const launcherBinName = binaryFilename("wavical-launcher");
  const cliBin = path.join(binDir, cliBinName);
  const shellBin = path.join(binDir, shellBinName);
  const devShellBin = path.join(binDir, devShellBinName);
  const launcherBin = path.join(binDir, launcherBinName);

  for (const binPath of [cliBin, shellBin, devShellBin, launcherBin]) {
    if (!fs.existsSync(binPath)) {
      throw new Error(`Missing required binary: ${binPath}`);
    }
  }

  // Verify every shipped executable uses static CRT (no vcruntime*, msvcp*, api-ms-win-crt-*)
  const shippedExes = collectShippedExecutables(packageDir, binDir, pkg, [
    cliBin,
    shellBin,
    devShellBin,
    launcherBin,
  ]);
  for (const exePath of shippedExes) {
    checkNoDynamicCrtImports(exePath);
  }
  console.log(
    `PE static-CRT import check OK (${shippedExes.length} executable(s): no vcruntime*/msvcp*/api-ms-win-crt-* imports).`
  );

  // Verify README.md & CHANGELOG.md exist and are non-empty
  checkRequiredDocsPresent(packageDir, pkg);

  const resolvedGitDir = gitDir || packageDir;
  const resolvedAuditsDir =
    auditsDir || path.join(gitDir || path.resolve(__dirname, ".."), "docs", "audits");

  const commitToCheck = resolveExpectedBuildCommit({
    expectedCommit,
    gitRoot: resolvedGitDir,
    auditsDir: resolvedAuditsDir,
    expectedVersion,
    skipA10Check,
  });

  // 1. Check --version on all four binaries
  const cliVerRes = runCommand(cliBin, ["--version"]);
  if (cliVerRes.status !== 0) {
    throw new Error(
      `${cliBinName} --version failed: ${(cliVerRes.stderr || cliVerRes.stdout || "").trim()}`
    );
  }
  const cliVerOut = (cliVerRes.stdout || "").trim();

  const shellVerRes = runCommand(shellBin, ["--version"]);
  if (shellVerRes.status !== 0) {
    throw new Error(
      `${shellBinName} --version failed: ${(shellVerRes.stderr || shellVerRes.stdout || "").trim()}`
    );
  }
  const shellVerOut = (shellVerRes.stdout || "").trim();

  const devShellVerRes = runCommand(devShellBin, ["--version"]);
  if (devShellVerRes.status !== 0) {
    throw new Error(
      `${devShellBinName} --version failed: ${(devShellVerRes.stderr || devShellVerRes.stdout || "").trim()}`
    );
  }
  const devShellVerOut = (devShellVerRes.stdout || "").trim();

  const launcherVerRes = runCommand(launcherBin, ["--version"]);
  if (launcherVerRes.status !== 0) {
    throw new Error(
      `${launcherBinName} --version failed: ${(launcherVerRes.stderr || launcherVerRes.stdout || "").trim()}`
    );
  }
  const launcherVerOut = (launcherVerRes.stdout || "").trim();

  for (const [label, out] of [
    [cliBinName, cliVerOut],
    [shellBinName, shellVerOut],
    [devShellBinName, devShellVerOut],
    [launcherBinName, launcherVerOut],
  ]) {
    if (!out.includes(expectedVersion)) {
      throw new Error(
        `${label} --version "${out}" does not match package.json version "${expectedVersion}"`
      );
    }
    if (commitToCheck && !out.includes(commitToCheck)) {
      throw new Error(
        `${label} --version "${out}" does not contain expected git commit "${commitToCheck}"`
      );
    }
    if (!allowDirty && out.includes("-dirty")) {
      throw new Error(`${label} --version "${out}" indicates a dirty build`);
    }
  }

  // Ensure CLI, both shells, and launcher report identical version+commit suffixes
  const cliVerTail = cliVerOut.replace(/^\S+\s+/, "");
  const shellVerTail = shellVerOut.replace(/^\S+\s+/, "");
  const devShellVerTail = devShellVerOut.replace(/^\S+\s+/, "");
  const launcherVerTail = launcherVerOut.replace(/^\S+\s+/, "");
  if (
    cliVerTail !== shellVerTail ||
    cliVerTail !== devShellVerTail ||
    cliVerTail !== launcherVerTail
  ) {
    throw new Error(
      `CLI, shell, and launcher versions differ: "${cliVerOut}" vs "${shellVerOut}" vs "${devShellVerOut}" vs "${launcherVerOut}"`
    );
  }
  console.log(
    `Version check OK: ${cliVerOut} / ${shellVerOut} / ${devShellVerOut} / ${launcherVerOut}`
  );

  // 2. Check wavical.exe --help commands, `wavical package --help`, and wrapper execution
  const cliHelpRes = runCommand(cliBin, ["--help"]);
  if (cliHelpRes.status !== 0) {
    throw new Error(`${cliBinName} --help failed`);
  }
  const cliHelpOut = cliHelpRes.stdout || "";
  const topCommands = parseHelpCommands(cliHelpOut);
  for (const requiredCmd of REQUIRED_CLI_COMMANDS) {
    if (!topCommands.has(requiredCmd)) {
      throw new Error(
        `${cliBinName} --help is missing required command "${requiredCmd}"`
      );
    }
  }

  const packageHelpRes = runCommand(cliBin, ["package", "--help"]);
  if (packageHelpRes.status !== 0) {
    throw new Error(
      `${cliBinName} package --help failed: ${(packageHelpRes.stderr || packageHelpRes.stdout || "").trim()}`
    );
  }

  const wrapperHelpRes = runCommand(process.execPath, [wrapperJs, "--help"]);
  if (wrapperHelpRes.status !== 0) {
    throw new Error(
      `bin/wavical.js --help failed: ${(wrapperHelpRes.stderr || wrapperHelpRes.stdout || "").trim()}`
    );
  }

  // 3. Check wavical-shell.exe --help: positive prod flags + NEGATIVE dev flags check
  const shellHelpRes = runCommand(shellBin, ["--help"]);
  if (shellHelpRes.status !== 0) {
    throw new Error(`${shellBinName} --help failed`);
  }
  const shellFlags = parseHelpFlags(shellHelpRes.stdout || "");
  for (const requiredFlag of REQUIRED_PROD_SHELL_FLAGS) {
    if (!shellFlags.has(requiredFlag)) {
      throw new Error(
        `${shellBinName} --help is missing required production option "${requiredFlag}"`
      );
    }
  }
  for (const forbiddenFlag of FORBIDDEN_PROD_SHELL_FLAGS) {
    if (shellFlags.has(forbiddenFlag)) {
      throw new Error(
        `Security error: production ${shellBinName} --help must NOT expose dev-only option "${forbiddenFlag}"`
      );
    }
  }

  // 3b. Check wavical-shell-dev.exe --help: positive dev flags + negative test-hooks check
  const devShellHelpRes = runCommand(devShellBin, ["--help"]);
  if (devShellHelpRes.status !== 0) {
    throw new Error(`${devShellBinName} --help failed`);
  }
  const devShellFlags = parseHelpFlags(devShellHelpRes.stdout || "");
  for (const requiredFlag of REQUIRED_DEV_SHELL_FLAGS) {
    if (!devShellFlags.has(requiredFlag)) {
      throw new Error(
        `${devShellBinName} --help is missing required dev option "${requiredFlag}"`
      );
    }
  }
  for (const forbiddenDevFlag of FORBIDDEN_DEV_SHELL_FLAGS) {
    if (devShellFlags.has(forbiddenDevFlag)) {
      throw new Error(
        `Security error: shipped ${devShellBinName} --help must NOT expose test-only option "${forbiddenDevFlag}"`
      );
    }
  }

  // 3c. Negative binary string scan on production wavical-shell.exe, wavical-launcher.exe & shipped wavical-shell-dev.exe
  const prodShellBytes = fs.readFileSync(shellBin);
  const launcherBytes = fs.readFileSync(launcherBin);
  for (const [label, binBytes] of [
    [shellBinName, prodShellBytes],
    [launcherBinName, launcherBytes],
  ]) {
    for (const marker of DEV_BINARY_MARKERS) {
      if (binBytes.includes(Buffer.from(marker, "utf8"))) {
        throw new Error(
          `Security error: production ${label} contains dev command-channel marker "${marker}"`
        );
      }
    }
    for (const marker of TEST_PROBE_BINARY_MARKERS) {
      if (binBytes.includes(Buffer.from(marker, "utf8"))) {
        throw new Error(
          `Security error: production ${label} contains test-probe marker "${marker}"`
        );
      }
    }
    for (const marker of TEST_HOOKS_BINARY_MARKERS) {
      if (binBytes.includes(Buffer.from(marker, "utf8"))) {
        throw new Error(
          `Security error: production ${label} contains test-hooks marker "${marker}"`
        );
      }
    }
  }
  if (!skipDevMarkerCheck) {
    const devShellBytes = fs.readFileSync(devShellBin);
    if (!devShellBytes.includes(Buffer.from(DEV_BINARY_MARKERS[0], "utf8"))) {
      throw new Error(
        `${devShellBinName} is missing expected dev marker "${DEV_BINARY_MARKERS[0]}"`
      );
    }
    for (const marker of TEST_PROBE_BINARY_MARKERS) {
      if (devShellBytes.includes(Buffer.from(marker, "utf8"))) {
        throw new Error(
          `Security error: ${devShellBinName} contains test-probe marker "${marker}"`
        );
      }
    }
    for (const marker of TEST_HOOKS_BINARY_MARKERS) {
      if (devShellBytes.includes(Buffer.from(marker, "utf8"))) {
        throw new Error(
          `Security error: shipped ${devShellBinName} contains test-hooks marker "${marker}"`
        );
      }
    }
  }
  console.log("Help, option, and dev-marker isolation checks OK.");

  // 3d. Check LICENSE* file(s) exist in package
  checkLicenseFilesPresent(packageDir);

  // 4. Check docs parity (README.md & CHANGELOG.md)
  if (!skipDocsCheck) {
    checkDocsParity({ cliBin, packageDir });
    console.log("Docs parity check OK (README.md & CHANGELOG.md match wavical --help).");
  }

  // 5. Write or verify bin/checksums.txt
  const binaryNames = [cliBinName, shellBinName, devShellBinName, launcherBinName];
  const hashes = writeOrVerifyChecksums({
    binDir,
    binaryNames,
    writeChecksums,
  });

  // 5b. Strict git release tag + clean-tree provenance check
  if (strict) {
    checkStrictGitReleaseProvenance(resolvedGitDir, expectedVersion);
  }

  // 5c. Verify against A10 release audit report hashes
  verifyAgainstA10Report({
    auditsDir: resolvedAuditsDir,
    expectedVersion,
    binaryNames,
    currentHashes: hashes,
    requireReport: strict || checkA10,
    skipA10Check,
  });

  // 6. Check against previously published npm version
  checkPreviousPublishedBinaries({
    packageName: pkg.name || "wavical",
    currentVersion: expectedVersion,
    currentHashes: hashes,
    binaryNames,
    previousTarball,
    previousVersion,
    skipPreviousCheck,
  });

  return {
    version: expectedVersion,
    cliVersion: cliVerOut,
    shellVersion: shellVerOut,
    devShellVersion: devShellVerOut,
    launcherVersion: launcherVerOut,
    hashes,
  };
}

async function verifyTarball({
  tarballPath,
  expectedCommit,
  allowDirty,
  previousTarball,
  previousVersion,
  skipPreviousCheck,
  skipDocsCheck,
  skipE2e = false,
  e2eOnline = false,
  testProbeBin = null,
  testHooksDevShellBin = null,
  strict = false,
  checkA10 = false,
  skipA10Check = false,
  gitDir = null,
  auditsDir = null,
}) {
  const absTarball = path.resolve(tarballPath);
  if (!fs.existsSync(absTarball)) {
    throw new Error(`Tarball not found: ${absTarball}`);
  }
  const repoRoot = gitDir || path.resolve(__dirname, "..");
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "wavical-verify-tgz-"));
  let pkgResult;
  try {
    const pkgDir = extractTarball(absTarball, tempDir);
    pkgResult = verifyPackageDir({
      packageDir: pkgDir,
      expectedCommit,
      allowDirty,
      writeChecksums: false,
      previousTarball,
      previousVersion,
      skipPreviousCheck,
      skipDocsCheck,
      strict,
      checkA10,
      skipA10Check,
      gitDir: repoRoot,
      auditsDir,
    });
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
  }

  if (!skipE2e) {
    await runReferenceAppE2E({
      tarballPath: absTarball,
      online: e2eOnline,
      testProbeBin,
      testHooksDevShellBin,
    });
  }

  return pkgResult;
}

function parseCliArgs(argv) {
  const opts = {
    dir: path.resolve(__dirname, ".."),
    tarball: null,
    expectedCommit: undefined,
    previousTarball: null,
    previousVersion: null,
    skipPreviousCheck: false,
    writeChecksums: true,
    skipE2e: false,
    e2eOnline: false,
    testProbeBin: null,
    testHooksDevShellBin: null,
    strict: false,
    checkA10: false,
    skipA10Check: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--tarball" && i + 1 < argv.length) {
      opts.tarball = argv[++i];
    } else if (arg === "--dir" && i + 1 < argv.length) {
      opts.dir = path.resolve(argv[++i]);
    } else if (arg === "--commit" && i + 1 < argv.length) {
      opts.expectedCommit = argv[++i];
    } else if (arg === "--previous-tarball" && i + 1 < argv.length) {
      opts.previousTarball = path.resolve(argv[++i]);
    } else if (arg === "--previous-version" && i + 1 < argv.length) {
      opts.previousVersion = argv[++i];
    } else if (arg === "--skip-previous-check") {
      opts.skipPreviousCheck = true;
    } else if (arg === "--verify-checksums-only") {
      opts.writeChecksums = false;
    } else if (arg === "--skip-e2e") {
      opts.skipE2e = true;
    } else if (arg === "--online") {
      opts.e2eOnline = true;
    } else if (arg === "--strict") {
      opts.strict = true;
    } else if (arg === "--check-a10") {
      opts.checkA10 = true;
    } else if (arg === "--skip-a10-check") {
      opts.skipA10Check = true;
    } else if (arg === "--test-probe-bin" && i + 1 < argv.length) {
      opts.testProbeBin = path.resolve(argv[++i]);
    } else if (arg === "--test-hooks-dev-shell-bin" && i + 1 < argv.length) {
      opts.testHooksDevShellBin = path.resolve(argv[++i]);
    } else if (!arg.startsWith("-") && arg.endsWith(".tgz")) {
      opts.tarball = arg;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return opts;
}

async function main() {
  try {
    const opts = parseCliArgs(process.argv.slice(2));
    if (opts.tarball) {
      await verifyTarball({
        tarballPath: opts.tarball,
        expectedCommit: opts.expectedCommit,
        previousTarball: opts.previousTarball,
        previousVersion: opts.previousVersion,
        skipPreviousCheck: opts.skipPreviousCheck,
        skipE2e: opts.skipE2e,
        e2eOnline: opts.e2eOnline,
        testProbeBin: opts.testProbeBin,
        testHooksDevShellBin: opts.testHooksDevShellBin,
        strict: opts.strict,
        checkA10: opts.checkA10,
        skipA10Check: opts.skipA10Check,
      });
    } else {
      verifyPackageDir({
        packageDir: opts.dir,
        expectedCommit: opts.expectedCommit,
        writeChecksums: opts.writeChecksums,
        previousTarball: opts.previousTarball,
        previousVersion: opts.previousVersion,
        skipPreviousCheck: opts.skipPreviousCheck,
        strict: opts.strict,
        checkA10: opts.checkA10,
        skipA10Check: opts.skipA10Check,
      });
    }
    console.log("Package verification passed.");
  } catch (err) {
    console.error(`error: ${err.message}`);
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  DEV_BINARY_MARKERS,
  FORBIDDEN_CRT_DLL_PREFIXES,
  FORBIDDEN_DEV_SHELL_FLAGS,
  FORBIDDEN_PROD_SHELL_FLAGS,
  REQUIRED_CLI_COMMANDS,
  REQUIRED_DEV_SHELL_FLAGS,
  REQUIRED_PROD_SHELL_FLAGS,
  TEST_HOOKS_BINARY_MARKERS,
  TEST_PROBE_BINARY_MARKERS,
  checkLicenseFilesPresent,
  checkNoDynamicCrtImports,
  checkStrictGitReleaseProvenance,
  collectShippedExecutables,
  extractDocCliReferences,
  isForbiddenCrtDll,
  loadA10ReportHashes,
  parseA10HashesFromMarkdown,
  parseHelpCommands,
  parseHelpFlags,
  readPeImports,
  verifyAgainstA10Report,
  verifyPackageDir,
  verifyTarball,
};
