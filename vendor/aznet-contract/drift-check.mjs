/**
 * Union-only drift check. Reports missing wiring. Deletes nothing.
 * File pins are SHA-256 of canonical JSON, or of the raw UTF-8 for other files.
 *
 * Author: Aziel Eliab
 * License: Apache-2.0
 */

import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canonicalBytes, parseStrictJson, sha256Hex } from "./lib/spine.mjs";

const ROOT = dirname(fileURLToPath(import.meta.url));

function skipName(name) {
  return name === "pins.json" || name === "node_modules" || name === "__pycache__" || name.endsWith(".pyc");
}

export function loadFiles(root = ROOT) {
  const files = {};
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      if (skipName(name)) continue;
      const path = join(dir, name);
      if (statSync(path).isDirectory()) {
        walk(path);
        continue;
      }
      const key = relative(root, path).split("\\").join("/");
      files[key] = readFileSync(path, "utf8");
    }
  };
  walk(root);
  const workflow = join(root, "..", ".github", "workflows", "contract.yml");
  files[".github/workflows/contract.yml"] = readFileSync(workflow, "utf8");
  return files;
}

export function digestFile(name, text) {
  if (name.endsWith(".json")) return sha256Hex(canonicalBytes(parseStrictJson(text)));
  return sha256Hex(Buffer.from(text, "utf8"));
}

function zeroHex(value) {
  return typeof value === "string" && /^0+$/.test(value);
}

export function checkDrift(pins, files) {
  const missing = [];
  const gaps = [];
  const present = [];
  const text = Object.keys(files).sort().map((name) => files[name]).join("\n");
  for (const feature of pins.features || []) {
    if (feature.status === "gap") {
      gaps.push({ id: feature.id, repo: feature.repo, note: feature.note || "" });
      continue;
    }
    if (feature.status !== "required") {
      missing.push({ id: feature.id, reason: "unknown feature status" });
      continue;
    }
    if (!feature.marker || !text.includes(feature.marker)) {
      missing.push({ id: feature.id, marker: feature.marker || "", reason: "missing wiring" });
      continue;
    }
    present.push(feature.id);
  }
  for (const row of pins.repos || []) {
    const sha = row.sha || "";
    if (!/^[0-9a-f]{40}$/.test(sha) || zeroHex(sha)) {
      missing.push({ id: row.repo || "repo-sha", reason: "pin sha is zero or not 40 hex" });
    }
  }
  const pinned = pins.files || {};
  const names = new Set([...Object.keys(pinned), ...Object.keys(files)]);
  for (const name of [...names].sort()) {
    if (!(name in files)) {
      missing.push({ id: name, reason: "pinned file missing" });
      continue;
    }
    if (!(name in pinned)) {
      missing.push({ id: name, reason: "file is not pinned" });
      continue;
    }
    const want = pinned[name];
    if (!/^[0-9a-f]{64}$/.test(want) || zeroHex(want)) {
      missing.push({ id: name, reason: "pin sha is zero or not 64 hex" });
      continue;
    }
    let got;
    try {
      got = digestFile(name, files[name]);
    } catch (err) {
      const reason = err && err.code === "DUPLICATE_JSON_KEY" ? "duplicate json key" : "file hash mismatch";
      missing.push({ id: name, reason });
      continue;
    }
    if (got !== want) missing.push({ id: name, reason: "file hash mismatch" });
  }
  return {
    ok: missing.length === 0,
    missing,
    gaps,
    present,
    removals: [],
    removes_features: false,
    network: false,
    pins_sha256: sha256Hex(canonicalBytes(pins)),
  };
}

function main() {
  const pins = parseStrictJson(readFileSync(join(ROOT, "pins.json"), "utf8"));
  const report = checkDrift(pins, loadFiles(ROOT));
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  process.exit(report.ok ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
