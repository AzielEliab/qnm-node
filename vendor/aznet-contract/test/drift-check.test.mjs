import assert from "node:assert/strict";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { checkDrift, loadFiles } from "../drift-check.mjs";
import { parseStrictJson } from "../lib/spine.mjs";

const pins = JSON.parse(readFileSync(new URL("../pins.json", import.meta.url), "utf8"));

function files() {
  return loadFiles();
}

test("the pin reports gaps and does not remove features", () => {
  const frozen = JSON.stringify(pins);
  const report = checkDrift(pins, files());
  assert.equal(report.ok, true, JSON.stringify(report.missing));
  assert.equal(report.removals.length, 0);
  assert.equal(report.removes_features, false);
  assert.equal(report.network, false);
  assert.equal(Object.hasOwn(report, "pins_unchanged"), false);
  assert.equal(JSON.stringify(pins), frozen);
  const gapIds = report.gaps.map((row) => row.id).sort();
  assert.deepEqual(gapIds, [
    "azbrowser-spine-frame",
    "azieltether-spine-frame",
    "cap7-shuffle-resolves-to-hub",
    "qnm-spine-send",
    "vault-layer-not-imported",
  ]);
  assert.equal(pins.features.some((row) => row.status === "native"), false);
  assert.equal(pins.repos.length, 4);
  for (const row of pins.repos) assert.match(row.sha, /^[0-9a-f]{40}$/);
});

test("bytecode next to the contract is not a pinned file", () => {
  const dir = new URL("../__pycache__/", import.meta.url);
  mkdirSync(dir, { recursive: true });
  const pyc = new URL("strict_json.cpython-312.pyc", dir);
  const loose = new URL("../note.pyc", import.meta.url);
  writeFileSync(pyc, "cache");
  writeFileSync(loose, "cache");
  try {
    const loaded = loadFiles();
    const names = Object.keys(loaded);
    assert.equal(names.some((name) => name.includes("__pycache__") || name.endsWith(".pyc")), false);
    const report = checkDrift(pins, loaded);
    assert.equal(report.missing.some((row) => String(row.id).includes("__pycache__") || String(row.id).endsWith(".pyc")), false);
  } finally {
    rmSync(pyc, { force: true });
    rmSync(loose, { force: true });
  }
});

test("a missing required marker is reported and the pin is left in place", () => {
  const frozen = JSON.stringify(pins);
  const copy = files();
  for (const name of Object.keys(copy)) {
    copy[name] = copy[name].replaceAll("AZN-SPINE-FRAME-1.0", "REMOVED-WIRE");
  }
  const report = checkDrift(pins, copy);
  assert.equal(report.ok, false);
  assert.equal(report.missing.some((row) => row.id === "spine-wire" && row.reason === "missing wiring"), true);
  assert.equal(report.removals.length, 0);
  assert.equal(JSON.stringify(pins), frozen);
  assert.equal(report.gaps.length, 5);
});

test("a flipped cap7_is_icann fails closed", () => {
  const copy = files();
  const table = JSON.parse(copy["cap7-table.json"]);
  table.cap7_is_icann = true;
  copy["cap7-table.json"] = JSON.stringify(table);
  const report = checkDrift(pins, copy);
  assert.equal(report.ok, false);
  assert.equal(report.missing.some((row) => row.id === "cap7-table.json" && row.reason === "file hash mismatch"), true);
});

test("a changed vector byte fails closed", () => {
  const copy = files();
  const vector = JSON.parse(copy["plane-p-frame.vector.json"]);
  vector.canonical_sha256 = `${vector.canonical_sha256.slice(0, -1)}${vector.canonical_sha256.endsWith("0") ? "1" : "0"}`;
  vector.sig = `${vector.sig.slice(0, -1)}${vector.sig.endsWith("A") ? "B" : "A"}`;
  copy["plane-p-frame.vector.json"] = JSON.stringify(vector);
  const report = checkDrift(pins, copy);
  assert.equal(report.ok, false);
  assert.equal(
    report.missing.some((row) => row.id === "plane-p-frame.vector.json" && row.reason === "file hash mismatch"),
    true,
  );
});

test("resolves_to_hub true fails closed", () => {
  const copy = files();
  const table = JSON.parse(copy["cap7-table.json"]);
  table.entries[0].resolves_to_hub = true;
  copy["cap7-table.json"] = JSON.stringify(table);
  const report = checkDrift(pins, copy);
  assert.equal(report.ok, false);
  assert.equal(report.missing.some((row) => row.id === "cap7-table.json"), true);
});

test("a decoy turned real fails closed", () => {
  const copy = files();
  const table = JSON.parse(copy["cap7-table.json"]);
  const decoy = table.entries.find((row) => row.label === "azbooth");
  decoy.kind = "real";
  copy["cap7-table.json"] = JSON.stringify(table);
  const report = checkDrift(pins, copy);
  assert.equal(report.ok, false);
  assert.equal(report.missing.some((row) => row.id === "cap7-table.json"), true);
});

test("a duplicate json key fails closed", () => {
  assert.throws(
    () => parseStrictJson('{"cap7_is_icann": true, "cap7_is_icann": false}'),
    (err) => err.code === "DUPLICATE_JSON_KEY",
  );
  const copy = files();
  copy["cap7-table.json"] = copy["cap7-table.json"].replace("{", '{"cap7_is_icann": true,');
  const report = checkDrift(pins, copy);
  assert.equal(report.ok, false);
  assert.equal(report.missing.some((row) => row.id === "cap7-table.json" && row.reason === "duplicate json key"), true);
});

test("a zeroed pin sha fails closed", () => {
  const broken = structuredClone(pins);
  broken.repos[0].sha = "0".repeat(40);
  const report = checkDrift(broken, files());
  assert.equal(report.ok, false);
  assert.equal(report.missing.some((row) => row.reason === "pin sha is zero or not 40 hex"), true);
  broken.repos[0].sha = pins.repos[0].sha;
  broken.files["plane-p-frame.vector.json"] = "0".repeat(64);
  const filePin = checkDrift(broken, files());
  assert.equal(filePin.ok, false);
  assert.equal(filePin.missing.some((row) => row.reason === "pin sha is zero or not 64 hex"), true);
});
