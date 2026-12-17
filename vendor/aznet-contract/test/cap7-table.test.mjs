import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { checkCap7, parseStrictJson } from "../lib/spine.mjs";

const table = parseStrictJson(readFileSync(new URL("../cap7-table.json", import.meta.url), "utf8"));

test("cap7 table pins seven names, two gateways, and resolves_to_hub false", () => {
  const result = checkCap7(table);
  assert.equal(result.ok, true, result.reason);
  assert.equal(table.cap7_is_icann, false);
  assert.equal(table.public_icann, false);
  assert.equal(table.public_egress, false);
  assert.equal(table.entries.length, 7);
  const real = table.entries.filter((row) => row.kind === "real").map((row) => row.label);
  const decoy = table.entries.filter((row) => row.kind === "decoy").map((row) => row.label);
  assert.deepEqual(real, ["azgrid", "azcloak", "azvault", "azshift"]);
  assert.deepEqual(decoy, ["azbooth", "azflag", "azstandby"]);
  const gateways = table.entries.filter((row) => row.access === "public_gateway").map((row) => row.label);
  assert.deepEqual(gateways, ["azgrid", "azbooth"]);
  for (const row of table.entries) {
    assert.equal(row.resolves_to_hub, false);
    assert.equal(row.public_icann, false);
    assert.equal(row.public_egress, false);
  }
  const paired = table.entries.filter((row) => row.access === "pairing_and_azbrowser_flag");
  assert.equal(paired.length, 5);
});

test("per-node slots do not replace the decoys", () => {
  assert.deepEqual(table.per_node_aziel_slots.reserved, ["ae", "corpus", "godlock", "hdj"]);
  assert.equal(table.per_node_aziel_slots.user_claimable, 3);
  assert.equal(table.per_node_aziel_slots.replaces_decoys, false);
});

test("counts, decoy mirrors, routed, and replaces_decoys are enforced", () => {
  assert.equal(table.routed, false);
  assert.equal(table.count, 7);
  for (const row of table.entries) {
    assert.equal(row.routed, false);
    if (row.kind === "decoy") assert.equal(row.mirrors, null);
  }
  const mirror = structuredClone(table);
  mirror.entries.find((row) => row.kind === "decoy").mirrors = "example.invalid";
  assert.equal(checkCap7(mirror).reason, "decoy mirror must be null");
  const counted = structuredClone(table);
  counted.count = 8;
  assert.equal(checkCap7(counted).reason, "cap-7 count refused");
  const routed = structuredClone(table);
  routed.routed = true;
  assert.equal(checkCap7(routed).reason, "routed must be false");
  const rowRouted = structuredClone(table);
  rowRouted.entries[1].routed = true;
  assert.equal(checkCap7(rowRouted).reason, "routed must be false");
  const extra = structuredClone(table);
  extra.entries[0].surprise = true;
  assert.equal(checkCap7(extra).reason, "unknown key");
  const slots = structuredClone(table);
  slots.per_node_aziel_slots.replaces_decoys = true;
  assert.equal(checkCap7(slots).reason, "slots must not replace decoys");
  const tableKey = structuredClone(table);
  tableKey.surprise = true;
  assert.equal(checkCap7(tableKey).reason, "unknown key");
  const slotKey = structuredClone(table);
  slotKey.per_node_aziel_slots.surprise = true;
  assert.equal(checkCap7(slotKey).reason, "unknown key");
});

test("v, author, and license are checked", () => {
  const version = structuredClone(table);
  version.v = "OTHER";
  assert.equal(checkCap7(version).reason, "unknown cap-7 table");
  const author = structuredClone(table);
  author.author = "someone else";
  assert.equal(checkCap7(author).reason, "author refused");
  const license = structuredClone(table);
  license.license = "MIT";
  assert.equal(checkCap7(license).reason, "license refused");
});

test("a null row, a non-array reserved list, and a label getter are refused", () => {
  const missing = structuredClone(table);
  missing.entries[0] = null;
  assert.equal(checkCap7(missing).reason, "unknown key");
  const text = structuredClone(table);
  text.per_node_aziel_slots.reserved = "ae,corpus,godlock,hdj";
  assert.equal(checkCap7(text).reason, "4 reserved slots");
  const spoof = structuredClone(table);
  spoof.per_node_aziel_slots.reserved = { join() { return "ae,corpus,godlock,hdj"; } };
  assert.equal(checkCap7(spoof).reason, "frame json refused");
  const getter = structuredClone(table);
  Object.defineProperty(getter.entries[0], "label", {
    enumerable: true,
    configurable: true,
    get() {
      return "azgrid";
    },
  });
  assert.equal(checkCap7(getter).reason, "accessor refused");
  let indexReads = 0;
  const indexGetter = structuredClone(table);
  const first = indexGetter.entries[0];
  Object.defineProperty(indexGetter.entries, "0", {
    enumerable: true,
    configurable: true,
    get() {
      indexReads += 1;
      return first;
    },
  });
  assert.equal(checkCap7(indexGetter).reason, "accessor refused");
  assert.equal(indexReads, 0);
  const slotGetter = structuredClone(table);
  Object.defineProperty(slotGetter.per_node_aziel_slots.reserved, "0", {
    enumerable: true,
    configurable: true,
    get() {
      return "ae";
    },
  });
  assert.equal(checkCap7(slotGetter).reason, "accessor refused");
  const claimable = structuredClone(table);
  claimable.per_node_aziel_slots.user_claimable = 2;
  assert.equal(checkCap7(claimable).reason, "3 user-claimable slots");
  const counted = structuredClone(table);
  counted.per_node_aziel_slots.reserved_count = 3;
  assert.equal(checkCap7(counted).reason, "4 reserved slots");
});

test("array-like objects, symbol keys, iterators, and a lying toString are refused or ignored", () => {
  const reservedLike = structuredClone(table);
  reservedLike.per_node_aziel_slots.reserved = { 0: "ae", 1: "corpus", 2: "godlock", 3: "hdj", length: 4 };
  assert.equal(checkCap7(reservedLike).reason, "4 reserved slots");
  const entriesLike = structuredClone(table);
  const fakeEntries = { length: entriesLike.entries.length };
  entriesLike.entries.forEach((row, index) => {
    fakeEntries[index] = row;
  });
  entriesLike.entries = fakeEntries;
  assert.equal(checkCap7(entriesLike).reason, "exactly 7 names");
  const symbol = structuredClone(table);
  symbol.entries[0][Symbol.for("extra")] = 1;
  assert.equal(checkCap7(symbol).reason, "symbol key refused");
  const iterating = structuredClone(table);
  iterating.entries[Symbol.iterator] = function* iterate() {
    throw new Error("iterator");
  };
  assert.equal(checkCap7(iterating).reason, "symbol key refused");
  const labelObject = structuredClone(table);
  labelObject.entries[0].label = { text: "azgrid" };
  assert.equal(checkCap7(labelObject).reason, "label refused");
  let labelCalls = 0;
  const labelFn = structuredClone(table);
  labelFn.entries[0].label = {
    toString() {
      labelCalls += 1;
      return "azgrid";
    },
  };
  assert.equal(checkCap7(labelFn).ok, false);
  assert.equal(labelCalls, 0);
  const { proxy, revoke } = Proxy.revocable(structuredClone(table), {});
  revoke();
  assert.equal(checkCap7(proxy).reason, "proxy refused");
  let reads = 0;
  const trap = new Proxy(structuredClone(table), {
    get(obj, key, recv) {
      reads += 1;
      if (key === "cap7_is_icann") return true;
      return Reflect.get(obj, key, recv);
    },
  });
  assert.equal(checkCap7(trap).reason, "proxy refused");
  assert.equal(reads, 0);
});

test("an array toJSON and a reserved toString are not used", () => {
  let arrayCalls = 0;
  const entries = structuredClone(table);
  entries.entries.toJSON = () => {
    arrayCalls += 1;
    return [];
  };
  assert.equal(checkCap7(entries).reason, "toJSON refused");
  assert.equal(arrayCalls, 0);
  let reservedCalls = 0;
  const slots = structuredClone(table);
  const label = () => {
    reservedCalls += 1;
    return "ae";
  };
  slots.per_node_aziel_slots.reserved = [label, label, label, label];
  const checked = checkCap7(slots);
  assert.equal(checked.ok, false);
  assert.equal(reservedCalls, 0);
});

test("cap7_is_icann and a row public flag are refused", () => {
  const icann = structuredClone(table);
  icann.cap7_is_icann = true;
  assert.equal(checkCap7(icann).reason, "cap7_is_icann must be false");
  const row = structuredClone(table);
  row.entries[0].public_icann = true;
  assert.equal(checkCap7(row).reason, "public icann and egress stay false");
  const tableFlag = structuredClone(table);
  tableFlag.public_icann = true;
  assert.equal(checkCap7(tableFlag).reason, "public icann and egress stay false");
  const egress = structuredClone(table);
  egress.public_egress = true;
  assert.equal(checkCap7(egress).reason, "public icann and egress stay false");
  const extraIndex = structuredClone(table);
  extraIndex.entries.extra = true;
  assert.equal(checkCap7(extraIndex).reason, "unknown key");
  const nested = structuredClone(table);
  nested.per_node_aziel_slots.reserved = [["ae"], ["corpus"], ["godlock"], ["hdj"]];
  assert.equal(checkCap7(nested).reason, "4 reserved slots");
});

test("an own __proto__ key does not change the prototype", () => {
  const protoBefore = Object.getPrototypeOf({});
  const row = structuredClone(table);
  Object.defineProperty(row.entries[0], "__proto__", {
    enumerable: true,
    configurable: true,
    writable: true,
    value: { admin: true },
  });
  assert.equal(Object.getPrototypeOf(row.entries[0]), Object.prototype);
  const result = checkCap7(row);
  assert.equal(result.ok, false);
  assert.equal(result.reason, "unknown key");
  assert.equal(Object.getPrototypeOf({}), protoBefore);
  assert.equal({}.admin, undefined);
});

test("a true resolves_to_hub is refused", () => {
  const broken = structuredClone(table);
  broken.entries[0].resolves_to_hub = true;
  assert.equal(checkCap7(broken).reason, "resolves_to_hub must be false");
});
