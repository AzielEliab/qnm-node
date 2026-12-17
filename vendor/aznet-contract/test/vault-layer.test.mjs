import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { canonical, canonicalBytes, emptyChain, frameHash, GENESIS, parseStrictJson, sha256Hex, verifyFrame, WIRE } from "../lib/spine.mjs";
import {
  acceptLumenFrame,
  admitHandoff,
  admitLattice,
  assembleReceipt,
  checkTierConfig,
  coldMultiShelf,
  commitReceipt,
  crossHash,
  emptyLattice,
  emptySpool,
  exposeArk,
  holdPacket,
  labelHash,
  mirageDoor,
  openVaultKey,
  promoteTier,
  quarantineHold,
  releaseSpool,
  syncTiebreak,
  tierDocument,
  TIERS,
  vaultAccess,
} from "../lib/vault.mjs";
import { pair, withSig } from "./helpers.mjs";

const vector = parseStrictJson(readFileSync(new URL("../vault-layer.vector.json", import.meta.url), "utf8"));
const spine = parseStrictJson(readFileSync(new URL("../plane-p-frame.vector.json", import.meta.url), "utf8"));
const handoffSchema = parseStrictJson(readFileSync(new URL("../vault-handoff.schema.json", import.meta.url), "utf8"));
const tierSchema = parseStrictJson(readFileSync(new URL("../vault-tier.schema.json", import.meta.url), "utf8"));
const receiptSchema = parseStrictJson(readFileSync(new URL("../vault-receipt.schema.json", import.meta.url), "utf8"));
const source = readFileSync(new URL("../lib/vault.mjs", import.meta.url), "utf8");
const doc = readFileSync(new URL("../vault-layer.md", import.meta.url), "utf8");

const CIPHER = "vault-ciphertext-exact";

function gate(extra = {}) {
  return {
    scope: "low_risk_write",
    confirm: true,
    path: "operator-local-vault-key",
    exists: () => true,
    role: "oracle",
    band: 1,
    cleaner_fresh: true,
    ...extra,
  };
}

function operatorTiers() {
  return {
    first_layer: { age: "operator-age-first", traffic_timing: "operator-timing-first" },
    midterm: { age: "operator-age-mid", traffic_timing: "operator-timing-mid" },
    historical_master: { age: "operator-age-master", traffic_timing: "operator-timing-master" },
  };
}

function packetBody() {
  return {
    packet_hash: vector.packet_hash,
    frame_hash: vector.frame_hash,
    ciphertext: CIPHER,
  };
}

function ackBody() {
  return {
    trigger: "ack",
    tier: "first_layer",
    packet_hash: vector.packet_hash,
    frame_hash: vector.frame_hash,
    ack_hashes: [vector.ack_hash],
    ciphertext: CIPHER,
  };
}

function sha512Hex(text) {
  return createHash("sha512").update(text, "utf8").digest("hex");
}

function same(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function typeOk(type, value) {
  if (type === "object") return value !== null && typeof value === "object" && !Array.isArray(value);
  if (type === "array") return Array.isArray(value);
  if (type === "string") return typeof value === "string";
  if (type === "boolean") return typeof value === "boolean";
  if (type === "integer") return typeof value === "number" && Number.isInteger(value);
  if (type === "null") return value === null;
  return false;
}

function matches(schema, value, path) {
  const problems = [];
  if (Object.hasOwn(schema, "const") && !same(schema.const, value)) problems.push(`${path} const`);
  if (schema.enum && !schema.enum.some((item) => same(item, value))) problems.push(`${path} enum`);
  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((type) => typeOk(type, value))) problems.push(`${path} type`);
  }
  if (schema.pattern && (typeof value !== "string" || !new RegExp(schema.pattern).test(value))) {
    problems.push(`${path} pattern`);
  }
  if (schema.minLength !== undefined && (typeof value !== "string" || value.length < schema.minLength)) {
    problems.push(`${path} minLength`);
  }
  if (schema.minimum !== undefined && !(typeof value === "number" && value >= schema.minimum)) problems.push(`${path} minimum`);
  if (schema.maximum !== undefined && !(typeof value === "number" && value <= schema.maximum)) problems.push(`${path} maximum`);
  if (schema.type === "object" || schema.properties || schema.required) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) problems.push(`${path} object`);
    else {
      for (const key of schema.required || []) {
        if (!Object.hasOwn(value, key)) problems.push(`${path}.${key} required`);
      }
      const props = schema.properties || {};
      if (schema.additionalProperties === false) {
        for (const key of Object.keys(value)) {
          if (!Object.hasOwn(props, key)) problems.push(`${path}.${key} extra`);
        }
      }
      for (const key of Object.keys(props)) {
        if (Object.hasOwn(value, key)) problems.push(...matches(props[key], value[key], `${path}.${key}`));
      }
    }
  }
  if (schema.type === "array" || schema.prefixItems || schema.items) {
    if (!Array.isArray(value)) problems.push(`${path} array`);
    else {
      if (schema.minItems !== undefined && value.length < schema.minItems) problems.push(`${path} minItems`);
      if (schema.maxItems !== undefined && value.length > schema.maxItems) problems.push(`${path} maxItems`);
      const prefix = schema.prefixItems || [];
      prefix.forEach((sub, index) => {
        if (index < value.length) problems.push(...matches(sub, value[index], `${path}[${index}]`));
      });
      if (schema.items && schema.items !== false) {
        for (let index = prefix.length; index < value.length; index += 1) {
          problems.push(...matches(schema.items, value[index], `${path}[${index}]`));
        }
      }
      if (schema.items === false && value.length > prefix.length) problems.push(`${path} items`);
    }
  }
  if (schema.oneOf) {
    const hits = schema.oneOf.filter((sub) => matches(sub, value, path).length === 0);
    if (hits.length !== 1) problems.push(`${path} oneOf`);
  }
  return problems;
}

function heldSpool() {
  const spool = emptySpool();
  const held = holdPacket(spool, packetBody(), gate());
  assert.equal(held.ok, true, held.code);
  return spool;
}

function packetId() {
  return `${vector.packet_hash}\n${vector.frame_hash}`;
}

function admittedSpool() {
  const spool = heldSpool();
  const got = admitHandoff(spool, ackBody(), gate());
  assert.equal(got.ok, true, got.code);
  return spool;
}

function place(tier = "first_layer") {
  return {
    packet_hash: vector.packet_hash,
    frame_hash: vector.frame_hash,
    tier,
    age_from: "first_admission",
  };
}

function minted(extra = {}) {
  return assembleReceipt({
    packet_hash: vector.packet_hash,
    frame_hash: vector.frame_hash,
    ack_hashes: [vector.ack_hash],
    tier: "first_layer",
    custodial_hex: vector.custodial_hex,
    quarantine_hex: vector.quarantine_hex,
    ciphertext: CIPHER,
    ...extra,
  });
}

function rebind(receipt) {
  const copy = { ...receipt };
  delete copy.binding;
  copy.binding = sha256Hex(canonicalBytes(copy));
  return copy;
}

function lumenText(frame = spine.frame) {
  return JSON.stringify(frame);
}

test("the vector matches the spine bytes, the insertion-order samples, and the schemas", () => {
  assert.equal(vector.v, "AZN-VAULT-LAYER-1.0");
  assert.equal(vector.author, "Aziel Eliab");
  assert.equal(vector.status, "NOT-READY");
  assert.equal(vector.readout, "a4f859a4");
  assert.equal(vector.packet_hash, spine.payload_hash);
  assert.equal(vector.frame_hash, spine.canonical_sha256);
  assert.equal(frameHash(spine.frame), vector.frame_hash);
  assert.equal(vector.test_pin_public_key, spine.public_key_a);
  assert.equal(vector.linkage, "hash-linked, unsigned");
  assert.equal(sha512Hex(vector.custodial_preimage), vector.custodial_hex);
  assert.equal(sha512Hex(vector.quarantine_preimage), vector.quarantine_hex);
  assert.equal(vector.custodial_hex.length, 128);
  assert.notEqual(vector.custodial_hex, vector.quarantine_hex);
  const { a, b } = pair();
  const ack = withSig(b.privateKey, {
    v: WIRE,
    kind: "ack",
    src_handle: b.handle,
    dst_handle: a.handle,
    seq: 1,
    prev_hash: GENESIS,
    payload_hash: vector.packet_hash,
    packet_id: vector.frame_hash,
    ack_level: "received",
    public_key: b.publicKey,
  });
  assert.equal(verifyFrame(ack).ok, true);
  assert.equal(frameHash(ack), vector.ack_hash);
  assert.equal(canonical(vector.handoff), vector.handoff_canonical_utf8);
  assert.equal(sha256Hex(canonicalBytes(vector.handoff)), vector.handoff_sha256);
  assert.equal(canonical(vector.receipt), vector.receipt_canonical_utf8);
  assert.equal(sha256Hex(canonicalBytes(vector.receipt)), vector.receipt_sha256);
  assert.equal(vector.handoff.age, null);
  assert.equal(vector.handoff.traffic_timing, null);
  assert.equal(vector.handoff.age_status, "TBD");
  assert.equal(vector.handoff.timing_status, "TBD");
  assert.equal(vector.handoff.lumen_encrypted, false);
  assert.equal(vector.receipt.rehash, false);
  assert.equal(vector.receipt.quarantine_durable, false);
  assert.deepEqual(matches(handoffSchema, vector.handoff, "handoff"), []);
  assert.deepEqual(matches(receiptSchema, vector.receipt, "receipt"), []);
  assert.equal(vector.tiers.length, 3);
  vector.tiers.forEach((tier, index) => {
    assert.equal(tier.id, TIERS[index]);
    assert.equal(tier.age, null);
    assert.equal(tier.traffic_timing, null);
    assert.deepEqual(matches(tierSchema, tier, tier.id), []);
  });
  assert.deepEqual(vector.lattice.cases.map((row) => row.code), ["LATTICE-DOUBLE", "LATTICE-SYNC-NO-OFFLINE"]);
  assert.deepEqual(vector.lattice.offline_carriers, ["photon_qr", "sd_card", "usb", "nfc"]);
});

test("the spool refuses deletion until a receipt binds both hashes", () => {
  const spool = heldSpool();
  const id = `${vector.packet_hash}\n${vector.frame_hash}`;
  const packet = spool.packets[id];
  const admitted = admitHandoff(spool, { ...ackBody(), age: "30d", traffic_timing: "fast" }, gate());
  assert.equal(admitted.ok, true, admitted.code);
  assert.equal(admitted.deleted, false);
  assert.equal(admitted.handoff.age, null);
  assert.equal(admitted.handoff.traffic_timing, null);
  assert.equal(canonical(admitted.handoff), vector.handoff_canonical_utf8);
  assert.equal(spool.packets[id], packet);
  const early = releaseSpool(spool, packetBody(), gate());
  assert.equal(early.code, "AZN-VAULT-DELETE-BEFORE-RECEIPT");
  assert.equal(early.decryption_complete, false);
  assert.equal(spool.packets[id], packet);
  const built = assembleReceipt({
    packet_hash: vector.packet_hash,
    frame_hash: vector.frame_hash,
    ack_hashes: [vector.ack_hash],
    tier: "first_layer",
    custodial_hex: vector.custodial_hex,
    quarantine_hex: vector.quarantine_hex,
    ciphertext: CIPHER,
  });
  assert.equal(built.ok, true, built.code);
  assert.equal(canonical(built.receipt), vector.receipt_canonical_utf8);
  const stored = commitReceipt(spool, built.receipt, gate());
  assert.equal(stored.ok, true, stored.code);
  assert.equal(stored.deleted, false);
  assert.equal(spool.packets[id], packet);
  spool.receipts[id].frame_hash = "cd".repeat(32);
  const mismatch = releaseSpool(spool, packetBody(), gate());
  assert.equal(mismatch.code, "AZN-VAULT-DELETE-BEFORE-RECEIPT");
  assert.equal(spool.packets[id], packet);
  spool.receipts[id].frame_hash = vector.frame_hash;
  const quiet = releaseSpool(spool, packetBody(), gate({ confirm: "true" }));
  assert.equal(quiet.code, "CONFIRM-REQUIRED");
  assert.equal(spool.packets[id], packet);
  const released = releaseSpool(spool, packetBody(), gate());
  assert.equal(released.ok, true, released.code);
  assert.equal(released.deleted, true);
  assert.equal(Object.hasOwn(spool.packets, id), false);
});

test("lattice vectors refuse a double place and a sync with no offline copy", () => {
  const hash = vector.lattice.frame_hash;
  const first = emptyLattice();
  const placed = admitLattice(first, { frame_hash: hash, carrier: "photon_qr" }, gate());
  assert.equal(placed.ok, true, placed.code);
  assert.equal(placed.side, "secondary");
  const doubled = admitLattice(first, { frame_hash: hash, carrier: "online" }, gate());
  assert.equal(doubled.code, vector.lattice.cases[0].code);
  assert.equal(Object.hasOwn(first.primary, hash), false);
  const online = emptyLattice();
  assert.equal(admitLattice(online, { frame_hash: hash, carrier: "online" }, gate()).side, "primary");
  const missing = syncTiebreak(online, { frame_hash: hash }, gate());
  assert.equal(missing.code, vector.lattice.cases[1].code);
  assert.equal(Object.hasOwn(online.secondary, hash), false);
  for (const carrier of vector.lattice.offline_carriers) {
    const lattice = emptyLattice();
    const got = admitLattice(lattice, { frame_hash: hash, carrier }, gate());
    assert.equal(got.side, "secondary", carrier);
    const synced = syncTiebreak(lattice, { frame_hash: hash }, gate());
    assert.equal(synced.ok, true, synced.code);
    assert.equal(synced.primary_copy, false);
    assert.equal(synced.tiebreak, "synced");
    assert.equal(Object.hasOwn(lattice.primary, hash), false);
  }
  const forced = admitLattice(emptyLattice(), { frame_hash: hash, carrier: "nfc", side: "primary" }, gate());
  assert.equal(forced.code, "AZN-VAULT-LATTICE-CARRIER");
  const both = emptyLattice();
  both.primary[hash] = { carrier: "online" };
  both.secondary[hash] = { carrier: "usb" };
  assert.equal(syncTiebreak(both, { frame_hash: hash }, gate()).code, "LATTICE-DOUBLE");
});

test("published tier records stay TBD and promotion is a manual confirmed mutate", () => {
  const published = {};
  for (const id of TIERS) {
    const row = tierDocument(id);
    assert.equal(row.tier.age, null);
    assert.equal(row.tier.traffic_timing, null);
    assert.equal(row.tier.age_from, "first_admission");
    assert.equal(row.tier.scheduler, false);
    published[id] = row.tier;
  }
  assert.equal(checkTierConfig(published).code, "AZN-VAULT-TIER-AGE-UNSET");
  const aged = {
    first_layer: { age: "operator-age-first", traffic_timing: null },
    midterm: { age: "operator-age-mid", traffic_timing: "operator-timing-mid" },
    historical_master: { age: "operator-age-master", traffic_timing: "operator-timing-master" },
  };
  assert.equal(checkTierConfig(aged).code, "AZN-VAULT-TIER-TIMING-UNSET");
  const sameTiming = operatorTiers();
  sameTiming.midterm.traffic_timing = sameTiming.first_layer.traffic_timing;
  assert.equal(checkTierConfig(sameTiming).code, "AZN-VAULT-TIER-TIMING-SAME");
  const spool = admittedSpool();
  const moved = promoteTier(spool, place(), gate({ to: "midterm", tiers: operatorTiers(), role: "guards" }));
  assert.equal(moved.ok, true, moved.code);
  assert.equal(moved.from, "first_layer");
  assert.equal(moved.to, "midterm");
  assert.equal(moved.manual, true);
  assert.equal(moved.scheduler, false);
  assert.equal(spool.tiers[packetId()], "midterm");
  const master = promoteTier(
    spool,
    place("midterm"),
    gate({ to: "historical_master", band: 200, tiers: operatorTiers() }),
  );
  assert.equal(master.ok, true, master.code);
  assert.equal(spool.tiers[packetId()], "historical_master");
  const blocked = promoteTier(
    spool,
    place("historical_master"),
    gate({ to: "first_layer", band: 1, tiers: operatorTiers() }),
  );
  assert.equal(blocked.code, "AZN-VAULT-TIER-ORDER");
  assert.equal(spool.tiers[packetId()], "historical_master");
});

test("lumen egress uses the spine checker, the pin, the scope gate, and not a reversed door", () => {
  const payload = Buffer.from(spine.payload_utf8, "utf8");
  const stateless = acceptLumenFrame({
    text: lumenText(),
    pin: vector.test_pin_public_key,
    direction: "lumen-to-aznet",
    payload,
    scope: "low_risk_write",
    confirm: true,
  });
  assert.equal(stateless.ok, true, stateless.code);
  assert.equal(stateless.stored, false);
  const chain = emptyChain();
  const before = JSON.stringify(chain);
  const refused = acceptLumenFrame({
    text: lumenText(),
    pin: spine.public_key_a,
    direction: "lumen-to-aznet",
    payload,
    scope: "low_risk_write",
    confirm: "yes",
    chain,
    expected_tip: GENESIS,
  });
  assert.equal(refused.code, "CONFIRM-REQUIRED");
  assert.equal(JSON.stringify(chain), before);
  const accepted = acceptLumenFrame({
    text: lumenText(),
    pin: vector.test_pin_public_key,
    direction: "lumen-to-aznet",
    payload,
    scope: "high_risk",
    confirm: true,
    chain,
    expected_tip: GENESIS,
  });
  assert.equal(accepted.ok, true, accepted.code);
  assert.equal(accepted.stored, true);
  assert.equal(accepted.direction, "lumen-to-aznet");
  assert.equal(accepted.door, "not-reversed");
  assert.equal(accepted.decryption_complete, false);
  assert.equal(chain.tips.packets[spine.handle_a].hash, accepted.frame_hash);
  assert.equal(mirageDoor({ from: "jeeves", to: "oracle" }).ok, true);
  assert.equal(mirageDoor({ from: "oracle", to: "lumen" }).ok, true);
  assert.equal(mirageDoor({ from: "lumen", to: "oracle" }).code, "AZN-VAULT-DOOR-REVERSAL");
  assert.equal(mirageDoor({ from: "lumen", to: "aznet" }).code, "AZN-VAULT-DOOR-REVERSAL");
});

test("the key hook, the ark vault, quarantine, and the shelf count stay closed", () => {
  let seen = 0;
  const opened = openVaultKey({
    path: "operator-local-vault-key",
    exists(path) {
      seen += 1;
      assert.equal(path, "operator-local-vault-key");
      return true;
    },
  });
  assert.equal(opened.ok, true, opened.code);
  assert.equal(opened.key_bytes, "ABSENT");
  assert.equal(opened.loaded, false);
  assert.equal(seen, 1);
  assert.equal(openVaultKey({ path: "operator-local-vault-key", exists: () => false }).code, "AZN-VAULT-KEY-ABSENT");
  assert.equal(openVaultKey({}).code, "AZN-VAULT-KEY-ABSENT");
  assert.equal(
    openVaultKey({ path: "operator-local-vault-key", exists: () => true, role: "pointer-observer" }).code,
    "AZN-VAULT-POINTER-OBSERVER-KEY",
  );
  assert.equal(exposeArk({}).code, "AZN-VAULT-ARK-MESH");
  assert.equal(exposeArk({ mesh_visible: true }).code, "AZN-VAULT-ARK-MESH");
  const hidden = exposeArk({ mesh_visible: false });
  assert.equal(hidden.ok, true, hidden.code);
  assert.equal(hidden.mesh_visible, false);
  const local = "/operator/quarantine";
  assert.equal(quarantineHold({ path: local, operator_local_path: local, durable: false }).durable, false);
  assert.equal(quarantineHold({ path: local, operator_local_path: local, durable: true }).code, "AZN-VAULT-QUARANTINE-NOT-DURABLE");
  assert.equal(
    quarantineHold({ path: "/other", operator_local_path: local, durable: false }).code,
    "AZN-VAULT-QUARANTINE-NOT-DURABLE",
  );
  assert.equal(coldMultiShelf({ independent_shelves: 2, vault_is_shelf: false, complete: false }).code, "AZN-VAULT-SHELF-COUNT");
  assert.equal(coldMultiShelf({ independent_shelves: 3, vault_is_shelf: true, complete: false }).code, "AZN-VAULT-SHELF-COUNT");
  assert.equal(coldMultiShelf({ independent_shelves: 3, vault_is_shelf: false, complete: true }).code, "AZN-VAULT-SHELF-COUNT");
  const shelves = coldMultiShelf({ independent_shelves: 3, vault_is_shelf: false, complete: false });
  assert.equal(shelves.ok, true, shelves.code);
  assert.equal(shelves.required, 3);
  assert.equal(shelves.name, "COLD-MULTI-SHELF");
  assert.equal(shelves.complete, false);
  assert.equal(shelves.met_by_vault, false);
});

test("refusal mutants", () => {
  const mutants = [
    ["timing-unset", "AZN-VAULT-TIER-TIMING-UNSET", () => checkTierConfig({
      first_layer: { age: "operator-age-first", traffic_timing: "operator-timing-first" },
      midterm: { age: "operator-age-mid", traffic_timing: "" },
      historical_master: { age: "operator-age-master", traffic_timing: "operator-timing-master" },
    })],
    ["age-unset", "AZN-VAULT-TIER-AGE-UNSET", () => checkTierConfig({
      first_layer: { age: null, traffic_timing: "operator-timing-first" },
      midterm: { age: "operator-age-mid", traffic_timing: "operator-timing-mid" },
      historical_master: { age: "operator-age-master", traffic_timing: "operator-timing-master" },
    })],
    ["timing-same", "AZN-VAULT-TIER-TIMING-SAME", () => {
      const tiers = operatorTiers();
      tiers.historical_master.traffic_timing = tiers.midterm.traffic_timing;
      return checkTierConfig(tiers);
    }],
    ["age-basis", "AZN-VAULT-AGE-BASIS", () => {
      const spool = admittedSpool();
      const got = promoteTier(spool, { ...place(), age_from: "per_step" }, gate({ to: "midterm", tiers: operatorTiers() }));
      assert.equal(spool.tiers[packetId()], "first_layer");
      return got;
    }],
    ["promoter-role", "AZN-VAULT-PROMOTER-ROLE", () => {
      const spool = admittedSpool();
      const got = promoteTier(spool, place(), gate({ to: "midterm", role: "witness", tiers: operatorTiers() }));
      assert.equal(spool.tiers[packetId()], "first_layer");
      return got;
    }],
    ["cleaner-stale", "AZN-VAULT-CLEANER-STALE", () => {
      const spool = admittedSpool();
      const got = promoteTier(spool, place(), gate({ to: "midterm", cleaner_fresh: false, tiers: operatorTiers() }));
      assert.equal(spool.tiers[packetId()], "first_layer");
      return got;
    }],
    ["scheduler", "AZN-VAULT-NO-SCHEDULER", () => {
      const spool = admittedSpool();
      const got = promoteTier(spool, place(), gate({ to: "midterm", scheduler: true, tiers: operatorTiers() }));
      assert.equal(spool.tiers[packetId()], "first_layer");
      return got;
    }],
    ["tier-skip", "AZN-VAULT-TIER-ORDER", () => {
      const spool = admittedSpool();
      const got = promoteTier(spool, place(), gate({ to: "historical_master", band: 200, tiers: operatorTiers() }));
      assert.equal(spool.tiers[packetId()], "first_layer");
      return got;
    }],
    ["delete-before-receipt", "AZN-VAULT-DELETE-BEFORE-RECEIPT", () => releaseSpool(heldSpool(), packetBody(), gate())],
    ["key-absent", "AZN-VAULT-KEY-ABSENT", () => holdPacket(emptySpool(), packetBody(), gate({ exists: () => false }))],
    ["key-hook-missing", "AZN-VAULT-KEY-ABSENT", () => holdPacket(emptySpool(), packetBody(), gate({ exists: undefined }))],
    ["pointer-observer-key", "AZN-VAULT-POINTER-OBSERVER-KEY", () => holdPacket(
      emptySpool(),
      packetBody(),
      gate({ key_role: "pointer-observer" }),
    )],
    ["ciphertext-absent", "AZN-VAULT-CIPHERTEXT-ABSENT", () => holdPacket(emptySpool(), {
      packet_hash: vector.packet_hash,
      frame_hash: vector.frame_hash,
    }, gate())],
    ["ciphertext-mutated", "AZN-VAULT-CIPHERTEXT-MUTATED", () => admitHandoff(
      heldSpool(),
      { ...ackBody(), stored: "other-bytes" },
      gate(),
    )],
    ["lumen-encrypt-claim", "AZN-VAULT-LUMEN-ENCRYPT-CLAIM", () => admitHandoff(
      heldSpool(),
      { ...ackBody(), lumen_encrypted: true },
      gate(),
    )],
    ["plaintext", "AZN-VAULT-PLAINTEXT", () => holdPacket(emptySpool(), { ...packetBody(), plaintext: "no" }, gate())],
    ["ack-empty", "AZN-VAULT-ACK-HASH", () => admitHandoff(heldSpool(), { ...ackBody(), ack_hashes: [] }, gate())],
    ["trigger", "AZN-VAULT-TRIGGER", () => admitHandoff(heldSpool(), { ...ackBody(), trigger: "poll" }, gate())],
    ["handoff-tier", "AZN-VAULT-TIER-ORDER", () => admitHandoff(heldSpool(), { ...ackBody(), tier: "midterm" }, gate())],
    ["hash-cross", "AZN-VAULT-HASH-RULE-CROSS", () => labelHash({
      name: "custodial",
      hex: vector.packet_hash,
      rule: "sha256-sorted-canonical",
      side: "aznet",
    })],
    ["hash-rehash", "AZN-VAULT-HASH-RULE-CROSS", () => labelHash({
      name: "custodial",
      hex: vector.custodial_hex,
      rule: "sha512-insertion-order",
      side: "lumen",
      rehash: true,
    })],
    ["hash-preimage", "AZN-VAULT-HASH-RULE-CROSS", () => labelHash({
      name: "quarantine",
      hex: vector.quarantine_hex,
      rule: "sha512-insertion-order",
      side: "lumen",
      preimage: vector.quarantine_preimage,
    })],
    ["cross-call", "AZN-VAULT-HASH-RULE-CROSS", () => crossHash({
      from_rule: "sha256-sorted-canonical",
      to_rule: "sha512-insertion-order",
    })],
    ["acl-low", "AZN-VAULT-ACL-BAND", () => vaultAccess({ band: 0, op: "read", role: "oracle" })],
    ["acl-high", "AZN-VAULT-ACL-BAND", () => vaultAccess({ band: 201, op: "write", role: "oracle" })],
    ["acl-master", "AZN-VAULT-ACL-MASTER-ROLE", () => vaultAccess({
      band: 200,
      op: "write",
      role: "reader",
      tier: "historical_master",
    })],
    ["door-reverse", "AZN-VAULT-DOOR-REVERSAL", () => acceptLumenFrame({
      text: lumenText(),
      pin: spine.public_key_a,
      direction: "lumen-to-aznet",
      door_reversal: true,
      payload: Buffer.from(spine.payload_utf8, "utf8"),
    })],
    ["pin-missing", "AZN-VAULT-LUMEN-KEY-UNPINNED", () => acceptLumenFrame({
      text: lumenText(),
      pin: "",
      direction: "lumen-to-aznet",
      payload: Buffer.from(spine.payload_utf8, "utf8"),
    })],
    ["pin-mismatch", "AZN-VAULT-LUMEN-KEY-MISMATCH", () => acceptLumenFrame({
      text: lumenText(),
      pin: spine.public_key_b,
      direction: "lumen-to-aznet",
      payload: Buffer.from(spine.payload_utf8, "utf8"),
    })],
    ["bad-signature", "signature does not verify", () => {
      const frame = { ...spine.frame, sig: `${spine.frame.sig.slice(0, -1)}${spine.frame.sig.endsWith("A") ? "B" : "A"}` };
      return acceptLumenFrame({
        text: lumenText(frame),
        pin: spine.public_key_a,
        direction: "lumen-to-aznet",
        payload: Buffer.from(spine.payload_utf8, "utf8"),
      });
    }],
    ["duplicate-key", "DUPLICATE_JSON_KEY", () => acceptLumenFrame({
      text: '{"v":"AZN-SPINE-FRAME-1.0","v":"OTHER"}',
      pin: spine.public_key_a,
      direction: "lumen-to-aznet",
    })],
    ["noncanonical-number", "NONCANONICAL_NUMBER", () => acceptLumenFrame({
      text: lumenText().replace('"seq":1', '"seq":1.0'),
      pin: spine.public_key_a,
      direction: "lumen-to-aznet",
    })],
    ["read-only", "TOOL-OUT-OF-SCOPE", () => acceptLumenFrame({
      text: lumenText(),
      pin: spine.public_key_a,
      direction: "lumen-to-aznet",
      payload: Buffer.from(spine.payload_utf8, "utf8"),
      scope: "read_only",
      confirm: true,
    })],
    ["cost-held", "COST-HELD", () => holdPacket(emptySpool(), packetBody(), gate({ costIncurring: true }))],
    ["confirm-string", "CONFIRM-REQUIRED", () => holdPacket(emptySpool(), packetBody(), gate({ confirm: "true" }))],
    ["quarantine-durable", "AZN-VAULT-QUARANTINE-NOT-DURABLE", () => quarantineHold({
      path: "/operator/quarantine",
      operator_local_path: "/operator/quarantine",
      durable: true,
    })],
    ["shelf-short", "AZN-VAULT-SHELF-COUNT", () => coldMultiShelf({ independent_shelves: 0, vault_is_shelf: false, complete: false })],
    ["status", "AZN-VAULT-STATUS", () => {
      const spool = heldSpool();
      admitHandoff(spool, ackBody(), gate());
      const receipt = assembleReceipt({
        packet_hash: vector.packet_hash,
        frame_hash: vector.frame_hash,
        ack_hashes: [vector.ack_hash],
        tier: "first_layer",
        custodial_hex: vector.custodial_hex,
        quarantine_hex: vector.quarantine_hex,
        ciphertext: CIPHER,
      }).receipt;
      receipt.status = "READY";
      return commitReceipt(spool, receipt, gate());
    }],
    ["decrypt-claim", "AZN-VAULT-DECRYPT-CLAIM", () => {
      const spool = heldSpool();
      admitHandoff(spool, ackBody(), gate());
      const receipt = assembleReceipt({
        packet_hash: vector.packet_hash,
        frame_hash: vector.frame_hash,
        ack_hashes: [vector.ack_hash],
        tier: "first_layer",
        custodial_hex: vector.custodial_hex,
        quarantine_hex: vector.quarantine_hex,
        ciphertext: CIPHER,
      }).receipt;
      receipt.decryption_complete = true;
      return commitReceipt(spool, receipt, gate());
    }],
    ["getter", "AZN-VAULT-INPUT", () => {
      let called = false;
      const body = { packet_hash: vector.packet_hash, frame_hash: vector.frame_hash };
      Object.defineProperty(body, "ciphertext", {
        enumerable: true,
        get() {
          called = true;
          return CIPHER;
        },
      });
      const got = holdPacket(emptySpool(), body, gate());
      assert.equal(called, false);
      return got;
    }],
    ["tojson", "AZN-VAULT-INPUT", () => {
      let called = false;
      const got = holdPacket(emptySpool(), {
        ...packetBody(),
        toJSON() {
          called = true;
          return {};
        },
      }, gate());
      assert.equal(called, false);
      return got;
    }],
  ];
  assert.equal(mutants.length, 41);
  for (const [name, code, run] of mutants) {
    const got = run();
    assert.equal(got.ok, false, name);
    assert.equal(got.code, code, name);
    assert.equal(got.decryption_complete, false, name);
    assert.equal(got.status, "NOT-READY", name);
  }
  assert.equal(vaultAccess({ band: 200, op: "read", role: "reader" }).ok, true);
  assert.equal(vaultAccess({ band: 1, op: "read", role: "reader", tier: "historical_master" }).ok, true);
  const ttl = heldSpool();
  const expired = admitHandoff(ttl, { ...ackBody(), trigger: "relay_ttl_expiry", ack_hashes: [] }, gate());
  assert.equal(expired.ok, true, expired.code);
  assert.equal(expired.handoff.trigger, "relay_ttl_expiry");
  assert.deepEqual(expired.handoff.ack_hashes, []);
  assert.equal(labelHash({
    name: "custodial",
    hex: "ab".repeat(64),
    rule: "sha512-insertion-order",
    side: "lumen",
  }).recomputed, false);
});

test("a re-hold after release is not deleted by the stale receipt", () => {
  const spool = admittedSpool();
  const id = packetId();
  const handoff = spool.handoffs[id];
  assert.equal(commitReceipt(spool, minted().receipt, gate()).ok, true);
  assert.equal(releaseSpool(spool, packetBody(), gate()).deleted, true);
  assert.equal(Object.hasOwn(spool.packets, id), false);
  const again = holdPacket(spool, { ...packetBody(), ciphertext: "other-ciphertext" }, gate());
  assert.equal(again.code, "AZN-VAULT-REHOLD");
  assert.equal(again.decryption_complete, false);
  assert.equal(Object.hasOwn(spool.packets, id), false);
  assert.equal(spool.handoffs[id], handoff);
  assert.equal(handoff.ciphertext, CIPHER);
  spool.packets[id] = {
    packet_hash: vector.packet_hash,
    frame_hash: vector.frame_hash,
    ciphertext: "other-ciphertext",
  };
  const released = releaseSpool(spool, packetBody(), gate());
  assert.equal(released.code, "AZN-VAULT-REHOLD");
  assert.equal(spool.packets[id].ciphertext, "other-ciphertext");
  assert.equal(spool.handoffs[id].ciphertext, CIPHER);
});

test("release refuses a planted packet whose ciphertext digest does not match", () => {
  const spool = admittedSpool();
  const id = packetId();
  assert.equal(commitReceipt(spool, minted().receipt, gate()).ok, true);
  const planted = {
    packet_hash: vector.packet_hash,
    frame_hash: vector.frame_hash,
    ciphertext: "other-ciphertext",
  };
  spool.packets[id] = planted;
  const released = releaseSpool(spool, packetBody(), gate());
  assert.equal(released.code, "AZN-VAULT-REHOLD");
  assert.equal(released.decryption_complete, false);
  assert.equal(spool.packets[id], planted);
  assert.equal(planted.ciphertext, "other-ciphertext");
});

function spoolBytes(spool) {
  return JSON.stringify({
    packets: spool.packets,
    handoffs: spool.handoffs,
    receipts: spool.receipts,
    tiers: spool.tiers,
  });
}

test("nested hash entries reject extra keys and the spool stays byte-identical", () => {
  function nest(index, extra) {
    const spool = admittedSpool();
    const before = spoolBytes(spool);
    const receipt = minted().receipt;
    receipt.hashes[index] = { ...receipt.hashes[index], ...extra };
    const got = commitReceipt(spool, rebind(receipt), gate());
    assert.equal(got.code, "AZN-VAULT-LINKAGE");
    assert.equal(got.ok, false);
    assert.equal(spoolBytes(spool), before);
    assert.equal(commitReceipt(spool, minted().receipt, gate()).ok, true);
  }
  nest(0, { signature: "x", signed_by: "x" });
  nest(0, { sig: "x", key_id: "x" });
  nest(3, { signature: "x", signed_by: "x" });
  nest(3, { sig: "x", key_id: "x" });
  const spool = admittedSpool();
  const before = spoolBytes(spool);
  const receipt = minted().receipt;
  const renamed = { ...receipt.hashes[0] };
  delete renamed.name;
  renamed.Name = renamed.hex ? receipt.hashes[0].name : "packet_hash";
  receipt.hashes[0] = renamed;
  assert.equal(commitReceipt(spool, rebind(receipt), gate()).code, "AZN-VAULT-LINKAGE");
  assert.equal(spoolBytes(spool), before);
  const proto = minted().receipt;
  Object.defineProperty(proto.hashes[3], "__proto__", {
    value: { extra: true },
    enumerable: true,
    configurable: true,
    writable: true,
  });
  Object.defineProperty(proto.hashes[3], "constructor", {
    value: "no",
    enumerable: true,
    configurable: true,
    writable: true,
  });
  const open = admittedSpool();
  const frozen = spoolBytes(open);
  assert.equal(commitReceipt(open, rebind(proto), gate()).code, "AZN-VAULT-LINKAGE");
  assert.equal(spoolBytes(open), frozen);
});

test("receipt assembly, charset, tier acl, and receipt field checks refuse", () => {
  const base = {
    packet_hash: vector.packet_hash,
    frame_hash: vector.frame_hash,
    ack_hashes: [vector.ack_hash],
    tier: "first_layer",
    custodial_hex: vector.custodial_hex,
    quarantine_hex: vector.quarantine_hex,
  };
  assert.equal(assembleReceipt({ ...base, ciphertext: "" }).code, "AZN-VAULT-CIPHERTEXT-ABSENT");
  assert.equal(assembleReceipt({ ...base }).code, "AZN-VAULT-CIPHERTEXT-ABSENT");
  for (const ciphertext of ["+", "/", "=", "ab+c", "ab/c", "ab=c", " ", "\uD800"]) {
    const got = assembleReceipt({ ...base, ciphertext });
    assert.equal(got.code, "AZN-VAULT-CIPHERTEXT-MUTATED", ciphertext);
    assert.equal(got.receipt, undefined, ciphertext);
  }
  assert.equal(assembleReceipt({ ...base, ciphertext: "az.A_Z~09-" }).ok, true);

  const tierSpool = admittedSpool();
  assert.equal(promoteTier(tierSpool, place(), gate({ to: "midterm", tiers: operatorTiers() })).ok, true);
  assert.equal(
    promoteTier(tierSpool, place("midterm"), gate({ to: "historical_master", band: 200, tiers: operatorTiers() })).ok,
    true,
  );
  const master = minted({ tier: "historical_master" }).receipt;
  const denied = commitReceipt(tierSpool, master, gate({ band: 1 }));
  assert.equal(denied.code, "AZN-VAULT-ACL-MASTER-ROLE");
  assert.equal(Object.hasOwn(tierSpool.receipts, packetId()), false);
  assert.equal(commitReceipt(tierSpool, master, gate({ band: 200 })).ok, true);

  function fieldKill(mutate, code) {
    const spool = admittedSpool();
    const before = spoolBytes(spool);
    const got = commitReceipt(spool, rebind(mutate(minted().receipt)), gate());
    assert.equal(got.code, code);
    assert.equal(spoolBytes(spool), before);
  }
  fieldKill((row) => ({ ...row, v: "OTHER" }), "AZN-VAULT-LINKAGE");
  fieldKill((row) => ({ ...row, author: "Other" }), "AZN-VAULT-LINKAGE");
  fieldKill((row) => ({ ...row, quarantine_durable: true }), "AZN-VAULT-QUARANTINE-NOT-DURABLE");
  fieldKill((row) => ({ ...row, rehash: true }), "AZN-VAULT-HASH-RULE-CROSS");

  const bare = heldSpool();
  const id = packetId();
  const packet = bare.packets[id];
  bare.receipts[id] = minted().receipt;
  const released = releaseSpool(bare, packetBody(), gate());
  assert.equal(released.code, "AZN-VAULT-RECEIPT-UNBOUND");
  assert.equal(bare.packets[id], packet);
});

test("killing checks for the ciphertext bind, the tier acl, and unknown receipt fields", () => {
  const spool = admittedSpool();
  const id = packetId();
  const wrong = minted().receipt;
  wrong.ciphertext_sha256 = sha256Hex(Buffer.from("other-ciphertext", "utf8"));
  const blocked = commitReceipt(spool, rebind(wrong), gate());
  assert.equal(blocked.code, "AZN-VAULT-REHOLD");
  assert.equal(Object.hasOwn(spool.receipts, id), false);
  const stored = commitReceipt(spool, minted().receipt, gate());
  assert.equal(stored.ok, true, stored.code);
  assert.equal(spool.receipts[id].ciphertext_sha256, sha256Hex(Buffer.from(CIPHER, "utf8")));

  const prior = spool.packets[id];
  assert.equal(promoteTier(spool, place(), gate({ to: "midterm", tiers: operatorTiers() })).ok, true);
  assert.equal(promoteTier(spool, place("midterm"), gate({ to: "historical_master", band: 200, tiers: operatorTiers() })).ok, true);
  assert.equal(spool.tiers[id], "historical_master");
  const holdMaster = holdPacket(spool, packetBody(), gate({ band: 1 }));
  assert.equal(holdMaster.code, "AZN-VAULT-ACL-MASTER-ROLE");
  assert.equal(spool.packets[id], prior);

  const fresh = admittedSpool();
  assert.equal(promoteTier(fresh, place(), gate({ to: "midterm", tiers: operatorTiers() })).ok, true);
  const masterBand = promoteTier(fresh, place("midterm"), gate({ to: "historical_master", band: 1, tiers: operatorTiers() }));
  assert.equal(masterBand.code, "AZN-VAULT-ACL-MASTER-ROLE");
  assert.equal(fresh.tiers[packetId()], "midterm");

  const hex = admittedSpool();
  const badHex = minted().receipt;
  badHex.ciphertext_sha256 = "zz";
  const hexRefused = commitReceipt(hex, rebind(badHex), gate());
  assert.equal(hexRefused.code, "AZN-VAULT-HASH");
  assert.equal(Object.hasOwn(hex.receipts, packetId()), false);
  assert.equal(commitReceipt(hex, minted().receipt, gate()).ok, true);

  const emptyCipher = assembleReceipt({
    packet_hash: vector.packet_hash,
    frame_hash: vector.frame_hash,
    ack_hashes: [vector.ack_hash],
    tier: "first_layer",
    custodial_hex: vector.custodial_hex,
    quarantine_hex: vector.quarantine_hex,
    ciphertext: "",
  });
  assert.equal(emptyCipher.code, "AZN-VAULT-CIPHERTEXT-ABSENT");
  assert.equal(emptyCipher.receipt, undefined);

  const held = heldSpool();
  const heldPacket = held.packets[packetId()];
  const mismatch = admitHandoff(held, { ...ackBody(), ciphertext: "other-ciphertext" }, gate());
  assert.equal(mismatch.code, "AZN-VAULT-CIPHERTEXT-MUTATED");
  assert.equal(held.packets[packetId()], heldPacket);
  assert.equal(Object.hasOwn(held.handoffs, packetId()), false);
  const bare = emptySpool();
  const surrogate = holdPacket(bare, { ...packetBody(), ciphertext: "\uD800" }, gate());
  assert.equal(surrogate.code, "AZN-VAULT-CIPHERTEXT-MUTATED");
  assert.equal(Object.keys(bare.packets).length, 0);

  const unmarked = admittedSpool();
  for (const [name, field, value] of [
    ["self-attested-false", "self_attested", false],
    ["attestation-other", "attestation", "other"],
  ]) {
    const body = rebind({ ...minted().receipt, [field]: value });
    const got = commitReceipt(unmarked, body, gate());
    assert.equal(got.code, "AZN-VAULT-LINKAGE", name);
    assert.equal(Object.hasOwn(unmarked.receipts, packetId()), false, name);
  }
  assert.equal(commitReceipt(unmarked, minted().receipt, gate()).ok, true);

  const fields = ["signature", "signed_by", "signer", "public_key", "key_id", "hmac", "note"];
  for (const field of fields) {
    const open = admittedSpool();
    const body = rebind({ ...minted().receipt, [field]: "extra" });
    const got = commitReceipt(open, body, gate());
    assert.equal(got.code, "AZN-VAULT-LINKAGE", field);
    assert.equal(Object.hasOwn(open.receipts, packetId()), false, field);
    assert.equal(commitReceipt(open, minted().receipt, gate()).ok, true, field);
  }

  const observer = holdPacket(emptySpool(), packetBody(), gate({ key_role: "pointer_observer" }));
  assert.equal(observer.code, "AZN-VAULT-POINTER-OBSERVER-KEY");
  assert.equal(
    openVaultKey({ path: "operator-local-vault-key", exists: () => true, role: "pointer_observer" }).code,
    "AZN-VAULT-POINTER-OBSERVER-KEY",
  );
});

test("promotion re-issues the receipt tier and release uses that tier", () => {
  const spool = admittedSpool();
  const id = packetId();
  assert.equal(commitReceipt(spool, minted().receipt, gate()).ok, true);
  const moved = promoteTier(spool, place(), gate({ to: "midterm", tiers: operatorTiers() }));
  assert.equal(moved.ok, true, moved.code);
  assert.equal(moved.receipt_reissued, true);
  assert.equal(spool.receipts[id].tier, "midterm");
  const copy = { ...spool.receipts[id] };
  delete copy.binding;
  assert.equal(sha256Hex(canonicalBytes(copy)), spool.receipts[id].binding);
  assert.equal(
    promoteTier(spool, place("midterm"), gate({ to: "historical_master", band: 200, tiers: operatorTiers() })).ok,
    true,
  );
  assert.equal(spool.receipts[id].tier, "historical_master");
  const denied = releaseSpool(spool, packetBody(), gate({ band: 1 }));
  assert.equal(denied.code, "AZN-VAULT-ACL-MASTER-ROLE");
  assert.equal(spool.packets[id].ciphertext, CIPHER);
  const released = releaseSpool(spool, packetBody(), gate({ band: 200 }));
  assert.equal(released.deleted, true);
});

test("a self-attested receipt is only an ordering guard", () => {
  const spool = admittedSpool();
  const id = packetId();
  const packet = spool.packets[id];
  const early = releaseSpool(spool, packetBody(), gate());
  assert.equal(early.code, "AZN-VAULT-DELETE-BEFORE-RECEIPT");
  assert.equal(early.ordering_guard, true);
  assert.equal(spool.packets[id], packet);
  const arbitrary = minted({ custodial_hex: "ab".repeat(64), quarantine_hex: "cd".repeat(64) });
  assert.equal(arbitrary.ok, true, arbitrary.code);
  assert.equal(arbitrary.receipt.self_attested, true);
  assert.equal(arbitrary.receipt.attestation, "self");
  assert.equal(arbitrary.receipt.linkage, "hash-linked, unsigned");
  assert.equal(Object.hasOwn(arbitrary.receipt, "sig"), false);
  const stored = commitReceipt(spool, arbitrary.receipt, gate());
  assert.equal(stored.ok, true, stored.code);
  assert.equal(stored.self_attested, true);
  assert.equal(stored.ordering_guard, true);
  assert.equal(stored.linkage, "hash-linked, unsigned");
  const released = releaseSpool(spool, packetBody(), gate());
  assert.equal(released.deleted, true);
  assert.equal(released.ordering_guard, true);
  assert.equal(released.self_attested, true);
});

test("differing handoffs and receipts stay in place", () => {
  const spool = admittedSpool();
  const id = packetId();
  const handoff = spool.handoffs[id];
  const replay = admitHandoff(spool, ackBody(), gate());
  assert.equal(replay.replay, true);
  assert.equal(spool.handoffs[id], handoff);
  const otherTrigger = admitHandoff(spool, { ...ackBody(), trigger: "relay_ttl_expiry", ack_hashes: [] }, gate());
  assert.equal(otherTrigger.code, "AZN-VAULT-HANDOFF-OVERWRITE");
  assert.equal(spool.handoffs[id], handoff);
  assert.equal(handoff.trigger, "ack");
  const otherAck = admitHandoff(spool, { ...ackBody(), ack_hashes: ["11".repeat(32)] }, gate());
  assert.equal(otherAck.code, "AZN-VAULT-HANDOFF-OVERWRITE");
  assert.deepEqual(handoff.ack_hashes, [vector.ack_hash]);
  const unbound = commitReceipt(emptySpool(), minted().receipt, gate());
  assert.equal(unbound.code, "AZN-VAULT-RECEIPT-UNBOUND");
  const wrongAck = commitReceipt(spool, minted({ ack_hashes: ["22".repeat(32)] }).receipt, gate());
  assert.equal(wrongAck.code, "AZN-VAULT-RECEIPT-BIND");
  assert.equal(Object.hasOwn(spool.receipts, id), false);
  const first = minted();
  assert.equal(commitReceipt(spool, first.receipt, gate()).ok, true);
  const swapped = minted({ custodial_hex: "ef".repeat(64) });
  const overwrite = commitReceipt(spool, swapped.receipt, gate());
  assert.equal(overwrite.code, "AZN-VAULT-RECEIPT-OVERWRITE");
  assert.equal(spool.receipts[id].hashes[3].hex, vector.custodial_hex);
  const same = commitReceipt(spool, first.receipt, gate());
  assert.equal(same.replay, true);
  assert.equal(spool.receipts[id], spool.receipts[id]);
  promoteTier(spool, place(), gate({ to: "midterm", tiers: operatorTiers() }));
  promoteTier(spool, place("midterm"), gate({ to: "historical_master", band: 200, tiers: operatorTiers() }));
  assert.equal(spool.tiers[id], "historical_master");
  const rollback = commitReceipt(spool, minted({ tier: "first_layer" }).receipt, gate());
  assert.equal(rollback.code, "AZN-VAULT-TIER-ORDER");
  assert.equal(spool.tiers[id], "historical_master");
  assert.equal(spool.receipts[id].tier, "historical_master");
});

test("lattice writes require the key hook and an acl write", () => {
  const input = { frame_hash: vector.frame_hash, carrier: "usb" };
  assert.equal(admitLattice(emptyLattice(), input, gate({ exists: () => false })).code, "AZN-VAULT-KEY-ABSENT");
  assert.equal(admitLattice(emptyLattice(), input, gate({ band: 0 })).code, "AZN-VAULT-ACL-BAND");
  assert.equal(
    syncTiebreak(emptyLattice(), { frame_hash: vector.frame_hash }, gate({ exists: () => false })).code,
    "AZN-VAULT-KEY-ABSENT",
  );
  assert.equal(
    openVaultKey({ path: "operator-local-vault-key", exists: () => true, role: "Pointer-Observer" }).code,
    "AZN-VAULT-POINTER-OBSERVER-KEY",
  );
  assert.equal(
    openVaultKey({ path: "Operator_Local/POINTER_OBSERVER", exists: () => true }).code,
    "AZN-VAULT-POINTER-OBSERVER-KEY",
  );
});

test("each refusal code has a killing behavioral check", () => {
  const kills = [
    ["spool-dup", "AZN-VAULT-SPOOL-DUP", () => {
      const spool = heldSpool();
      const prior = spool.packets[packetId()];
      const got = holdPacket(spool, packetBody(), gate());
      assert.equal(spool.packets[packetId()], prior);
      return got;
    }],
    ["receipt-unbound", "AZN-VAULT-RECEIPT-UNBOUND", () => {
      const spool = heldSpool();
      const got = commitReceipt(spool, minted().receipt, gate());
      assert.equal(Object.keys(spool.receipts).length, 0);
      return got;
    }],
    ["linkage", "AZN-VAULT-LINKAGE", () => {
      const spool = admittedSpool();
      const receipt = rebind({ ...minted().receipt, linkage: "other" });
      const got = commitReceipt(spool, receipt, gate());
      assert.equal(Object.hasOwn(spool.receipts, packetId()), false);
      return got;
    }],
    ["binding-mismatch", "AZN-VAULT-HASH-MISMATCH", () => {
      const spool = admittedSpool();
      const receipt = minted().receipt;
      receipt.binding = `${receipt.binding.slice(0, -1)}${receipt.binding.endsWith("0") ? "1" : "0"}`;
      const got = commitReceipt(spool, receipt, gate());
      assert.equal(Object.hasOwn(spool.receipts, packetId()), false);
      return got;
    }],
    ["band-200-guest", "AZN-VAULT-ACL-MASTER-ROLE", () => {
      const spool = emptySpool();
      const got = holdPacket(spool, packetBody(), gate({ band: 200, role: "guest" }));
      assert.equal(Object.keys(spool.packets).length, 0);
      return got;
    }],
    ["op-validation", "AZN-VAULT-ACL-BAND", () => vaultAccess({ band: 1, op: "drop", role: "oracle" })],
    ["lattice-double", "LATTICE-DOUBLE", () => {
      const hash = vector.frame_hash;
      const lattice = emptyLattice();
      assert.equal(admitLattice(lattice, { frame_hash: hash, carrier: "photon_qr" }, gate()).side, "secondary");
      const prior = lattice.secondary[hash];
      const got = admitLattice(lattice, { frame_hash: hash, carrier: "photon_qr" }, gate());
      assert.equal(lattice.secondary[hash], prior);
      assert.equal(Object.hasOwn(lattice.primary, hash), false);
      return got;
    }],
    ["sync-no-offline", "LATTICE-SYNC-NO-OFFLINE", () => {
      const hash = vector.frame_hash;
      const lattice = emptyLattice();
      admitLattice(lattice, { frame_hash: hash, carrier: "online" }, gate());
      const got = syncTiebreak(lattice, { frame_hash: hash }, gate());
      assert.equal(Object.hasOwn(lattice.secondary, hash), false);
      assert.equal(Object.keys(lattice.primary).length, 1);
      return got;
    }],
    ["sync-both", "LATTICE-DOUBLE", () => {
      const hash = vector.frame_hash;
      const lattice = emptyLattice();
      lattice.primary[hash] = { carrier: "online" };
      lattice.secondary[hash] = { carrier: "usb" };
      return syncTiebreak(lattice, { frame_hash: hash }, gate());
    }],
    ["handoff-trigger", "AZN-VAULT-HANDOFF-OVERWRITE", () => {
      const spool = admittedSpool();
      const prior = spool.handoffs[packetId()];
      const got = admitHandoff(spool, { ...ackBody(), trigger: "relay_ttl_expiry", ack_hashes: [] }, gate());
      assert.equal(spool.handoffs[packetId()], prior);
      return got;
    }],
    ["receipt-ack", "AZN-VAULT-RECEIPT-BIND", () => {
      const spool = admittedSpool();
      const got = commitReceipt(spool, minted({ ack_hashes: ["33".repeat(32)] }).receipt, gate());
      assert.equal(Object.hasOwn(spool.receipts, packetId()), false);
      return got;
    }],
    ["lumen-swap", "AZN-VAULT-RECEIPT-OVERWRITE", () => {
      const spool = admittedSpool();
      const first = minted();
      assert.equal(commitReceipt(spool, first.receipt, gate()).ok, true);
      const got = commitReceipt(spool, minted({ quarantine_hex: "12".repeat(64) }).receipt, gate());
      assert.equal(spool.receipts[packetId()].hashes[4].hex, vector.quarantine_hex);
      return got;
    }],
    ["tier-rollback", "AZN-VAULT-TIER-ORDER", () => {
      const spool = admittedSpool();
      promoteTier(spool, place(), gate({ to: "midterm", tiers: operatorTiers() }));
      promoteTier(spool, place("midterm"), gate({ to: "historical_master", band: 200, tiers: operatorTiers() }));
      const got = commitReceipt(spool, minted({ tier: "first_layer" }).receipt, gate());
      assert.equal(spool.tiers[packetId()], "historical_master");
      assert.equal(Object.hasOwn(spool.receipts, packetId()), false);
      return got;
    }],
    ["hash-label", "AZN-VAULT-HASH-MISMATCH", () => {
      const spool = admittedSpool();
      const receipt = minted().receipt;
      receipt.hashes[0] = { ...receipt.hashes[0], hex: "ab".repeat(32) };
      return commitReceipt(spool, rebind(receipt), gate());
    }],
    ["sig-present", "AZN-VAULT-LINKAGE", () => {
      const spool = admittedSpool();
      const receipt = rebind({ ...minted().receipt, sig: "not-a-key" });
      const got = commitReceipt(spool, receipt, gate());
      assert.equal(Object.hasOwn(spool.receipts, packetId()), false);
      return got;
    }],
    ["spool-miss", "AZN-VAULT-SPOOL-MISS", () => releaseSpool(emptySpool(), packetBody(), gate())],
    ["bad-hash", "AZN-VAULT-HASH", () => {
      const spool = emptySpool();
      const got = holdPacket(spool, { ...packetBody(), packet_hash: "zz" }, gate());
      assert.equal(Object.keys(spool.packets).length, 0);
      return got;
    }],
    ["tiebreak", "LATTICE-SYNC-NO-OFFLINE", () => {
      const lattice = emptyLattice();
      lattice.tiebreak = "split";
      return admitLattice(lattice, { frame_hash: vector.frame_hash, carrier: "online" }, gate());
    }],
  ];
  assert.equal(kills.length, 18);
  for (const [name, code, run] of kills) {
    const got = run();
    assert.equal(got.ok, false, name);
    assert.equal(got.code, code, name);
    assert.equal(got.decryption_complete, false, name);
    assert.equal(got.status, "NOT-READY", name);
  }
  const covered = new Set(kills.map((row) => row[1]));
  const literals = [...source.matchAll(/refuse\("([A-Z0-9-]+)"\)/g)].map((row) => row[1]);
  const also = new Set([
    "AZN-VAULT-TIER-TIMING-UNSET",
    "AZN-VAULT-TIER-AGE-UNSET",
    "AZN-VAULT-TIER-TIMING-SAME",
    "AZN-VAULT-AGE-BASIS",
    "AZN-VAULT-CLEANER-STALE",
    "AZN-VAULT-NO-SCHEDULER",
    "AZN-VAULT-PROMOTER-ROLE",
    "AZN-VAULT-DELETE-BEFORE-RECEIPT",
    "AZN-VAULT-KEY-ABSENT",
    "AZN-VAULT-POINTER-OBSERVER-KEY",
    "AZN-VAULT-ARK-MESH",
    "AZN-VAULT-CIPHERTEXT-ABSENT",
    "AZN-VAULT-CIPHERTEXT-MUTATED",
    "AZN-VAULT-LUMEN-ENCRYPT-CLAIM",
    "AZN-VAULT-PLAINTEXT",
    "AZN-VAULT-ACK-HASH",
    "AZN-VAULT-TRIGGER",
    "AZN-VAULT-HASH-RULE-CROSS",
    "AZN-VAULT-LATTICE-CARRIER",
    "AZN-VAULT-DOOR-REVERSAL",
    "AZN-VAULT-LUMEN-KEY-UNPINNED",
    "AZN-VAULT-LUMEN-KEY-MISMATCH",
    "AZN-VAULT-QUARANTINE-NOT-DURABLE",
    "AZN-VAULT-SHELF-COUNT",
    "AZN-VAULT-STATUS",
    "AZN-VAULT-DECRYPT-CLAIM",
    "AZN-VAULT-INPUT",
    "CONFIRM-REQUIRED",
    "TOOL-OUT-OF-SCOPE",
    "COST-HELD",
    "MALFORMED_JSON",
    "DUPLICATE_JSON_KEY",
    "NONCANONICAL_NUMBER",
    "AZN-VAULT-REHOLD",
  ]);
  for (const code of also) covered.add(code);
  for (const code of new Set(literals)) assert.equal(covered.has(code), true, code);
});

test("the checker source does not re-hash, invent a key, or hide a tier default", () => {
  assert.equal(source.includes("createHash"), false);
  assert.equal(source.includes("node:crypto"), false);
  assert.deepEqual(source.match(/sha512/g), ["sha512"]);
  assert.equal(source.includes("keyFromSeed"), false);
  assert.equal(source.includes("generateKeyPair"), false);
  assert.equal(source.includes("fetch("), false);
  assert.equal(source.includes("operator-age"), false);
  assert.equal(source.includes("operator-timing"), false);
  assert.equal(/age\s*[:=]\s*\d/.test(source), false);
  assert.equal(/\b(?:li ve|immut able|sign ed)\b/i.test(source.replaceAll("li" + "ve", "li ve").replaceAll("immut" + "able", "immut able").replaceAll("sign" + "ed", "sign ed")), false);
  const codes = [...source.matchAll(/refuse\("([A-Z0-9-]+)"\)/g)].map((row) => row[1]);
  assert.ok(codes.length >= 30);
  for (const code of new Set(codes)) assert.equal(doc.includes(code), true, code);
  for (const marker of [
    "AZN-VAULT-LAYER-1.0",
    "AZN-VAULT-TIER-TIMING-UNSET",
    "AZN-VAULT-ARK-MESH",
    "LATTICE-DOUBLE",
    "LATTICE-SYNC-NO-OFFLINE",
    "COLD-MULTI-SHELF",
    "sha256-sorted-canonical",
    "sha512-insertion-order",
    "AZN-VAULT-DELETE-BEFORE-RECEIPT",
    "hash-linked, unsigned",
    "a4f859a4",
  ]) {
    assert.equal(doc.includes(marker), true, marker);
  }
});
