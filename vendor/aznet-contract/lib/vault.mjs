/**
 * AZN-VAULT-LAYER-1.0 checker.
 * Interface only. Status NOT-READY. Does not open a socket.
 * Does not load, generate, or invent a vault key.
 *
 * Author: Aziel Eliab
 * License: Apache-2.0
 */

import {
  acceptFrame,
  canonical,
  canonicalBytes,
  gateMutation,
  parseFrame,
  parseStrictJson,
  sha256Hex,
  StrictJsonError,
  verifyFrame,
} from "./spine.mjs";

export const VAULT = "AZN-VAULT-LAYER-1.0";
export const HANDOFF_V = "AZN-VAULT-HANDOFF-1.0";
export const TIER_V = "AZN-VAULT-TIER-1.0";
export const RECEIPT_V = "AZN-VAULT-RECEIPT-1.0";
export const LATTICE_V = "AZN-VAULT-LATTICE-1.0";
export const AUTHOR = "Aziel Eliab";
export const LICENSE = "Apache-2.0";
export const LINKAGE = "hash-linked, unsigned";
export const HASH_AZNET = "sha256-sorted-canonical";
export const HASH_LUMEN = "sha512-insertion-order";
export const TIERS = ["first_layer", "midterm", "historical_master"];
export const NEXT_TIER = { first_layer: "midterm", midterm: "historical_master" };
export const OFFLINE_CARRIERS = ["photon_qr", "sd_card", "usb", "nfc"];
export const MASTER_BAND = 200;
export const SHELF_MIN = 3;
export const STATUS = "NOT-READY";

const AZNET_NAMES = new Set(["packet_hash", "frame_hash", "ack_hashes"]);
const HASH_ENTRY_KEYS = ["hex", "name", "rule", "side"];
const RECEIPT_KEYS = new Set([
  "v",
  "author",
  "license",
  "packet_hash",
  "frame_hash",
  "ack_hashes",
  "tier",
  "ciphertext_sha256",
  "hashes",
  "linkage",
  "self_attested",
  "attestation",
  "decryption_complete",
  "status",
  "quarantine_durable",
  "rehash",
  "binding",
]);
const LUMEN_NAMES = new Set(["custodial", "quarantine"]);
const DOORS = [
  ["jeeves", "oracle"],
  ["oracle", "lumen"],
];

function refuse(code) {
  return { ok: false, reason: code, code, decryption_complete: false, status: STATUS };
}

function pass(extra = {}) {
  return { ok: true, reason: "", decryption_complete: false, status: STATUS, ...extra };
}

function hexOf(value, width) {
  return typeof value === "string" && new RegExp(`^[0-9a-f]{${width}}$`).test(value);
}

function idOf(packetHash, frameHash) {
  return `${packetHash}\n${frameHash}`;
}

function needGate(options) {
  const gate = gateMutation({
    scope: options.scope,
    confirm: options.confirm,
    costIncurring: options.costIncurring === true ? true : false,
  });
  if (!gate.ok) return refuse(gate.reason);
  return gate;
}

function needCleaner(options) {
  if (options.cleaner_fresh !== true) return refuse("AZN-VAULT-CLEANER-STALE");
  return pass();
}

function snapshotData(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return refuse("AZN-VAULT-INPUT");
  let names;
  try {
    if (Object.getOwnPropertySymbols(value).length > 0) return refuse("AZN-VAULT-INPUT");
    names = Object.getOwnPropertyNames(value);
  } catch {
    return refuse("AZN-VAULT-INPUT");
  }
  for (const key of names) {
    if (key === "toJSON") return refuse("AZN-VAULT-INPUT");
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc || typeof desc.get === "function" || typeof desc.set === "function") return refuse("AZN-VAULT-INPUT");
    if (!desc.enumerable) return refuse("AZN-VAULT-INPUT");
  }
  let text;
  try {
    text = canonical(value);
  } catch {
    return refuse("AZN-VAULT-INPUT");
  }
  try {
    const parsed = parseStrictJson(text);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return refuse("AZN-VAULT-INPUT");
    return pass({ value: parsed });
  } catch (err) {
    if (err instanceof StrictJsonError) return refuse(err.code);
    return refuse("AZN-VAULT-INPUT");
  }
}

export function emptySpool() {
  return {
    packets: Object.create(null),
    handoffs: Object.create(null),
    receipts: Object.create(null),
    tiers: Object.create(null),
  };
}

export function emptyLattice() {
  return {
    v: LATTICE_V,
    primary: Object.create(null),
    secondary: Object.create(null),
    tiebreak: "synced",
  };
}

export function tierDocument(id) {
  const order = TIERS.indexOf(id);
  if (order < 0) return refuse("AZN-VAULT-TIER-ORDER");
  return pass({
    tier: {
      v: TIER_V,
      author: AUTHOR,
      license: LICENSE,
      id,
      order,
      age_from: "first_admission",
      age: null,
      traffic_timing: null,
      age_status: "TBD",
      timing_status: "TBD",
      promoted_by: ["oracle", "guards"],
      cleaner: "every_hop",
      promotion: "manual",
      scheduler: false,
    },
  });
}

export function openVaultKey({ path, exists, role } = {}) {
  if (isPointerObserver(role)) return refuse("AZN-VAULT-POINTER-OBSERVER-KEY");
  if (typeof path === "string" && path.toLowerCase().replaceAll("_", "-").includes("pointer-observer")) {
    return refuse("AZN-VAULT-POINTER-OBSERVER-KEY");
  }
  if (typeof path !== "string" || path.length === 0) return refuse("AZN-VAULT-KEY-ABSENT");
  if (typeof exists !== "function") return refuse("AZN-VAULT-KEY-ABSENT");
  let present = false;
  try {
    present = exists(path) === true;
  } catch {
    present = false;
  }
  if (present !== true) return refuse("AZN-VAULT-KEY-ABSENT");
  return pass({ path, key_bytes: "ABSENT", loaded: false });
}

function needKey(options) {
  return openVaultKey({ path: options.path, exists: options.exists, role: options.key_role });
}

export function exposeArk({ mesh_visible } = {}) {
  if (mesh_visible !== false) return refuse("AZN-VAULT-ARK-MESH");
  return pass({ mesh_visible: false, personal_ark: "operator-local" });
}

export function vaultAccess({ band, op, role, tier } = {}) {
  if (op !== "read" && op !== "write") return refuse("AZN-VAULT-ACL-BAND");
  if (!Number.isSafeInteger(band) || band < 1 || band > MASTER_BAND) return refuse("AZN-VAULT-ACL-BAND");
  if (op === "write" && tier === "historical_master") {
    if (band !== MASTER_BAND || (role !== "oracle" && role !== "guards")) return refuse("AZN-VAULT-ACL-MASTER-ROLE");
  }
  if (op === "write" && band === MASTER_BAND && role !== "oracle" && role !== "guards") {
    return refuse("AZN-VAULT-ACL-MASTER-ROLE");
  }
  if (typeof role !== "string" || role.length === 0) return refuse("AZN-VAULT-ACL-BAND");
  return pass({ band, op, master_band: band === MASTER_BAND });
}

function needAccess(options, tier) {
  return vaultAccess({ band: options.band, op: "write", role: options.role, tier });
}

const CIPHERTEXT_PATTERN = /^[A-Za-z0-9._~-]+$/;

function ciphertextOk(ciphertext) {
  return typeof ciphertext === "string" && CIPHERTEXT_PATTERN.test(ciphertext);
}

function storeCipher(input) {
  if (input.lumen_encrypted === true) return refuse("AZN-VAULT-LUMEN-ENCRYPT-CLAIM");
  if (isPointerObserver(input.key_role)) return refuse("AZN-VAULT-POINTER-OBSERVER-KEY");
  for (const banned of ["plaintext", "keys", "payload", "user_content"]) {
    if (Object.hasOwn(input, banned)) return refuse("AZN-VAULT-PLAINTEXT");
  }
  if (typeof input.ciphertext !== "string" || input.ciphertext.length === 0) return refuse("AZN-VAULT-CIPHERTEXT-ABSENT");
  if (!ciphertextOk(input.ciphertext)) return refuse("AZN-VAULT-CIPHERTEXT-MUTATED");
  if (Object.hasOwn(input, "stored") && input.stored !== input.ciphertext) return refuse("AZN-VAULT-CIPHERTEXT-MUTATED");
  return pass({ ciphertext: input.ciphertext });
}

function hashEntryShape(entry) {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) return false;
  let names;
  try {
    if (Object.getOwnPropertySymbols(entry).length > 0) return false;
    names = Object.getOwnPropertyNames(entry);
  } catch {
    return false;
  }
  if (names.includes("__proto__") || names.includes("constructor")) return false;
  const proto = Object.getPrototypeOf(entry);
  if (proto !== Object.prototype && proto !== null) return false;
  const enumerable = [];
  for (const key of names) {
    let desc;
    try {
      desc = Object.getOwnPropertyDescriptor(entry, key);
    } catch {
      return false;
    }
    if (!desc || typeof desc.get === "function" || typeof desc.set === "function" || !desc.enumerable) return false;
    enumerable.push(key);
  }
  enumerable.sort();
  return enumerable.length === HASH_ENTRY_KEYS.length && enumerable.every((key, index) => key === HASH_ENTRY_KEYS[index]);
}

export function labelHash(entry) {
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) return refuse("AZN-VAULT-HASH-RULE-CROSS");
  if (entry.rehash === true || Object.hasOwn(entry, "preimage")) return refuse("AZN-VAULT-HASH-RULE-CROSS");
  const aznet = entry.side === "aznet" && entry.rule === HASH_AZNET && AZNET_NAMES.has(entry.name) && hexOf(entry.hex, 64);
  const lumen = entry.side === "lumen" && entry.rule === HASH_LUMEN && LUMEN_NAMES.has(entry.name) && hexOf(entry.hex, 128);
  if (!aznet && !lumen) return refuse("AZN-VAULT-HASH-RULE-CROSS");
  return pass({
    entry: { name: entry.name, hex: entry.hex, rule: entry.rule, side: entry.side },
    recomputed: false,
  });
}

export function crossHash() {
  return refuse("AZN-VAULT-HASH-RULE-CROSS");
}

export function checkTierConfig(config) {
  if (!config || typeof config !== "object" || Array.isArray(config)) return refuse("AZN-VAULT-TIER-AGE-UNSET");
  const timings = [];
  for (const id of TIERS) {
    const row = config[id];
    if (!row || typeof row !== "object") return refuse("AZN-VAULT-TIER-AGE-UNSET");
    if (typeof row.age !== "string" || row.age.length === 0) return refuse("AZN-VAULT-TIER-AGE-UNSET");
    if (typeof row.traffic_timing !== "string" || row.traffic_timing.length === 0) {
      return refuse("AZN-VAULT-TIER-TIMING-UNSET");
    }
    timings.push(row.traffic_timing);
  }
  if (new Set(timings).size !== timings.length) return refuse("AZN-VAULT-TIER-TIMING-SAME");
  return pass({ timings_distinct: true, age_from: "first_admission" });
}

function handoffRecord(input) {
  return {
    v: HANDOFF_V,
    author: AUTHOR,
    license: LICENSE,
    trigger: input.trigger,
    tier: "first_layer",
    packet_hash: input.packet_hash,
    frame_hash: input.frame_hash,
    ack_hashes: input.ack_hashes.slice(),
    ciphertext: input.ciphertext,
    hash_rule: HASH_AZNET,
    age_from: "first_admission",
    age: null,
    traffic_timing: null,
    age_status: "TBD",
    timing_status: "TBD",
    decryption_complete: false,
    status: STATUS,
    lumen_encrypted: false,
    key_role: "operator-local",
  };
}

function hashesOk(packetHash, frameHash, ackHashes) {
  if (!hexOf(packetHash, 64) || !hexOf(frameHash, 64)) return refuse("AZN-VAULT-HASH");
  if (!Array.isArray(ackHashes) || !ackHashes.every((item) => hexOf(item, 64))) return refuse("AZN-VAULT-HASH");
  return pass();
}

function isPointerObserver(role) {
  if (typeof role !== "string") return false;
  return role.toLowerCase().replaceAll("_", "-") === "pointer-observer";
}

function sameValue(left, right) {
  try {
    return canonical(left) === canonical(right);
  } catch {
    return false;
  }
}

function ciphertextDigest(ciphertext) {
  return sha256Hex(Buffer.from(ciphertext, "utf8"));
}

export function holdPacket(spool, packet, options = {}) {
  const gate = needGate(options);
  if (!gate.ok) return gate;
  const key = needKey(options);
  if (!key.ok) return key;
  const snap = snapshotData(packet);
  if (!snap.ok) return snap;
  const body = snap.value;
  const hashes = hashesOk(body.packet_hash, body.frame_hash, []);
  if (!hashes.ok) return hashes;
  const cipher = storeCipher(body);
  if (!cipher.ok) return cipher;
  const id = idOf(body.packet_hash, body.frame_hash);
  const tier = spool.tiers[id] || "first_layer";
  const access = needAccess(options, tier);
  if (!access.ok) return access;
  if (Object.hasOwn(spool.receipts, id)) return refuse("AZN-VAULT-REHOLD");
  if (Object.hasOwn(spool.packets, id)) return refuse("AZN-VAULT-SPOOL-DUP");
  spool.packets[id] = {
    packet_hash: body.packet_hash,
    frame_hash: body.frame_hash,
    ciphertext: cipher.ciphertext,
  };
  return pass({ held: true, deleted: false });
}

export function admitHandoff(spool, input, options = {}) {
  const gate = needGate(options);
  if (!gate.ok) return gate;
  const key = needKey(options);
  if (!key.ok) return key;
  const cleaner = needCleaner(options);
  if (!cleaner.ok) return cleaner;
  const access = needAccess(options, "first_layer");
  if (!access.ok) return access;
  const snap = snapshotData(input);
  if (!snap.ok) return snap;
  const body = snap.value;
  if (body.trigger !== "relay_ttl_expiry" && body.trigger !== "ack") return refuse("AZN-VAULT-TRIGGER");
  if (body.tier !== undefined && body.tier !== "first_layer") return refuse("AZN-VAULT-TIER-ORDER");
  const hashes = hashesOk(body.packet_hash, body.frame_hash, body.ack_hashes);
  if (!hashes.ok) return hashes;
  if (body.trigger === "ack" && body.ack_hashes.length < 1) return refuse("AZN-VAULT-ACK-HASH");
  const cipher = storeCipher(body);
  if (!cipher.ok) return cipher;
  const id = idOf(body.packet_hash, body.frame_hash);
  const held = spool.packets[id];
  if (!held) return refuse("AZN-VAULT-SPOOL-MISS");
  if (held.ciphertext !== cipher.ciphertext) return refuse("AZN-VAULT-CIPHERTEXT-MUTATED");
  const handoff = handoffRecord({ ...body, ciphertext: cipher.ciphertext });
  if (Object.hasOwn(spool.handoffs, id)) {
    if (!sameValue(spool.handoffs[id], handoff)) return refuse("AZN-VAULT-HANDOFF-OVERWRITE");
    return pass({
      handoff: spool.handoffs[id],
      deleted: false,
      still_held: true,
      replay: true,
    });
  }
  spool.handoffs[id] = handoff;
  spool.tiers[id] = "first_layer";
  return pass({ handoff, deleted: false, still_held: Object.hasOwn(spool.packets, id) });
}

export function assembleReceipt({ packet_hash, frame_hash, ack_hashes, tier, custodial_hex, quarantine_hex, ciphertext }) {
  if (!TIERS.includes(tier)) return refuse("AZN-VAULT-TIER-ORDER");
  if (typeof ciphertext !== "string" || ciphertext.length === 0) return refuse("AZN-VAULT-CIPHERTEXT-ABSENT");
  if (!ciphertextOk(ciphertext)) return refuse("AZN-VAULT-CIPHERTEXT-MUTATED");
  const hashes = hashesOk(packet_hash, frame_hash, ack_hashes);
  if (!hashes.ok) return hashes;
  const labeled = [
    { name: "packet_hash", hex: packet_hash, rule: HASH_AZNET, side: "aznet" },
    { name: "frame_hash", hex: frame_hash, rule: HASH_AZNET, side: "aznet" },
    { name: "ack_hashes", hex: sha256Hex(canonicalBytes(ack_hashes)), rule: HASH_AZNET, side: "aznet" },
    { name: "custodial", hex: custodial_hex, rule: HASH_LUMEN, side: "lumen" },
    { name: "quarantine", hex: quarantine_hex, rule: HASH_LUMEN, side: "lumen" },
  ];
  for (const entry of labeled) {
    const check = labelHash(entry);
    if (!check.ok) return check;
  }
  const body = {
    v: RECEIPT_V,
    author: AUTHOR,
    license: LICENSE,
    packet_hash,
    frame_hash,
    ack_hashes: ack_hashes.slice(),
    tier,
    ciphertext_sha256: ciphertextDigest(ciphertext),
    hashes: labeled,
    linkage: LINKAGE,
    self_attested: true,
    attestation: "self",
    decryption_complete: false,
    status: STATUS,
    quarantine_durable: false,
    rehash: false,
  };
  // Self-attested binding: SHA-256 of the canonical body. No key is used.
  // Linkage is hash-linked, unsigned. There is no receipt signing path.
  body.binding = sha256Hex(canonicalBytes(body));
  return pass({ receipt: body, self_attested: true, linkage: LINKAGE });
}

function receiptFields(body) {
  if (body.v !== RECEIPT_V) return refuse("AZN-VAULT-LINKAGE");
  if (body.author !== AUTHOR) return refuse("AZN-VAULT-LINKAGE");
  if (body.linkage !== LINKAGE) return refuse("AZN-VAULT-LINKAGE");
  if (body.self_attested !== true || body.attestation !== "self") return refuse("AZN-VAULT-LINKAGE");
  for (const key of Object.keys(body)) {
    if (!RECEIPT_KEYS.has(key)) return refuse("AZN-VAULT-LINKAGE");
  }
  if (body.status !== STATUS) return refuse("AZN-VAULT-STATUS");
  if (body.decryption_complete !== false) return refuse("AZN-VAULT-DECRYPT-CLAIM");
  if (body.quarantine_durable !== false) return refuse("AZN-VAULT-QUARANTINE-NOT-DURABLE");
  if (body.rehash !== false) return refuse("AZN-VAULT-HASH-RULE-CROSS");
  if (!TIERS.includes(body.tier)) return refuse("AZN-VAULT-TIER-ORDER");
  if (!hexOf(body.ciphertext_sha256, 64)) return refuse("AZN-VAULT-HASH");
  const hashes = hashesOk(body.packet_hash, body.frame_hash, body.ack_hashes);
  if (!hashes.ok) return hashes;
  if (!Array.isArray(body.hashes) || body.hashes.length !== 5) return refuse("AZN-VAULT-HASH-RULE-CROSS");
  const expect = [
    ["packet_hash", body.packet_hash],
    ["frame_hash", body.frame_hash],
    ["ack_hashes", sha256Hex(canonicalBytes(body.ack_hashes))],
  ];
  for (let i = 0; i < body.hashes.length; i += 1) {
    if (!hashEntryShape(body.hashes[i])) return refuse("AZN-VAULT-LINKAGE");
  }
  for (let i = 0; i < expect.length; i += 1) {
    const entry = body.hashes[i];
    const labeled = labelHash(entry);
    if (!labeled.ok) return labeled;
    if (entry.name !== expect[i][0] || entry.hex !== expect[i][1]) return refuse("AZN-VAULT-HASH-MISMATCH");
  }
  for (let i = 3; i < 5; i += 1) {
    const labeled = labelHash(body.hashes[i]);
    if (!labeled.ok) return labeled;
  }
  if (body.hashes[3].name !== "custodial" || body.hashes[4].name !== "quarantine") {
    return refuse("AZN-VAULT-HASH-RULE-CROSS");
  }
  if (typeof body.binding !== "string") return refuse("AZN-VAULT-HASH-MISMATCH");
  const copy = { ...body };
  delete copy.binding;
  if (sha256Hex(canonicalBytes(copy)) !== body.binding) return refuse("AZN-VAULT-HASH-MISMATCH");
  return pass();
}

export function commitReceipt(spool, receipt, options = {}) {
  const gate = needGate(options);
  if (!gate.ok) return gate;
  const key = needKey(options);
  if (!key.ok) return key;
  if (receipt && Array.isArray(receipt.hashes)) {
    for (const entry of receipt.hashes) {
      if (!hashEntryShape(entry)) return refuse("AZN-VAULT-LINKAGE");
    }
  }
  const snap = snapshotData(receipt);
  if (!snap.ok) return snap;
  const body = snap.value;
  const access = needAccess(options, body.tier);
  if (!access.ok) return access;
  const fields = receiptFields(body);
  if (!fields.ok) return fields;
  const id = idOf(body.packet_hash, body.frame_hash);
  const handoff = spool.handoffs[id];
  if (!handoff) return refuse("AZN-VAULT-RECEIPT-UNBOUND");
  if (handoff.ciphertext === undefined) return refuse("AZN-VAULT-CIPHERTEXT-ABSENT");
  if (body.ciphertext_sha256 !== ciphertextDigest(handoff.ciphertext)) return refuse("AZN-VAULT-REHOLD");
  if (!sameValue(body.ack_hashes, handoff.ack_hashes)) return refuse("AZN-VAULT-RECEIPT-BIND");
  if (body.tier !== spool.tiers[id]) return refuse("AZN-VAULT-TIER-ORDER");
  if (Object.hasOwn(spool.receipts, id)) {
    if (!sameValue(spool.receipts[id], body)) return refuse("AZN-VAULT-RECEIPT-OVERWRITE");
    return pass({
      bound: true,
      deleted: false,
      replay: true,
      self_attested: true,
      linkage: LINKAGE,
      ordering_guard: true,
    });
  }
  spool.receipts[id] = body;
  return pass({ bound: true, deleted: false, self_attested: true, linkage: LINKAGE, ordering_guard: true });
}

export function releaseSpool(spool, query, options = {}) {
  const gate = needGate(options);
  if (!gate.ok) return gate;
  const key = needKey(options);
  if (!key.ok) return key;
  const snap = snapshotData(query);
  if (!snap.ok) return snap;
  const body = snap.value;
  const hashes = hashesOk(body.packet_hash, body.frame_hash, []);
  if (!hashes.ok) return hashes;
  const id = idOf(body.packet_hash, body.frame_hash);
  if (!Object.hasOwn(spool.packets, id)) return refuse("AZN-VAULT-SPOOL-MISS");
  const tier = spool.tiers[id] || "first_layer";
  const access = needAccess(options, tier);
  if (!access.ok) return access;
  const receipt = spool.receipts[id];
  if (!receipt || receipt.packet_hash !== body.packet_hash || receipt.frame_hash !== body.frame_hash) {
    const denied = refuse("AZN-VAULT-DELETE-BEFORE-RECEIPT");
    denied.ordering_guard = true;
    return denied;
  }
  if (receipt.ciphertext_sha256 !== ciphertextDigest(spool.packets[id].ciphertext)) {
    const denied = refuse("AZN-VAULT-REHOLD");
    denied.ordering_guard = true;
    return denied;
  }
  if (!spool.handoffs || !Object.hasOwn(spool.handoffs, id)) return refuse("AZN-VAULT-RECEIPT-UNBOUND");
  delete spool.packets[id];
  return pass({ deleted: true, ordering_guard: true, self_attested: true, linkage: LINKAGE });
}

export function promoteTier(spool, record, options = {}) {
  if (options.scheduler === true) return refuse("AZN-VAULT-NO-SCHEDULER");
  const gate = needGate(options);
  if (!gate.ok) return gate;
  const key = needKey(options);
  if (!key.ok) return key;
  const cleaner = needCleaner(options);
  if (!cleaner.ok) return cleaner;
  if (options.role !== "oracle" && options.role !== "guards") return refuse("AZN-VAULT-PROMOTER-ROLE");
  const snap = snapshotData(record);
  if (!snap.ok) return snap;
  const body = snap.value;
  if (body.age_from !== "first_admission") return refuse("AZN-VAULT-AGE-BASIS");
  const hashes = hashesOk(body.packet_hash, body.frame_hash, []);
  if (!hashes.ok) return hashes;
  if (!TIERS.includes(body.tier)) return refuse("AZN-VAULT-TIER-ORDER");
  const config = checkTierConfig(options.tiers);
  if (!config.ok) return config;
  const id = idOf(body.packet_hash, body.frame_hash);
  if (!spool || !spool.handoffs || !Object.hasOwn(spool.handoffs, id)) return refuse("AZN-VAULT-RECEIPT-UNBOUND");
  const current = spool.tiers[id];
  if (current !== body.tier) return refuse("AZN-VAULT-TIER-ORDER");
  const to = options.to;
  if (NEXT_TIER[current] !== to) return refuse("AZN-VAULT-TIER-ORDER");
  const access = needAccess(options, to);
  if (!access.ok) return access;
  spool.tiers[id] = to;
  let receipt_reissued = false;
  if (spool.receipts[id]) {
    const next = { ...spool.receipts[id], tier: to };
    delete next.binding;
    next.binding = sha256Hex(canonicalBytes(next));
    spool.receipts[id] = next;
    receipt_reissued = true;
  }
  return pass({
    from: current,
    to,
    age_from: "first_admission",
    manual: true,
    scheduler: false,
    receipt_reissued,
  });
}

export function admitLattice(lattice, input, options = {}) {
  const gate = needGate(options);
  if (!gate.ok) return gate;
  const key = needKey(options);
  if (!key.ok) return key;
  const access = needAccess(options, options.tier);
  if (!access.ok) return access;
  const cleaner = needCleaner(options);
  if (!cleaner.ok) return cleaner;
  if (!lattice || lattice.tiebreak !== "synced") return refuse("LATTICE-SYNC-NO-OFFLINE");
  const snap = snapshotData(input);
  if (!snap.ok) return snap;
  const body = snap.value;
  if (!hexOf(body.frame_hash, 64)) return refuse("AZN-VAULT-HASH");
  if (Object.hasOwn(lattice.primary, body.frame_hash) || Object.hasOwn(lattice.secondary, body.frame_hash)) {
    return refuse("LATTICE-DOUBLE");
  }
  const offline = OFFLINE_CARRIERS.includes(body.carrier);
  const online = body.carrier === "online";
  if (!offline && !online) return refuse("AZN-VAULT-LATTICE-CARRIER");
  const side = offline ? "secondary" : "primary";
  if (body.side !== undefined && body.side !== side) return refuse("AZN-VAULT-LATTICE-CARRIER");
  lattice[side][body.frame_hash] = { carrier: body.carrier };
  return pass({ side, tiebreak: "synced", copied_to_primary: false });
}

export function syncTiebreak(lattice, input, options = {}) {
  const gate = needGate(options);
  if (!gate.ok) return gate;
  const key = needKey(options);
  if (!key.ok) return key;
  const access = needAccess(options, options.tier);
  if (!access.ok) return access;
  const cleaner = needCleaner(options);
  if (!cleaner.ok) return cleaner;
  if (!lattice || lattice.tiebreak !== "synced") return refuse("LATTICE-SYNC-NO-OFFLINE");
  const snap = snapshotData(input);
  if (!snap.ok) return snap;
  const body = snap.value;
  if (!hexOf(body.frame_hash, 64)) return refuse("AZN-VAULT-HASH");
  if (Object.hasOwn(lattice.primary, body.frame_hash) && Object.hasOwn(lattice.secondary, body.frame_hash)) {
    return refuse("LATTICE-DOUBLE");
  }
  if (!Object.hasOwn(lattice.secondary, body.frame_hash)) return refuse("LATTICE-SYNC-NO-OFFLINE");
  return pass({ tiebreak: "synced", primary_copy: false });
}

export function mirageDoor({ from, to } = {}) {
  const allowed = DOORS.some(([left, right]) => left === from && right === to);
  if (!allowed) return refuse("AZN-VAULT-DOOR-REVERSAL");
  return pass({ from, to, reverse: false });
}

export function acceptLumenFrame(input = {}) {
  if (input.door_reversal === true || input.direction === "door-reverse") return refuse("AZN-VAULT-DOOR-REVERSAL");
  if (input.direction !== "lumen-to-aznet") return refuse("AZN-VAULT-DOOR-REVERSAL");
  if (typeof input.pin !== "string" || input.pin.length === 0) return refuse("AZN-VAULT-LUMEN-KEY-UNPINNED");
  let parsed = input.frame;
  if (input.text !== undefined) {
    try {
      parsed = parseFrame(input.text);
    } catch (err) {
      const code = err instanceof StrictJsonError ? err.code : "MALFORMED_JSON";
      return refuse(code);
    }
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return refuse("MALFORMED_JSON");
  const checked = verifyFrame(parsed, { payload: input.payload, fourField: input.fourField });
  if (!checked.ok) return refuse(checked.reason);
  if (parsed.public_key !== input.pin) return refuse("AZN-VAULT-LUMEN-KEY-MISMATCH");
  const gate = needGate(input);
  if (!gate.ok) return gate;
  if (input.chain) {
    const stored = acceptFrame(input.chain, parsed, {
      scope: input.scope,
      confirm: input.confirm,
      costIncurring: input.costIncurring === true,
      payload: input.payload,
      fourField: input.fourField,
      expected_tip: input.expected_tip,
    });
    if (!stored.ok) return refuse(stored.code || stored.reason);
    return pass({ frame_hash: stored.frame_hash, stored: true, direction: "lumen-to-aznet", door: "not-reversed" });
  }
  return pass({ frame_hash: checked.frame_hash, stored: false, direction: "lumen-to-aznet", door: "not-reversed" });
}

export function quarantineHold({ path, operator_local_path, durable } = {}) {
  if (durable !== false) return refuse("AZN-VAULT-QUARANTINE-NOT-DURABLE");
  if (typeof operator_local_path !== "string" || operator_local_path.length === 0) {
    return refuse("AZN-VAULT-QUARANTINE-NOT-DURABLE");
  }
  if (path !== operator_local_path) return refuse("AZN-VAULT-QUARANTINE-NOT-DURABLE");
  return pass({ durable: false, path, beyond_local_path: false });
}

export function coldMultiShelf({ independent_shelves, vault_is_shelf, complete } = {}) {
  if (vault_is_shelf === true || complete === true) return refuse("AZN-VAULT-SHELF-COUNT");
  if (typeof independent_shelves !== "number" || !Number.isInteger(independent_shelves) || independent_shelves < SHELF_MIN) {
    return refuse("AZN-VAULT-SHELF-COUNT");
  }
  return pass({
    required: SHELF_MIN,
    name: "COLD-MULTI-SHELF",
    complete: false,
    vault_is_shelf: false,
    met_by_vault: false,
  });
}
