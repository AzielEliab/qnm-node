/**
 * AZN-SPINE-FRAME-1.0 checker.
 * Design-source only. Defaults off. Does not open a socket.
 *
 * Author: Aziel Eliab
 * License: Apache-2.0
 */

import crypto from "node:crypto";
import { types } from "node:util";

export const WIRE = "AZN-SPINE-FRAME-1.0";
export const AUTHOR = "Aziel Eliab";
export const LICENSE = "Apache-2.0";
export const GENESIS = "0".repeat(64);
export const ACK_LEVELS = ["received", "verified", "stored"];
export const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const SCOPES = ["read_only", "low_risk_write", "high_risk"];

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function canonical(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isInteger(value)) {
      throw new TypeError("canonical integers only");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonical(item)).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(ownValue(value, key))}`).join(",")}}`;
  }
  throw new TypeError("cannot canonicalize");
}

export function canonicalBytes(value) {
  return Buffer.from(canonical(value), "utf8");
}

export function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

export function b64urlEncode(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

export function b64urlDecode(text) {
  if (typeof text !== "string" || text.length === 0 || text.includes("=")) return null;
  if (![...text].every((ch) => /[A-Za-z0-9_-]/.test(ch))) return null;
  const raw = Buffer.from(text, "base64url");
  if (b64urlEncode(raw) !== text) return null;
  return raw;
}

export function handleFromPublicKey(raw) {
  if (!Buffer.isBuffer(raw) || raw.length !== 32) {
    return { ok: false, reason: "public key must be 32 bytes" };
  }
  const digest = crypto.createHash("sha256").update(raw).digest();
  let acc = 0n;
  let bits = 0;
  let out = "";
  for (const byte of digest) {
    acc = (acc << 8n) | BigInt(byte);
    bits += 8;
    while (bits >= 5 && out.length < 11) {
      bits -= 5;
      out += CROCKFORD[Number((acc >> BigInt(bits)) & 31n)];
    }
    if (out.length === 11) break;
  }
  if (out.length !== 11) return { ok: false, reason: "handle derivation was short" };
  return { ok: true, handle: `#${out}` };
}

export function keyFromSeed(seed) {
  if (!Buffer.isBuffer(seed) || seed.length !== 32) {
    throw new TypeError("Ed25519 seed must be 32 bytes");
  }
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const raw = Buffer.from(
    crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" }),
  ).subarray(SPKI_PREFIX.length);
  const derived = handleFromPublicKey(raw);
  if (!derived.ok) throw new TypeError(derived.reason);
  return { privateKey, raw, publicKey: b64urlEncode(raw), handle: derived.handle };
}

export function signBytes(privateKey, message) {
  return crypto.sign(null, message, privateKey).toString("base64url");
}

export function verifyBytes(rawPublic, message, signature) {
  try {
    const key = crypto.createPublicKey({
      key: Buffer.concat([SPKI_PREFIX, rawPublic]),
      format: "der",
      type: "spki",
    });
    const sig = b64urlDecode(signature);
    if (!sig || sig.length !== 64) return false;
    return crypto.verify(null, message, key, sig);
  } catch {
    return false;
  }
}

function ownValue(value, key) {
  const desc = Object.getOwnPropertyDescriptor(value, key);
  if (!desc || !Object.hasOwn(desc, "value")) throw new TypeError("cannot canonicalize");
  return desc.value;
}

export class StrictJsonError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function parseStrictJson(text) {
  const source = String(text);
  let index = 0;
  const value = parseValue(0);
  skip();
  if (index !== source.length) throw new StrictJsonError("MALFORMED_JSON", "trailing json");
  return value;

  function skip() {
    while (index < source.length && " \n\r\t".includes(source[index])) index += 1;
  }

  function parseValue(depth) {
    if (depth > 32) throw new StrictJsonError("JSON_DEPTH", "json too deep");
    skip();
    if (index >= source.length) throw new StrictJsonError("MALFORMED_JSON", "truncated json");
    const ch = source[index];
    if (ch === "{") return parseObject(depth);
    if (ch === "[") return parseArray(depth);
    if (ch === '"') return parseString();
    if (ch === "t") return literal("true", true);
    if (ch === "f") return literal("false", false);
    if (ch === "n") return literal("null", null);
    if (ch === "-" || (ch >= "0" && ch <= "9")) return parseNumber();
    throw new StrictJsonError("MALFORMED_JSON", "malformed json");
  }

  function literal(word, result) {
    if (source.slice(index, index + word.length) !== word) {
      throw new StrictJsonError("MALFORMED_JSON", "malformed json");
    }
    index += word.length;
    return result;
  }

  function parseNumber() {
    const start = index;
    if (source[index] === "-") index += 1;
    if (source[index] === "0") index += 1;
    else if (source[index] >= "1" && source[index] <= "9") {
      while (source[index] >= "0" && source[index] <= "9") index += 1;
    } else throw new StrictJsonError("MALFORMED_JSON", "malformed json");
    if (source[index] === ".") {
      index += 1;
      if (!(source[index] >= "0" && source[index] <= "9")) {
        throw new StrictJsonError("MALFORMED_JSON", "malformed json");
      }
      while (source[index] >= "0" && source[index] <= "9") index += 1;
    }
    if (source[index] === "e" || source[index] === "E") {
      index += 1;
      if (source[index] === "+" || source[index] === "-") index += 1;
      if (!(source[index] >= "0" && source[index] <= "9")) {
        throw new StrictJsonError("MALFORMED_JSON", "malformed json");
      }
      while (source[index] >= "0" && source[index] <= "9") index += 1;
    }
    const token = source.slice(start, index);
    if (/[.eE]/.test(token)) {
      throw new StrictJsonError("NONCANONICAL_NUMBER", "non-canonical number");
    }
    const digits = token.startsWith("-") ? token.slice(1) : token;
    if (digits.length > 4300) throw new StrictJsonError("UNSAFE_INTEGER", "unsafe integer");
    let value;
    try {
      value = JSON.parse(token);
    } catch {
      throw new StrictJsonError("MALFORMED_JSON", "malformed json");
    }
    if (!Number.isSafeInteger(value)) {
      throw new StrictJsonError("UNSAFE_INTEGER", "unsafe integer");
    }
    if (String(value) !== token) {
      throw new StrictJsonError("NONCANONICAL_NUMBER", "non-canonical number");
    }
    return value;
  }

  function pushUnit(buf, code) {
    const last = buf.text.charCodeAt(buf.text.length - 1);
    if (last >= 0xd800 && last <= 0xdbff && code >= 0xdc00 && code <= 0xdfff) {
      const point = 0x10000 + ((last - 0xd800) << 10) + (code - 0xdc00);
      buf.text = buf.text.slice(0, -1) + String.fromCodePoint(point);
      return;
    }
    buf.text += code > 0xffff ? String.fromCodePoint(code) : String.fromCharCode(code);
  }

  function parseString() {
    index += 1;
    const buf = { text: "" };
    while (index < source.length) {
      const ch = source[index];
      if (ch === '"') {
        index += 1;
        return buf.text;
      }
      if (ch === "\\") {
        index += 1;
        const esc = source[index];
        const simple = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
        if (Object.hasOwn(simple, esc)) {
          pushUnit(buf, simple[esc].charCodeAt(0));
          index += 1;
          continue;
        }
        if (esc === "u") {
          const hex = source.slice(index + 1, index + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new StrictJsonError("MALFORMED_JSON", "malformed json");
          pushUnit(buf, Number.parseInt(hex, 16));
          index += 5;
          continue;
        }
        throw new StrictJsonError("MALFORMED_JSON", "malformed json");
      }
      if (ch < " ") throw new StrictJsonError("MALFORMED_JSON", "malformed json");
      pushUnit(buf, ch.charCodeAt(0));
      index += 1;
    }
    throw new StrictJsonError("MALFORMED_JSON", "truncated json");
  }

  function parseArray(depth) {
    index += 1;
    const rows = [];
    skip();
    if (source[index] === "]") {
      index += 1;
      return rows;
    }
    while (true) {
      rows.push(parseValue(depth + 1));
      skip();
      if (source[index] === "]") {
        index += 1;
        return rows;
      }
      if (source[index] !== ",") throw new StrictJsonError("MALFORMED_JSON", "malformed json");
      index += 1;
    }
  }

  function parseObject(depth) {
    index += 1;
    const obj = Object.create(null);
    skip();
    if (source[index] === "}") {
      index += 1;
      return obj;
    }
    while (true) {
      skip();
      if (source[index] !== '"') throw new StrictJsonError("MALFORMED_JSON", "malformed json");
      const key = parseString();
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        throw new StrictJsonError("DUPLICATE_JSON_KEY", "duplicate json key");
      }
      skip();
      if (source[index] !== ":") throw new StrictJsonError("MALFORMED_JSON", "malformed json");
      index += 1;
      obj[key] = parseValue(depth + 1);
      skip();
      if (source[index] === "}") {
        index += 1;
        return obj;
      }
      if (source[index] !== ",") throw new StrictJsonError("MALFORMED_JSON", "malformed json");
      index += 1;
    }
  }
}

export function unsigned(frame) {
  return Object.fromEntries(Object.entries(frame).filter(([key]) => key !== "sig"));
}

function sameKeySet(left, right) {
  const a = [...left].sort();
  const b = [...right].sort();
  return a.length === b.length && a.every((key, i) => key === b[i]);
}

function canonicalRoundTrip(body) {
  const first = canonicalBytes(body);
  const parsed = parseStrictJson(first.toString("utf8"));
  const second = canonicalBytes(parsed);
  return first.equals(second);
}

export function frameHash(frame) {
  return sha256Hex(canonicalBytes(unsigned(frame)));
}

function refused(reason, code) {
  const out = { ok: false, reason, decryption_complete: false };
  if (code) out.code = code;
  return out;
}

function hex64(value) {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

const PACKET_FIELDS = ["dst_handle", "kind", "payload_hash", "prev_hash", "public_key", "seq", "src_handle", "v"];
const ACK_FIELDS = [...PACKET_FIELDS, "ack_level", "packet_id"];
const RECEIPT_FIELDS = ["handle", "kind", "payload_hash", "prev_hash", "public_key", "receipt_hash", "seq", "v"];

function sameFields(body, fields) {
  const keys = Object.keys(body).sort();
  const expect = [...fields].sort();
  return keys.length === expect.length && keys.every((key, index) => key === expect[index]);
}

function signerHandle(frame) {
  if (frame.kind === "receipt") return frame.handle;
  return frame.src_handle;
}

function strictReason(err) {
  if (!(err instanceof StrictJsonError)) return "frame json refused";
  if (err.code === "DUPLICATE_JSON_KEY") return "duplicate json key";
  if (err.code === "UNSAFE_INTEGER") return "unsafe integer";
  if (err.code === "NONCANONICAL_NUMBER") return "non-canonical number";
  return "frame json refused";
}

function snapshotValue(value, depth) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return { ok: true, value };
  }
  if (typeof value === "number") {
    if (Object.is(value, -0) || !Number.isInteger(value)) {
      return { ok: false, reason: "non-canonical number" };
    }
    if (!Number.isSafeInteger(value)) return { ok: false, reason: "unsafe integer" };
    return { ok: true, value };
  }
  if (typeof value !== "object") return { ok: false, reason: "frame json refused" };
  try {
    if (types.isProxy(value)) return { ok: false, reason: "proxy refused" };
  } catch {
    return { ok: false, reason: "proxy refused" };
  }
  if (value instanceof Number || value instanceof String || value instanceof Boolean) {
    return { ok: false, reason: "frame json refused" };
  }
  if (depth > 32) return { ok: false, reason: "frame json refused" };
  let symbols = [];
  let names = [];
  try {
    symbols = Object.getOwnPropertySymbols(value);
    names = Object.getOwnPropertyNames(value);
  } catch {
    return { ok: false, reason: "frame must be an object" };
  }
  if (symbols.length > 0) return { ok: false, reason: "symbol key refused" };
  if (Array.isArray(value)) {
    const listed = ownIndexValues(value, "frame json refused");
    if (!listed.ok) return listed;
    if (names.some((key) => key !== "length" && key === "toJSON")) {
      return { ok: false, reason: "toJSON refused" };
    }
    const copy = [];
    for (const item of listed.value) {
      if (item === undefined) return { ok: false, reason: "frame json refused" };
      const child = snapshotValue(item, depth + 1);
      if (!child.ok) return child;
      copy.push(child.value);
    }
    return { ok: true, value: copy };
  }
  const copy = Object.create(null);
  for (const key of names) {
    if (key === "toJSON") return { ok: false, reason: "toJSON refused" };
    let desc;
    try {
      desc = Object.getOwnPropertyDescriptor(value, key);
    } catch {
      return { ok: false, reason: "accessor refused" };
    }
    if (!desc || typeof desc.get === "function" || typeof desc.set === "function") {
      return { ok: false, reason: "accessor refused" };
    }
    if (!desc.enumerable) return { ok: false, reason: "non-enumerable key refused" };
    if (typeof desc.value === "function" || desc.value === undefined) {
      return { ok: false, reason: "frame json refused" };
    }
    const child = snapshotValue(desc.value, depth + 1);
    if (!child.ok) return child;
    Object.defineProperty(copy, key, {
      value: child.value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return { ok: true, value: copy };
}

function snapshotFrame(frame) {
  try {
    if (frame !== null && typeof frame === "object" && types.isProxy(frame)) {
      return { ok: false, reason: "proxy refused" };
    }
  } catch {
    return { ok: false, reason: "proxy refused" };
  }
  if (frame === null || typeof frame !== "object" || Array.isArray(frame)) {
    return { ok: false, reason: "frame must be an object" };
  }
  const snap = snapshotValue(frame, 0);
  if (!snap.ok) return snap;
  return { ok: true, frame: snap.value };
}

export function parseFrame(text) {
  if (typeof text !== "string" && !Buffer.isBuffer(text)) {
    throw new StrictJsonError("MALFORMED_JSON", "frame json refused");
  }
  const raw = Buffer.isBuffer(text) ? text.toString("utf8") : text;
  const value = parseStrictJson(raw);
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new StrictJsonError("MALFORMED_JSON", "frame must be an object");
  }
  return value;
}

export function verifyFrameBytes(text, options = {}) {
  try {
    return verifyFrame(parseFrame(text), options);
  } catch (err) {
    return refused(strictReason(err));
  }
}

function plainCopy(value, depth = 0) {
  if (value === null || typeof value === "boolean" || typeof value === "string") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("number");
    return value;
  }
  if (typeof value !== "object") throw new TypeError("value");
  if (depth > 32) throw new TypeError("depth");
  if (types.isProxy(value)) throw new TypeError("proxy");
  if (Object.getOwnPropertySymbols(value).length > 0) throw new TypeError("symbol");
  const names = Object.getOwnPropertyNames(value);
  if (Array.isArray(value)) {
    const copy = [];
    for (let i = 0; i < value.length; i += 1) {
      const desc = Object.getOwnPropertyDescriptor(value, String(i));
      if (!desc || typeof desc.get === "function" || typeof desc.set === "function") {
        throw new TypeError("accessor");
      }
      copy.push(plainCopy(desc.value, depth + 1));
    }
    return copy;
  }
  const copy = Object.create(null);
  for (const key of names) {
    if (key === "toJSON") throw new TypeError("toJSON");
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc || typeof desc.get === "function" || typeof desc.set === "function") {
      throw new TypeError("accessor");
    }
    if (!desc.enumerable) throw new TypeError("hidden");
    if (typeof desc.value === "function" || desc.value === undefined) throw new TypeError("value");
    Object.defineProperty(copy, key, {
      value: plainCopy(desc.value, depth + 1),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return copy;
}

function restoreOwn(target, snap) {
  if (Array.isArray(target)) {
    target.length = 0;
    for (const item of snap) target.push(item);
    return;
  }
  for (const key of Object.getOwnPropertyNames(target)) delete target[key];
  for (const key of Object.keys(snap)) target[key] = snap[key];
}

export function acceptFrameBytes(chain, text, options = {}) {
  let before;
  try {
    before = plainCopy(chain);
  } catch {
    return refused("internal error", "INTERNAL");
  }
  try {
    return acceptFrame(chain, parseFrame(text), options);
  } catch (err) {
    try {
      restoreOwn(chain, before);
    } catch {
      /* the chain itself cannot be restored */
    }
    if (err instanceof StrictJsonError) return refused(strictReason(err), err.code);
    return refused("internal error", "INTERNAL");
  }
}

export function verifyFrame(frame, options = {}) {
  try {
    const snap = snapshotFrame(frame);
    if (!snap.ok) return refused(snap.reason, snap.code);
    return verifySnapshot(snap.frame, options);
  } catch {
    return refused("internal error", "INTERNAL");
  }
}

function verifySnapshot(frame, options = {}) {
  if (!frame || typeof frame !== "object" || Array.isArray(frame)) {
    return refused("frame must be an object");
  }
  if (frame.v !== WIRE) return refused("unknown wire");
  if (frame.kind !== "packet" && frame.kind !== "ack" && frame.kind !== "receipt") {
    return refused("unknown frame kind");
  }
  for (const banned of ["payload", "keys", "user_content", "plaintext", "ciphertext"]) {
    if (Object.hasOwn(frame, banned)) return refused("hashes only");
  }
  const body = unsigned(frame);
  const sourceKeys = Object.keys(frame).filter((key) => key !== "sig");
  if (!sameKeySet(sourceKeys, Object.keys(body))) {
    return refused("canonical bytes do not round-trip");
  }
  const fields = frame.kind === "packet" ? PACKET_FIELDS : frame.kind === "ack" ? ACK_FIELDS : RECEIPT_FIELDS;
  if (typeof frame.sig !== "string" || !sameFields(body, fields)) {
    return refused("frame fields refused");
  }
  if (!Number.isSafeInteger(frame.seq) || frame.seq < 1) return refused("sequence must start at 1");
  if (!hex64(frame.prev_hash) || !hex64(frame.payload_hash)) return refused("hash must be 64 lowercase hex");
  if (frame.kind === "receipt" && !hex64(frame.receipt_hash)) return refused("receipt_hash must be 64 lowercase hex");
  if (frame.kind === "ack") {
    if (!hex64(frame.packet_id)) return refused("packet_id must be 64 lowercase hex");
    if (!ACK_LEVELS.includes(frame.ack_level)) return refused("ack level refused");
  }
  const raw = b64urlDecode(frame.public_key);
  if (!raw || raw.length !== 32) return refused("public key must be 32 bytes");
  const derived = handleFromPublicKey(raw);
  if (!derived.ok || derived.handle !== signerHandle(frame)) {
    return refused("handle does not match the public key");
  }
  if (frame.kind !== "receipt" && frame.src_handle === frame.dst_handle) {
    return refused("source and destination are the same handle");
  }
  if (frame.kind === "receipt") {
    const recomputed = fourFieldHash(options.fourField);
    if (!recomputed) return refused("four-field object is required");
    if (recomputed !== frame.receipt_hash) return refused("receipt_hash does not match the four-field hash");
  }
  let message;
  try {
    if (!canonicalRoundTrip(body)) return refused("canonical bytes do not round-trip");
    message = canonicalBytes(body);
  } catch {
    return refused("canonical bytes do not round-trip");
  }
  if (!verifyBytes(raw, message, frame.sig)) return refused("signature does not verify");
  if (options.payload !== undefined) {
    const digest = sha256Hex(options.payload);
    if (digest !== frame.payload_hash) return refused("payload does not match payload_hash");
  }
  return {
    ok: true,
    reason: "",
    frame_hash: sha256Hex(message),
    decryption_complete: false,
  };
}

export function fourFieldHash(four) {
  if (!four || typeof four !== "object" || Array.isArray(four)) return null;
  try {
    return sha256Hex(canonicalBytes(four));
  } catch {
    return null;
  }
}

export function emptyChain() {
  return {
    records: { packets: {}, acks: {}, receipts: {} },
    tips: { packets: {}, acks: {}, receipts: {} },
  };
}

function ackKey(packetId, signer) {
  return `${packetId}\n${signer}`;
}

function tipOf(tip) {
  return tip ? tip.hash : GENESIS;
}

function requireExpected(options, actual) {
  if (!Object.hasOwn(options, "expected_tip")) return refused("expected_tip is required");
  if (!hex64(options.expected_tip)) return refused("expected_tip must be 64 lowercase hex");
  if (options.expected_tip !== actual) return refused("expected_tip does not match");
  return null;
}

export function gateMutation({ scope, confirm, costIncurring = false }) {
  if (costIncurring === true) return refused("COST-HELD");
  if (!SCOPES.includes(scope) || scope === "read_only") return refused("TOOL-OUT-OF-SCOPE");
  if (confirm !== true) return refused("CONFIRM-REQUIRED");
  return { ok: true, reason: "", decryption_complete: false };
}

function chainToken(chain) {
  return canonical(plainCopy(chain));
}

export function acceptFrame(chain, frame, options = {}) {
  let beforeCopy;
  let beforeToken;
  try {
    beforeCopy = plainCopy(chain);
    beforeToken = canonical(beforeCopy);
  } catch {
    return refused("internal error", "INTERNAL");
  }
  try {
    return acceptFrameBody(chain, frame, options, beforeCopy, beforeToken);
  } catch {
    try {
      restoreOwn(chain, beforeCopy);
    } catch {
      /* the chain itself cannot be restored */
    }
    return refused("internal error", "INTERNAL");
  }
}

function acceptFrameBody(chain, frame, options, beforeCopy, beforeToken) {
  const snap = snapshotFrame(frame);
  if (!snap.ok) return refused(snap.reason, snap.code);
  const before = beforeToken;
  const gate = gateMutation(options);
  if (!gate.ok) return gate;
  const checked = verifySnapshot(snap.frame, options);
  if (!checked.ok) return checked;
  frame = snap.frame;
  const handle = signerHandle(frame);
  if (frame.kind === "packet") {
    const tip = chain.tips.packets[handle];
    const expected = requireExpected(options, tipOf(tip));
    if (expected) return expected;
    const refusal = linkRefusal(tip, frame.seq, frame.prev_hash);
    if (refusal) return refusal;
    chain.records.packets[checked.frame_hash] = {
      src_handle: frame.src_handle,
      dst_handle: frame.dst_handle,
      payload_hash: frame.payload_hash,
      seq: frame.seq,
      prev_hash: frame.prev_hash,
      frame_hash: checked.frame_hash,
    };
    chain.tips.packets[handle] = { seq: frame.seq, hash: checked.frame_hash };
  } else if (frame.kind === "receipt") {
    const tip = chain.tips.receipts[handle];
    const expected = requireExpected(options, tipOf(tip));
    if (expected) return expected;
    const refusal = linkRefusal(tip, frame.seq, frame.prev_hash);
    if (refusal) return refusal;
    chain.records.receipts[handle] = {
      seq: frame.seq,
      prev_hash: frame.prev_hash,
      receipt_hash: frame.receipt_hash,
      frame_hash: checked.frame_hash,
    };
    chain.tips.receipts[handle] = { seq: frame.seq, hash: checked.frame_hash };
  } else {
    const packet = chain.records.packets[frame.packet_id];
    if (!packet || packet.frame_hash !== frame.packet_id) return refused("packet is not in the chain");
    if (handle !== packet.dst_handle) return refused("ack signer is not the destination");
    if (frame.dst_handle !== packet.src_handle) return refused("ack destination is not the packet source");
    if (frame.payload_hash !== packet.payload_hash) return refused("payload does not match payload_hash");
    const key = ackKey(frame.packet_id, handle);
    const tip = chain.tips.acks[key];
    const record = chain.records.acks[key];
    const seen = record ? record.levels : [];
    const expected = requireExpected(options, tipOf(tip));
    if (expected) return expected;
    if (tip && frame.seq === tip.seq) return refused("sequence replay");
    if (seen.length >= ACK_LEVELS.length || ACK_LEVELS[seen.length] !== frame.ack_level) {
      return refused("ack level out of order");
    }
    const prev = seen.length === 0 ? GENESIS : tip.hash;
    if (frame.seq !== seen.length + 1 || frame.prev_hash !== prev) {
      return refused("prev_hash does not match the previous frame");
    }
    chain.records.acks[key] = { levels: [...seen, frame.ack_level] };
    chain.tips.acks[key] = { seq: frame.seq, hash: checked.frame_hash };
  }
  if (chainToken(chain) === before) return refused("sequence replay");
  return { ok: true, reason: "", frame_hash: checked.frame_hash, decryption_complete: false };
}

function linkRefusal(tip, seq, prev) {
  if (!tip) {
    if (seq !== 1 || prev !== GENESIS) return refused("prev_hash does not match the previous frame");
    return null;
  }
  if (seq === tip.seq) return refused("sequence replay");
  if (seq !== tip.seq + 1 || prev !== tip.hash) return refused("prev_hash does not match the previous frame");
  return null;
}

const CAP7_REAL = ["azgrid", "azcloak", "azvault", "azshift"];
const CAP7_DECOY = ["azbooth", "azflag", "azstandby"];
const CAP7_ORDER = ["azgrid", "azbooth", "azcloak", "azvault", "azshift", "azflag", "azstandby"];
const PUBLIC_GATEWAYS = ["azgrid", "azbooth"];

function asArray(value) {
  try {
    return Array.isArray(value);
  } catch {
    return null;
  }
}

function dataObject(value) {
  const snap = snapshotValue(value, 0);
  if (!snap.ok) return snap;
  if (snap.value === null || typeof snap.value !== "object" || Array.isArray(snap.value)) {
    return { ok: false, reason: "unknown key" };
  }
  return { ok: true, value: snap.value };
}

function ownIndexValues(value, shapeReason) {
  const array = asArray(value);
  if (array !== true) return { ok: false, reason: shapeReason };
  const items = [];
  for (let i = 0; i < value.length; i += 1) {
    let desc;
    try {
      desc = Object.getOwnPropertyDescriptor(value, String(i));
    } catch {
      return { ok: false, reason: "accessor refused" };
    }
    if (!desc) return { ok: false, reason: shapeReason };
    if (typeof desc.get === "function" || typeof desc.set === "function") {
      return { ok: false, reason: "accessor refused" };
    }
    items.push(desc.value);
  }
  return { ok: true, value: items };
}

function reservedLabels(value) {
  const listed = ownIndexValues(value, "4 reserved slots");
  if (!listed.ok) return listed;
  if (listed.value.some((item) => typeof item !== "string")) {
    return { ok: false, reason: "4 reserved slots" };
  }
  return listed;
}

export function checkCap7(table) {
  try {
    return checkCap7Inner(table);
  } catch {
    return refused("unknown key");
  }
}

function checkCap7Inner(table) {
  const snap = snapshotValue(table, 0);
  if (!snap.ok) return refused(snap.reason, snap.code);
  table = snap.value;
  const tableKeys = [
    "v", "author", "license", "cap7_is_icann", "public_icann", "public_egress",
    "count", "real_count", "decoy_count", "public_gateway_count", "routed",
    "entries", "per_node_aziel_slots",
  ];
  const rowKeys = [
    "label", "mesh_name", "alias", "kind", "mirrors", "access",
    "resolves_to_hub", "public_icann", "public_egress", "routed",
  ];
  const slotKeys = ["reserved", "reserved_count", "user_claimable", "replaces_decoys", "note"];
  const loaded = dataObject(table);
  if (!loaded.ok) return refused(loaded.reason);
  const data = loaded.value;
  if (Object.keys(data).some((key) => !tableKeys.includes(key))) return refused("unknown key");
  if (data.v !== "AZN-CAP7-TABLE-1.0") return refused("unknown cap-7 table");
  if (data.author !== AUTHOR) return refused("author refused");
  if (data.license !== LICENSE) return refused("license refused");
  if (data.cap7_is_icann !== false) return refused("cap7_is_icann must be false");
  if (data.public_icann !== false || data.public_egress !== false) {
    return refused("public icann and egress stay false");
  }
  const listed = ownIndexValues(data.entries, "exactly 7 names");
  if (!listed.ok) return refused(listed.reason);
  const rows = [];
  for (const entry of listed.value) {
    const row = dataObject(entry);
    if (!row.ok) return refused(row.reason);
    if (Object.keys(row.value).some((key) => !rowKeys.includes(key))) return refused("unknown key");
    rows.push(row.value);
  }
  if (rows.length !== 7) return refused("exactly 7 names");
  if (data.count !== 7 || data.real_count !== 4 || data.decoy_count !== 3 || data.public_gateway_count !== 2) {
    return refused("cap-7 count refused");
  }
  if (data.routed !== false) return refused("routed must be false");
  if (rows.some((row) => typeof row.label !== "string")) return refused("label refused");
  const labels = rows.map((row) => row.label);
  if (labels.join(",") !== CAP7_ORDER.join(",")) return refused("cap-7 order refused");
  const real = rows.filter((row) => row.kind === "real").map((row) => row.label);
  const decoy = rows.filter((row) => row.kind === "decoy").map((row) => row.label);
  if (real.join(",") !== CAP7_REAL.join(",")) return refused("exactly 4 real names");
  if (decoy.join(",") !== CAP7_DECOY.join(",")) return refused("exactly 3 decoy names");
  const gateways = rows.filter((row) => row.access === "public_gateway").map((row) => row.label);
  if (gateways.join(",") !== PUBLIC_GATEWAYS.join(",")) return refused("exactly 2 public gateways");
  for (const row of rows) {
    if (row.resolves_to_hub !== false) return refused("resolves_to_hub must be false");
    if (row.routed !== false) return refused("routed must be false");
    if (row.kind === "decoy" && row.mirrors !== null) return refused("decoy mirror must be null");
    if (row.public_icann !== false || row.public_egress !== false) {
      return refused("public icann and egress stay false");
    }
    const paired = !PUBLIC_GATEWAYS.includes(row.label);
    if (paired && row.access !== "pairing_and_azbrowser_flag") {
      return refused("paired names need the azbrowser flag");
    }
  }
  const slotsLoaded = dataObject(data.per_node_aziel_slots);
  if (!slotsLoaded.ok) return refused(slotsLoaded.reason);
  const slots = slotsLoaded.value;
  if (Object.keys(slots).some((key) => !slotKeys.includes(key))) return refused("unknown key");
  if (slots.replaces_decoys !== false) return refused("slots must not replace decoys");
  const reserved = reservedLabels(slots.reserved);
  if (!reserved.ok) return refused(reserved.reason);
  if (reserved.value.join(",") !== "ae,corpus,godlock,hdj") return refused("4 reserved slots");
  if (slots.reserved_count !== 4) return refused("4 reserved slots");
  if (slots.user_claimable !== 3) return refused("3 user-claimable slots");
  return { ok: true, reason: "", decryption_complete: false };
}

const CAP7_LABELS = new Set(CAP7_ORDER);
const CAP7_DECOY_LABELS = new Set(CAP7_DECOY);
const CAP7_PAIRING = new Set(["azcloak", "azvault", "azshift", "azflag", "azstandby"]);

function labelOk(label) {
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label);
}

function splitName(query) {
  if (typeof query !== "string") return { reason: "name refused" };
  if (query.length === 0 || query !== query.trim()) return { reason: "name refused" };
  if (/[\u0000-\u001F\u007F\u00A0\uFEFF]/.test(query)) return { reason: "name refused" };
  if (/[^\x00-\x7F]/.test(query)) return { reason: "name refused" };
  const text = query.toLowerCase();
  if (!/^[a-z0-9.-]+$/.test(text) || text.startsWith(".") || text.endsWith(".") || text.includes("..")) {
    return { reason: "name refused" };
  }
  const parts = text.split(".");
  if (!parts.every(labelOk)) return { reason: "name refused" };
  if (parts.some((part) => part.startsWith("xn--"))) return { reason: "name refused" };
  if (parts.length === 1) return { label: parts[0], name: parts[0] };
  if (parts.length === 2 && (parts[1] === "az" || parts[1] === "aziel")) {
    return { label: parts[0], name: `${parts[0]}.${parts[1]}` };
  }
  return { reason: "name refused" };
}

function fallbackReceipt(label, prevHash) {
  const previous = hex64(prevHash) ? prevHash : GENESIS;
  const four = {
    previous_hash: previous,
    request: label,
    output: "hub-sites-fraggate",
    event: {
      spec: "AZN-L0-ORDER-1.0",
      surface: "l0",
      method: "RESOLVE",
      path: "hub-sites-fraggate",
      status: "fallback",
      tool: "absent",
    },
  };
  return {
    kind: "l0-fallback",
    path: "hub-sites-fraggate",
    prev_hash: previous,
    receipt_hash: sha256Hex(canonicalBytes(four)),
    four_field: four,
  };
}

export function resolveL0(input) {
  try {
    return resolveL0Inner(input);
  } catch {
    return { ok: false, reason: "name refused", decryption_complete: false };
  }
}

function resolveL0Inner(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, reason: "name refused", decryption_complete: false };
  }
  const { sidenetAvailable, query, paired = false, prevHash = GENESIS } = input;
  const name = splitName(query);
  if (name.reason) return { ok: false, reason: name.reason, decryption_complete: false };
  if (CAP7_LABELS.has(name.label)) {
    const decoy = CAP7_DECOY_LABELS.has(name.label);
    const pairingRequired = CAP7_PAIRING.has(name.label);
    const answer = {
      ok: true,
      order: "cap7",
      path: "cap7",
      used_fallback: false,
      cap7_resolves_to_hub: false,
      decoy,
      pairing_required: pairingRequired,
      reason: "",
      decryption_complete: false,
    };
    if (pairingRequired && paired !== true) {
      return { ...answer, ok: false, reason: "pairing and azbrowser flag required" };
    }
    return answer;
  }
  if (sidenetAvailable === true) {
    return {
      ok: true,
      order: 1,
      path: "aznet-sidenet",
      used_fallback: false,
      answer_scope: "aznet-sidenet",
      reason: "",
      decryption_complete: false,
    };
  }
  return {
    ok: true,
    order: 2,
    path: "hub-sites-fraggate",
    used_fallback: true,
    answer_scope: "hub-sites-fraggate",
    reason: "sidenet down or not up yet",
    decryption_complete: false,
    label: name.label,
    name: name.name,
    receipt: fallbackReceipt(name.name, prevHash),
  };
}

const BEARERS = ["lan", "wifi", "bluetooth", "rf", "photon", "am", "fm", "xm", "satellite"];

export function checkManifest(manifest) {
  if (!manifest || manifest.v !== "AZN-NODE-MANIFEST-1.0") return refused("unknown manifest");
  if (manifest.author !== AUTHOR) return refused("author refused");
  if (manifest.license !== LICENSE) return refused("license refused");
  if (manifest.relay_opt_in !== false) return refused("relay opt-in defaults off");
  if (manifest.decryption_complete !== false) return refused("decryption_complete stays false");
  if (manifest.dns !== false || manifest.registers_tld !== false) return refused("no dns");
  if (manifest.cap7_is_icann !== false || manifest.public_icann !== false || manifest.public_egress !== false) {
    return refused("public icann and egress stay false");
  }
  if (manifest.nat_hole_punch !== false) return refused("nat hole punch stays off");
  if (manifest.paid_satellite !== "HELD" || manifest.satellite_spend !== false) {
    return refused("paid satellite stays HELD");
  }
  if (!Array.isArray(manifest.bootstrap_addresses) || manifest.bootstrap_addresses.length !== 1) {
    return refused("one bootstrap address is needed");
  }
  if (manifest.nat_peers_fall_back_to_relays !== true) {
    return refused("nat peers fall back to relays");
  }
  const bearers = manifest.bearers || {};
  if (Object.keys(bearers).sort().join(",") !== [...BEARERS].sort().join(",")) {
    return refused("bearer list refused");
  }
  for (const name of BEARERS) {
    if (bearers[name] !== false) return refused("bearers default off");
  }
  const raw = b64urlDecode(manifest.public_key);
  if (!raw) return refused("public key must be 32 bytes");
  const derived = handleFromPublicKey(raw);
  if (!derived.ok || derived.handle !== manifest.handle) {
    return refused("handle does not match the public key");
  }
  return { ok: true, reason: "", handle: derived.handle, decryption_complete: false };
}
