import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  BEARERS,
  LEGACY_BEARERS,
  BLE_DEFAULT_PAYLOAD,
  CARRIERS,
  CHUNK_HEADER_BYTES,
  GENESIS,
  WIRE,
  acceptFrame,
  canonical,
  emptyChain,
  forwardFrame,
  parseStrictJson,
  readFileDrop,
  verifyFrameBytes,
} from "../lib/spine.mjs";
import { pair, withSig } from "./helpers.mjs";

const spec = readFileSync(new URL("../carriers.md", import.meta.url), "utf8");
const example = parseStrictJson(readFileSync(new URL("../node-manifest.example.json", import.meta.url), "utf8"));
const schema = parseStrictJson(readFileSync(new URL("../node-manifest.schema.json", import.meta.url), "utf8"));
const frameVector = parseStrictJson(readFileSync(new URL("../plane-p-frame.vector.json", import.meta.url), "utf8"));
const bridgeVector = parseStrictJson(readFileSync(new URL("../bridge-forward.vector.json", import.meta.url), "utf8"));
const ALLOW = { scope: "low_risk_write", confirm: true };
const HELD_FLAGS = ["enabled", "transmit", "radio_presence", "spend", "sku", "paid_ok", "purchased", "plan", "checkout"];

function parseReadiness(text) {
  const start = text.indexOf("## Readiness");
  const end = text.indexOf("## Invariants");
  return text.slice(start, end).split("\n").filter((line) => line.startsWith("| `")).map((line) => {
    const cells = line.split("|").slice(1, -1).map((cell) => cell.trim());
    return {
      id: cells[0].match(/`([^`]+)`/)[1],
      hardware: cells[1],
      absent: cells[2],
      readiness: cells[3],
    };
  });
}

function parseMatrix(text) {
  const start = text.indexOf("| From \\ to |");
  const block = text.slice(start, text.indexOf("\n\n", start));
  const lines = block.split("\n").filter((line) => line.startsWith("|"));
  const cols = lines[0].split("|").slice(2, -1).map((cell) => cell.trim());
  const rows = lines.slice(2).map((line) => {
    const cells = line.split("|").slice(1, -1).map((cell) => cell.trim());
    const to = {};
    cols.forEach((col, index) => {
      to[col] = cells[index + 1];
    });
    return { from: cells[0], to };
  });
  return { cols, rows };
}

function readyViolations(rows) {
  return rows.filter((row) => row.readiness === "READY" && row.id !== "d2d_lan").map((row) => row.id);
}

function heldViolations(rows) {
  return rows.filter((row) => row.id === "xm_sdars" || row.id === "satellite_relay").filter((row) => {
    return !row.hardware.startsWith("HELD.") || row.hardware.includes("ARMED");
  }).map((row) => row.id);
}

function flagViolations(rows) {
  return rows.filter((row) => row.id === "xm_sdars" || row.id === "satellite_relay").filter((row) => {
    return !row.hardware.includes("`enabled` false") || !row.hardware.includes("`transmit` false") || !row.hardware.includes("Radio-presence false");
  }).map((row) => row.id);
}

function egressViolations(matrix) {
  const hits = [];
  for (const row of matrix.rows) {
    for (const col of ["am", "fm", "srx"]) {
      if (row.to[col] === "R") hits.push(`${row.from}->${col}`);
    }
  }
  return hits;
}

function packet(src, dst, seq, prev, payload) {
  return withSig(src.privateKey, {
    v: WIRE,
    kind: "packet",
    src_handle: src.handle,
    dst_handle: dst.handle,
    seq,
    prev_hash: prev,
    payload_hash: createHash("sha256").update(payload).digest("hex"),
    public_key: src.publicKey,
  });
}

test("only LAN-TCP may be READY", () => {
  const rows = parseReadiness(spec);
  assert.equal(rows.find((row) => row.id === "d2d_lan").readiness.startsWith("Lands first"), true);
  for (const row of rows) {
    if (row.id !== "d2d_lan") assert.equal(row.readiness, "NOT-READY", row.id);
  }
  assert.deepEqual(readyViolations(rows), []);
  const mutant = rows.map((row) => (row.id === "d2d_wifi" ? { ...row, readiness: "READY" } : row));
  assert.deepEqual(readyViolations(mutant), ["d2d_wifi"]);
  for (const row of CARRIERS) {
    assert.notEqual(row.readiness, "READY");
    if (row.id === "d2d_lan") assert.equal(row.readiness, "lands-first");
    else assert.equal(row.readiness, "NOT-READY");
  }
});

test("xm_sdars and satellite_relay stay HELD", () => {
  const rows = parseReadiness(spec);
  assert.deepEqual(heldViolations(rows), []);
  const mutant = rows.map((row) => (row.id === "xm_sdars" ? { ...row, hardware: "ARMED-when-HW" } : row));
  assert.deepEqual(heldViolations(mutant), ["xm_sdars"]);
  for (const id of ["xm_sdars", "satellite_relay"]) {
    const row = CARRIERS.find((item) => item.id === id);
    assert.equal(row.held, true);
    assert.equal(row.armed, false);
  }
});

test("HELD rows keep every flag false", () => {
  const rows = parseReadiness(spec);
  assert.deepEqual(flagViolations(rows), []);
  const mutant = rows.map((row) => (row.id === "satellite_relay" ? { ...row, hardware: row.hardware.replace("`enabled` false", "`enabled` true") } : row));
  assert.deepEqual(flagViolations(mutant), ["satellite_relay"]);
  for (const id of ["xm_sdars", "satellite_relay"]) {
    const row = CARRIERS.find((item) => item.id === id);
    for (const flag of HELD_FLAGS) assert.equal(row[flag], false, `${id} ${flag}`);
  }
});

test("am, fm, and sat_rx stay ingress-only", () => {
  const matrix = parseMatrix(spec);
  assert.deepEqual(matrix.cols.slice(-5), ["am", "fm", "srx", "xm", "sat"]);
  assert.deepEqual(egressViolations(matrix), []);
  const mutant = {
    cols: matrix.cols,
    rows: matrix.rows.map((row) => (row.from === "lan" ? { ...row, to: { ...row.to, am: "R" } } : row)),
  };
  assert.deepEqual(egressViolations(mutant), ["lan->am"]);
  for (const id of ["am", "fm", "sat_rx"]) {
    const row = CARRIERS.find((item) => item.id === id);
    assert.equal(row.ingress_only, true);
    assert.equal(row.transmit, false);
    assert.match(spec, new RegExp(`\\| \`${id}\` \\| Receive-only\\.`));
  }
  for (const row of matrix.rows) {
    if (row.from === "xm" || row.from === "sat") {
      for (const value of Object.values(row.to)) assert.equal(value, "HELD");
    }
  }
});

function paidColumnViolations(matrix) {
  const hits = [];
  for (const row of matrix.rows) {
    if (row.to.xm !== "HELD") hits.push(`${row.from}->xm`);
    if (row.to.sat !== "HELD") hits.push(`${row.from}->sat`);
  }
  return hits;
}

test("xm and sat columns stay HELD", () => {
  const matrix = parseMatrix(spec);
  assert.deepEqual(paidColumnViolations(matrix), []);
  const mutant = {
    cols: matrix.cols,
    rows: matrix.rows.map((row) => {
      if (row.from === "xm" || row.from === "sat") return row;
      return { ...row, to: { ...row.to, xm: "R", sat: "R" } };
    }),
  };
  assert.equal(paidColumnViolations(mutant).length, 24);
  assert.equal(CARRIERS.find((row) => row.id === "xm_sdars").transmit, false);
  assert.equal(CARRIERS.find((row) => row.id === "satellite_relay").transmit, false);
});

function absentViolations(rows) {
  return ["d2d_serial", "sd_card"].filter((id) => {
    const row = rows.find((item) => item.id === id);
    return !row || !row.absent.includes("QNM-RADIO-ABSENT");
  });
}

test("serial and sd_card refuse QNM-RADIO-ABSENT when absent", () => {
  const rows = parseReadiness(spec);
  assert.deepEqual(absentViolations(rows), []);
  const mutant = rows.map((row) => (row.id === "d2d_serial" || row.id === "sd_card" ? { ...row, absent: "missing volume" } : row));
  assert.deepEqual(absentViolations(mutant), ["d2d_serial", "sd_card"]);
});

function readinessRowViolations(rows) {
  const ids = new Set(rows.map((row) => row.id));
  return ["d2d_nfc", "sd_card"].filter((id) => !ids.has(id));
}

test("d2d_nfc and sd_card stay in the readiness table", () => {
  const rows = parseReadiness(spec);
  assert.deepEqual(readinessRowViolations(rows), []);
  assert.equal(rows.find((row) => row.id === "d2d_nfc").readiness, "NOT-READY");
  assert.equal(rows.find((row) => row.id === "sd_card").readiness, "NOT-READY");
  assert.deepEqual(readinessRowViolations(rows.filter((row) => row.id !== "d2d_nfc")), ["d2d_nfc"]);
  assert.deepEqual(readinessRowViolations(rows.filter((row) => row.id !== "sd_card")), ["sd_card"]);
});

test("a bridge holds the previous frame, refuses otherwise, and does not rewrite", () => {
  assert.equal(bridgeVector.unheld_code, "BRIDGE-PREV-UNHELD");
  assert.equal(bridgeVector.mismatch_code, "BRIDGE-PREV-MISMATCH");
  assert.equal(bridgeVector.genesis_prev_hash, GENESIS);
  assert.equal(frameVector.frame.prev_hash, GENESIS);
  assert.match(spec, /BRIDGE-PREV-UNHELD/);
  assert.match(spec, /The relay does not add, drop, or reorder fields/);
  assert.equal(spec.includes("64 lowercase hex inside a signature that verifies"), false);

  const { a, b } = pair();
  const payload = Buffer.from(frameVector.payload_utf8, "utf8");
  const firstText = canonical(frameVector.frame);
  const empty = emptyChain();
  const frozen = JSON.stringify({ records: empty.records, tips: empty.tips });
  const first = forwardFrame(empty, firstText);
  assert.equal(first.ok, true, first.reason);
  assert.equal(first.forwarded, true);
  assert.equal(first.bytes, firstText);
  assert.equal(JSON.stringify({ records: empty.records, tips: empty.tips }), frozen);

  const missingText = canonical(packet(a, b, 2, "ab".repeat(32), payload));
  const missing = forwardFrame(emptyChain(), missingText);
  assert.equal(missing.ok, false);
  assert.equal(missing.code, bridgeVector.unheld_code);
  assert.equal(missing.forwarded, false);
  assert.equal(Object.hasOwn(missing, "bytes"), false);

  const chain = emptyChain();
  const accepted = acceptFrame(chain, frameVector.frame, { ...ALLOW, payload, expected_tip: GENESIS });
  assert.equal(accepted.ok, true, accepted.reason);
  const prev = chain.tips.packets[a.handle].hash;
  const secondText = canonical(packet(a, b, 2, prev, payload));
  const before = JSON.stringify({ records: chain.records, tips: chain.tips });
  const second = forwardFrame(chain, secondText);
  assert.equal(second.ok, true, second.reason);
  assert.equal(second.bytes, secondText);
  assert.equal(JSON.stringify({ records: chain.records, tips: chain.tips }), before);

  const rewritten = secondText.replace(a.handle, b.handle);
  assert.notEqual(rewritten, secondText);
  assert.equal(verifyFrameBytes(rewritten).ok, false);
  assert.notEqual(forwardFrame(chain, secondText).bytes, rewritten);

  const mismatch = forwardFrame(chain, canonical(packet(a, b, 2, GENESIS, payload)));
  assert.equal(mismatch.code, bridgeVector.mismatch_code);
  assert.equal(mismatch.forwarded, false);

  const stripped = structuredClone(chain);
  delete stripped.records.packets[prev];
  const unheldTip = forwardFrame(stripped, secondText);
  assert.equal(unheldTip.code, bridgeVector.unheld_code);
});

test("bearer names stay in sync with carriers.md", () => {
  const bearers = [...BEARERS].sort();
  assert.deepEqual(Object.keys(example.bearers).sort(), bearers);
  assert.deepEqual([...schema.properties.bearers.required].sort(), bearers);
  for (const name of BEARERS) assert.equal(example.bearers[name], false);
  for (const row of CARRIERS) {
    assert.equal(spec.includes(`\`${row.id}\``), true, row.id);
    assert.equal(BEARERS.includes(row.bearer), true, row.bearer);
  }
  const sat = CARRIERS.find((row) => row.bearer === "sat_rx");
  assert.equal(sat.ingress_only, true);
  assert.equal(sat.transmit, false);
  assert.match(spec, /`sat_rx` \| Receive-only/);
  assert.equal(Object.isFrozen(CARRIERS), true);
  assert.equal(Object.isFrozen(CARRIERS[0]), true);
  assert.throws(() => {
    CARRIERS[0].readiness = "READY";
  });
});

test("a tampered signature is not forwarded", () => {
  const firstText = canonical(frameVector.frame);
  const flipped = frameVector.sig.endsWith("A") ? "B" : "A";
  const tampered = firstText.replace(frameVector.sig, `${frameVector.sig.slice(0, -1)}${flipped}`);
  assert.notEqual(tampered, firstText);
  const refused = forwardFrame(emptyChain(), tampered);
  assert.equal(refused.ok, false);
  assert.equal(refused.forwarded, false);
  assert.equal(refused.reason, "signature does not verify");
  assert.equal(Object.hasOwn(refused, "bytes"), false);
});

test("a tip that has moved refuses the old prev_hash", () => {
  const { a, b } = pair();
  const payload = Buffer.from(frameVector.payload_utf8, "utf8");
  const chain = emptyChain();
  const opened = acceptFrame(chain, frameVector.frame, { ...ALLOW, payload, expected_tip: GENESIS });
  assert.equal(opened.ok, true, opened.reason);
  const firstHash = chain.tips.packets[a.handle].hash;
  const second = packet(a, b, 2, firstHash, payload);
  const stored = acceptFrame(chain, second, { ...ALLOW, payload, expected_tip: firstHash });
  assert.equal(stored.ok, true, stored.reason);
  const stale = forwardFrame(chain, canonical(packet(a, b, 3, firstHash, payload)));
  assert.equal(stale.code, "BRIDGE-PREV-MISMATCH");
  assert.equal(stale.forwarded, false);
});

test("a held record whose frame_hash differs is not the previous packet", () => {
  const { a, b } = pair();
  const payload = Buffer.from(frameVector.payload_utf8, "utf8");
  const prev = "ab".repeat(32);
  const chain = emptyChain();
  chain.tips.packets[a.handle] = { seq: 1, hash: prev };
  chain.records.packets[prev] = { frame_hash: "cd".repeat(32) };
  const refused = forwardFrame(chain, canonical(packet(a, b, 2, prev, payload)));
  assert.equal(refused.code, "BRIDGE-PREV-UNHELD");
  assert.equal(refused.forwarded, false);
});

test("forwarded bytes stay byte-identical to the input", () => {
  const pretty = canonical(frameVector.frame).replace("{", "{ ");
  assert.notEqual(pretty, canonical(parseStrictJson(pretty)));
  const out = forwardFrame(emptyChain(), pretty);
  assert.equal(out.ok, true, out.reason);
  assert.equal(out.bytes, pretty);
  const buf = Buffer.from(pretty, "utf8");
  const viaBuf = forwardFrame(emptyChain(), buf);
  assert.equal(viaBuf.ok, true, viaBuf.reason);
  assert.equal(typeof viaBuf.bytes, "string");
  assert.equal(viaBuf.bytes, pretty);
});

test("a non-string that is not a buffer is refused", () => {
  for (const input of [{ kind: "packet" }, 1, null]) {
    const refused = forwardFrame(emptyChain(), input);
    assert.equal(refused.ok, false);
    assert.equal(refused.code, "MALFORMED_JSON");
    assert.equal(refused.forwarded, false);
  }
});

test("acks and receipts are not forwarded", () => {
  const ack = parseStrictJson(readFileSync(new URL("../plane-p-ack.vector.json", import.meta.url), "utf8"));
  const ackOut = forwardFrame(emptyChain(), canonical(ack.ack));
  assert.equal(ackOut.code, "BRIDGE-PACKET-ONLY");
  assert.equal(ackOut.forwarded, false);
  assert.notEqual(ackOut.reason, "four-field object is required");
  const receiptOut = forwardFrame(emptyChain(), canonical(frameVector.receipt));
  assert.equal(receiptOut.code, "BRIDGE-PACKET-ONLY");
  assert.equal(receiptOut.forwarded, false);
  assert.notEqual(receiptOut.reason, "four-field object is required");
});

test("the same packet hash is not forwarded twice", () => {
  const text = canonical(frameVector.frame);
  const chain = emptyChain();
  assert.equal(forwardFrame(chain, text, { now: 10 }).forwarded, true);
  const again = forwardFrame(chain, text, { now: 11 });
  assert.equal(again.code, "BRIDGE-SEEN");
  assert.equal(again.forwarded, false);
  const expired = forwardFrame(chain, text, { now: 10 + 86400 });
  assert.equal(expired.forwarded, true, expired.reason);
  const full = emptyChain();
  full.seen = Object.create(null);
  for (let i = 0; i < 4096; i += 1) full.seen[i.toString(16).padStart(64, "0")] = i;
  const overflow = forwardFrame(full, text, { now: 5000 });
  assert.equal(overflow.forwarded, true, overflow.reason);
  assert.equal(Object.keys(full.seen).length, 4096);
  assert.equal(Object.hasOwn(full.seen, "0".repeat(64)), false);
});

test("a hostile chain refuses and does not throw", () => {
  const text = canonical(frameVector.frame);
  const { proxy, revoke } = Proxy.revocable(emptyChain(), {});
  revoke();
  let thrown = false;
  let revoked;
  try {
    revoked = forwardFrame(proxy, text);
  } catch {
    thrown = true;
  }
  assert.equal(thrown, false);
  assert.equal(revoked.code, "BRIDGE-CHAIN-REFUSED");
  assert.equal(revoked.forwarded, false);
  const hostile = new Proxy({}, { get() { throw new Error("hostile"); } });
  const out = forwardFrame(hostile, text);
  assert.equal(out.code, "BRIDGE-CHAIN-REFUSED");
  assert.equal(out.forwarded, false);
});

test("another sender cannot reuse a held prev_hash", () => {
  const { a, b } = pair();
  const payload = Buffer.from(frameVector.payload_utf8, "utf8");
  const chain = emptyChain();
  const opened = acceptFrame(chain, frameVector.frame, { ...ALLOW, payload, expected_tip: GENESIS });
  assert.equal(opened.ok, true, opened.reason);
  const alice = chain.tips.packets[a.handle].hash;
  const foreign = forwardFrame(chain, canonical(packet(b, a, 1, alice, payload)));
  assert.equal(foreign.code, "BRIDGE-PREV-MISMATCH");
  assert.equal(foreign.forwarded, false);
  assert.equal(foreign.decryption_complete, false);
});

test("decryption_complete stays false and the BLE cap stays 20", () => {
  const forwarded = forwardFrame(emptyChain(), canonical(frameVector.frame));
  assert.equal(forwarded.decryption_complete, false);
  assert.equal(forwarded.ok, true, forwarded.reason);
  const falses = spec.match(/decryption_complete` stays false/g) || [];
  assert.equal(falses.length >= 2, true);
  assert.equal(spec.includes("decryption_complete` stays true"), false);
  assert.equal(spec.includes("decryption_complete stays true"), false);
  assert.equal(BLE_DEFAULT_PAYLOAD, 20);
  assert.equal(CHUNK_HEADER_BYTES, 74);
  assert.equal(BLE_DEFAULT_PAYLOAD < CHUNK_HEADER_BYTES, true);
  assert.equal(spec.includes("512"), false);
  assert.match(spec, /the cap is 20 bytes/);
  assert.match(spec, /74 bytes, which is larger than that 20-byte payload/);
  const cap = spec.match(/the cap is (\d+) bytes/);
  assert.equal(cap && cap[1], "20");
});

function fileDrop(frames, { count = frames.length, fileHash, headerSpace = false, frameHashes } = {}) {
  const raws = frames.map((frame) => Buffer.from(frame));
  const parts = raws.map((raw, index) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(raw.length);
    const hash = frameHashes ? frameHashes[index] : createHash("sha256").update(raw).digest();
    return Buffer.concat([len, raw, hash]);
  });
  const digest = fileHash || createHash("sha256").update(Buffer.concat(raws)).digest("hex");
  let header = canonical({ count, file_hash: digest, v: "AZN-FILE-DROP-1.0" });
  if (headerSpace) header = header.replace(":", ": ");
  return Buffer.concat([Buffer.from(`${header}\n`, "utf8"), Buffer.concat(parts)]);
}

test("file drop checks the per-frame hash, file hash, caps, and canonical header", () => {
  const frame = Buffer.from("drop-frame", "utf8");
  const good = readFileDrop(fileDrop([frame]));
  assert.equal(good.ok, true, good.reason);
  const badFrameHash = readFileDrop(fileDrop([frame], { frameHashes: [Buffer.alloc(32, 1)] }));
  assert.equal(badFrameHash.code, "FILE-DROP-HASH");
  const badFileHash = readFileDrop(fileDrop([frame], { fileHash: "ab".repeat(32) }));
  assert.equal(badFileHash.code, "FILE-DROP-HASH");
  const tooMany = readFileDrop(fileDrop(Array.from({ length: 65 }, () => Buffer.from("x")), { count: 65 }));
  assert.equal(tooMany.code, "FILE-DROP-COUNT");
  const huge = Buffer.alloc(65537, 7);
  const oversize = readFileDrop(fileDrop([huge]));
  assert.equal(oversize.code, "FILE-DROP-OVERSIZE");
  const spaced = readFileDrop(fileDrop([frame], { headerSpace: true }));
  assert.equal(spaced.code, "FILE-DROP-HEADER");
});

test("an ack refuses a hostile packet frame_hash", () => {
  const { a, b } = pair();
  const payload = Buffer.from(frameVector.payload_utf8, "utf8");
  const chain = emptyChain();
  const opened = acceptFrame(chain, frameVector.frame, { ...ALLOW, payload, expected_tip: GENESIS });
  assert.equal(opened.ok, true, opened.reason);
  const packetId = opened.frame_hash;
  const payloadHash = frameVector.frame.payload_hash;
  const ack = withSig(b.privateKey, {
    v: WIRE,
    kind: "ack",
    src_handle: b.handle,
    dst_handle: a.handle,
    seq: 1,
    prev_hash: GENESIS,
    payload_hash: payloadHash,
    packet_id: packetId,
    ack_level: "received",
    public_key: b.publicKey,
  });
  const real = chain.records.packets[packetId];
  chain.records.packets[packetId] = { ...real, frame_hash: "ab".repeat(32) };
  const lied = acceptFrame(chain, ack, { ...ALLOW, payload, expected_tip: GENESIS });
  assert.equal(lied.ok, false);
  assert.equal(lied.reason, "packet is not in the chain");
  assert.equal(chain.records.acks[`${packetId}\n${b.handle}`], undefined);
  chain.records.packets[packetId] = real;
  let dstReads = 0;
  const planted = {};
  for (const key of Object.keys(real)) {
    if (key === "dst_handle") {
      Object.defineProperty(planted, key, {
        enumerable: true,
        configurable: true,
        get() {
          dstReads += 1;
          if (dstReads > 1) throw new Error("later dst_handle");
          return real.dst_handle;
        },
      });
    } else {
      planted[key] = real[key];
    }
  }
  chain.records.packets[packetId] = planted;
  let thrown = false;
  let hostile;
  try {
    hostile = acceptFrame(chain, ack, { ...ALLOW, payload, expected_tip: GENESIS });
  } catch {
    thrown = true;
  }
  assert.equal(thrown, false);
  assert.equal(hostile.ok, false);
  assert.equal(chain.records.acks[`${packetId}\n${b.handle}`], undefined);
  assert.equal(hostile.code, "INTERNAL");
  assert.match(spec, /The ack record stores `levels` and does not store `frame_hash`/);
  assert.match(spec, /The bridge does not check `seq`/);
  assert.match(spec, /The accepting node enforces `seq`/);
});

test("snapshot and ack guards each refuse a throw on their own", () => {
  const { a, b } = pair();
  const payload = Buffer.from(frameVector.payload_utf8, "utf8");
  const chain = emptyChain();
  const opened = acceptFrame(chain, frameVector.frame, { ...ALLOW, payload, expected_tip: GENESIS });
  assert.equal(opened.ok, true, opened.reason);
  const packetId = opened.frame_hash;
  const real = chain.records.packets[packetId];
  const ackKey = `${packetId}\n${b.handle}`;
  const ack = withSig(b.privateKey, {
    v: WIRE,
    kind: "ack",
    src_handle: b.handle,
    dst_handle: a.handle,
    seq: 1,
    prev_hash: GENESIS,
    payload_hash: frameVector.frame.payload_hash,
    packet_id: packetId,
    ack_level: "received",
    public_key: b.publicKey,
  });
  chain.records.packets[packetId] = new Proxy(real, {
    get() {
      throw new Error("first read");
    },
  });
  let thrown = false;
  let outer;
  try {
    outer = acceptFrame(chain, ack, { ...ALLOW, payload, expected_tip: GENESIS });
  } catch {
    thrown = true;
  }
  assert.equal(thrown, false);
  assert.equal(outer.code, "INTERNAL");
  assert.equal(chain.records.acks[ackKey], undefined);
  chain.records.packets[packetId] = real;
  delete chain.tips.acks;
  thrown = false;
  let inner;
  try {
    inner = acceptFrame(chain, ack, { ...ALLOW, payload, expected_tip: GENESIS });
  } catch {
    thrown = true;
  }
  assert.equal(thrown, false);
  assert.equal(inner.code, "CHAIN-REFUSED");
  assert.equal(chain.records.acks[ackKey], undefined);
});

test("the accepting node enforces seq and the bridge does not", () => {
  const { a, b } = pair();
  const payload = Buffer.from(frameVector.payload_utf8, "utf8");
  const chain = emptyChain();
  const opened = acceptFrame(chain, frameVector.frame, { ...ALLOW, payload, expected_tip: GENESIS });
  assert.equal(opened.ok, true, opened.reason);
  const prev = chain.tips.packets[a.handle].hash;
  const odd = canonical(packet(a, b, 9, prev, payload));
  const forwarded = forwardFrame(chain, odd);
  assert.equal(forwarded.forwarded, true, forwarded.reason);
  const refused = acceptFrame(chain, packet(a, b, 9, prev, payload), { ...ALLOW, payload, expected_tip: prev });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, "prev_hash does not match the previous frame");
});

test("trailing bytes after a file drop are refused", () => {
  const frame = Buffer.from("drop-frame", "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(frame.length);
  const hash = createHash("sha256").update(frame).digest();
  const body = Buffer.concat([len, frame, hash]);
  const header = canonical({ count: 1, file_hash: createHash("sha256").update(frame).digest("hex"), v: "AZN-FILE-DROP-1.0" });
  const file = Buffer.concat([Buffer.from(`${header}\n`, "utf8"), body]);
  const read = readFileDrop(file);
  assert.equal(read.ok, true, read.reason);
  assert.equal(read.decryption_complete, false);
  assert.equal(read.frames.length, 1);
  const trailed = readFileDrop(Buffer.concat([file, Buffer.from([0x00])]));
  assert.equal(trailed.ok, false);
  assert.equal(trailed.code, "FILE-DROP-TRAILING");
  assert.equal(trailed.decryption_complete, false);
  assert.match(spec, /refuses `FILE-DROP-TRAILING`/);
  assert.match(spec, /`plc` is a qnm-node via/);
  assert.equal(spec.includes("not a carrier row"), true);
  assert.equal(CARRIERS.some((row) => row.id === "plc" || row.bearer === "plc"), false);
  assert.equal(BEARERS.includes("plc"), false);
});

test("spec sentences are pinned by meaning", () => {
  assert.match(spec, /then verifies the Ed25519 signature/);
  assert.equal(spec.includes("does not verify the Ed25519 signature"), false);
  assert.equal(spec.includes("Every later frame"), false);
  assert.match(spec, /Every later packet/);
  assert.match(spec, /BRIDGE-PACKET-ONLY/);
  assert.match(spec, /same bytes the hop received/);
  assert.match(spec, /Re-serializing the packet is a rewrite/);
  assert.match(spec, /refuses `BRIDGE-SEEN`/);
  assert.equal((spec.match(/Cap-7 is not ICANN/g) || []).length, 2);
  assert.equal(spec.replaceAll("Cap-7 is not ICANN", "").includes("Cap-7 is ICANN"), false);
  const weakened = spec.replace("then verifies the Ed25519 signature", "then skips the Ed25519 signature");
  assert.equal(/then verifies the Ed25519 signature/.test(weakened), false);
  const flipped = spec.replace("Cap-7 is not ICANN", "Cap-7 is ICANN");
  assert.equal(flipped.includes("Cap-7 is ICANN"), true);
  assert.equal((flipped.match(/Cap-7 is not ICANN/g) || []).length, 1);
  assert.match(spec, /keys are not exactly `count`, `file_hash`, and `v` is `FILE-DROP-HEADER`/);
});

function refusalWithoutThrow(run) {
  let thrown = false;
  let out;
  try {
    out = run();
  } catch {
    thrown = true;
  }
  assert.equal(thrown, false);
  return out;
}

test("a proxy frame and a proxy file are refused", () => {
  const text = canonical(frameVector.frame);
  const buf = Buffer.from(text, "utf8");
  let reads = 0;
  const frameProxy = new Proxy(buf, {
    get() {
      reads += 1;
      throw new Error("frame");
    },
  });
  const forwarded = refusalWithoutThrow(() => forwardFrame(emptyChain(), frameProxy));
  assert.equal(forwarded.code, "MALFORMED_JSON");
  assert.equal(forwarded.forwarded, false);
  assert.equal(reads, 0);
  const { proxy, revoke } = Proxy.revocable(buf, {});
  revoke();
  const revokedFrame = refusalWithoutThrow(() => forwardFrame(emptyChain(), proxy));
  assert.equal(revokedFrame.code, "MALFORMED_JSON");
  assert.equal(revokedFrame.forwarded, false);
  reads = 0;
  const dropProxy = new Proxy(Buffer.from("drop"), {
    get() {
      reads += 1;
      throw new Error("drop");
    },
  });
  const dropped = refusalWithoutThrow(() => readFileDrop(dropProxy));
  assert.equal(dropped.code, "MALFORMED_JSON");
  assert.equal(dropped.decryption_complete, false);
  assert.equal(reads, 0);
  const revocable = Proxy.revocable(Buffer.from("drop"), {});
  revocable.revoke();
  const revokedDrop = refusalWithoutThrow(() => readFileDrop(revocable.proxy));
  assert.equal(revokedDrop.code, "MALFORMED_JSON");
  assert.equal(revokedDrop.decryption_complete, false);
});

test("a proxy chain, a broken chain, and a blank object are not forwarded", () => {
  const text = canonical(frameVector.frame);
  const target = emptyChain();
  let reads = 0;
  const chain = new Proxy(target, {
    get() {
      reads += 1;
      throw new Error("chain");
    },
  });
  const proxied = refusalWithoutThrow(() => forwardFrame(chain, text));
  assert.equal(proxied.code, "BRIDGE-CHAIN-REFUSED");
  assert.equal(proxied.forwarded, false);
  assert.equal(reads, 0);
  assert.equal(Object.hasOwn(target, "seen"), false);
  const tips = emptyChain();
  reads = 0;
  tips.tips = new Proxy(tips.tips, {
    get() {
      reads += 1;
      throw new Error("tips");
    },
  });
  assert.equal(refusalWithoutThrow(() => forwardFrame(tips, text)).code, "BRIDGE-CHAIN-REFUSED");
  assert.equal(reads, 0);
  assert.equal(Object.hasOwn(tips, "seen"), false);
  const records = emptyChain();
  reads = 0;
  records.records = new Proxy(records.records, {
    get() {
      reads += 1;
      throw new Error("records");
    },
  });
  assert.equal(refusalWithoutThrow(() => forwardFrame(records, text)).code, "BRIDGE-CHAIN-REFUSED");
  assert.equal(reads, 0);
  const packets = emptyChain();
  reads = 0;
  packets.tips.packets = new Proxy(packets.tips.packets, {
    get() {
      reads += 1;
      throw new Error("tips.packets");
    },
  });
  assert.equal(refusalWithoutThrow(() => forwardFrame(packets, text)).code, "BRIDGE-CHAIN-REFUSED");
  assert.equal(reads, 0);
  assert.equal(Object.hasOwn(packets, "seen"), false);
  const recordPackets = emptyChain();
  reads = 0;
  recordPackets.records.packets = new Proxy(recordPackets.records.packets, {
    get() {
      reads += 1;
      throw new Error("records.packets");
    },
  });
  assert.equal(refusalWithoutThrow(() => forwardFrame(recordPackets, text)).code, "BRIDGE-CHAIN-REFUSED");
  assert.equal(reads, 0);
  assert.equal(Object.hasOwn(recordPackets, "seen"), false);
  const seenChain = emptyChain();
  reads = 0;
  seenChain.seen = new Proxy({}, {
    get() {
      reads += 1;
      throw new Error("seen");
    },
  });
  assert.equal(refusalWithoutThrow(() => forwardFrame(seenChain, text)).code, "BRIDGE-CHAIN-REFUSED");
  assert.equal(reads, 0);
  const optionsChain = emptyChain();
  reads = 0;
  const options = new Proxy({ now: 1 }, {
    get() {
      reads += 1;
      throw new Error("options");
    },
  });
  const optioned = refusalWithoutThrow(() => forwardFrame(optionsChain, text, options));
  assert.equal(optioned.code, "BRIDGE-CHAIN-REFUSED");
  assert.equal(optioned.forwarded, false);
  assert.equal(reads, 0);
  assert.equal(Object.hasOwn(optionsChain, "seen"), false);
  const broken = emptyChain();
  Object.freeze(broken);
  assert.equal(acceptFrame(broken, {}, {}).code, "CHAIN-INCONSISTENT");
  const inconsistent = refusalWithoutThrow(() => forwardFrame(broken, text));
  assert.equal(inconsistent.code, "CHAIN-INCONSISTENT");
  assert.equal(inconsistent.forwarded, false);
  assert.equal(Object.hasOwn(broken, "seen"), false);
  const blank = {};
  const arbitrary = refusalWithoutThrow(() => forwardFrame(blank, text));
  assert.equal(arbitrary.code, "BRIDGE-CHAIN-REFUSED");
  assert.equal(arbitrary.forwarded, false);
  assert.equal(Object.keys(blank).length, 0);
  assert.equal(Object.hasOwn(blank, "seen"), false);
});

test("a file drop header with an extra key is refused", () => {
  const fileHash = createHash("sha256").update(Buffer.alloc(0)).digest("hex");
  const header = canonical({ count: 0, evil: "extra", file_hash: fileHash, v: "AZN-FILE-DROP-1.0" });
  const extra = readFileDrop(Buffer.from(`${header}\n`, "utf8"));
  assert.equal(extra.ok, false);
  assert.equal(extra.code, "FILE-DROP-HEADER");
  assert.equal(extra.decryption_complete, false);
  const exact = canonical({ count: 0, file_hash: fileHash, v: "AZN-FILE-DROP-1.0" });
  const kept = readFileDrop(Buffer.from(`${exact}\n`, "utf8"));
  assert.equal(kept.ok, true, kept.reason);
  assert.equal(kept.frames.length, 0);
});

test("bearer allowlists stay frozen", () => {
  assert.equal(Object.isFrozen(BEARERS), true);
  assert.equal(Object.isFrozen(LEGACY_BEARERS), true);
  assert.throws(() => {
    BEARERS.push("plc");
  }, TypeError);
  assert.throws(() => {
    LEGACY_BEARERS.push("plc");
  }, TypeError);
  assert.equal(BEARERS.includes("plc"), false);
  assert.equal(LEGACY_BEARERS.includes("plc"), false);
  assert.equal(BEARERS.includes("usb"), true);
  assert.equal(LEGACY_BEARERS.includes("lan"), true);
});
