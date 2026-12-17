import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  acceptFrame,
  parseStrictJson,
  b64urlEncode,
  canonical,
  canonicalBytes,
  emptyChain,
  GENESIS,
  handleFromPublicKey,
  sha256Hex,
  signBytes,
  verifyFrame,
  WIRE,
} from "../lib/spine.mjs";
import { pair, withSig } from "./helpers.mjs";

const vector = parseStrictJson(readFileSync(new URL("../plane-p-frame.vector.json", import.meta.url), "utf8"));
const ALLOW = { scope: "low_risk_write", confirm: true };

function generated() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = Buffer.from(publicKey.export({ format: "der", type: "spki" })).subarray(12);
  const derived = handleFromPublicKey(raw);
  assert.equal(derived.ok, true);
  return { privateKey, publicKey: b64urlEncode(raw), handle: derived.handle };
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

test("the ack vector matches the test seed and is accepted for that packet", () => {
  const ackVector = parseStrictJson(readFileSync(new URL("../plane-p-ack.vector.json", import.meta.url), "utf8"));
  const { a, b } = pair();
  const payload = Buffer.from(ackVector.payload_utf8, "utf8");
  const body = { ...ackVector.ack };
  delete body.sig;
  assert.deepEqual(Object.keys(body).sort(), ackVector.field_order);
  assert.equal(canonical(body), ackVector.canonical_utf8);
  assert.equal(sha256Hex(canonicalBytes(body)), ackVector.canonical_sha256);
  assert.equal(signBytes(b.privateKey, canonicalBytes(body)), ackVector.sig);
  const opened = acceptFrame(emptyChain(), packet(a, b, 1, GENESIS, payload), {
    ...ALLOW,
    payload,
    expected_tip: GENESIS,
  });
  assert.equal(opened.frame_hash, ackVector.packet_frame_hash);
  const chain = emptyChain();
  acceptFrame(chain, packet(a, b, 1, GENESIS, payload), { ...ALLOW, payload, expected_tip: GENESIS });
  const stored = acceptFrame(chain, ackVector.ack, { ...ALLOW, payload, expected_tip: GENESIS });
  assert.equal(stored.ok, true, stored.reason);
  assert.equal(stored.decryption_complete, false);
  const py = spawnSync(
    "python3",
    [
      "-c",
      [
        "import hashlib, json, sys",
        "sys.path.insert(0, '.')",
        "from aznet.names.codec import canonicalize",
        "msg = json.loads(sys.stdin.read())",
        "body = dict(msg['ack'])",
        "body.pop('sig', None)",
        "canon = canonicalize(body)",
        "print(canon)",
        "print(hashlib.sha256(canon.encode()).hexdigest())",
      ].join("\n"),
    ],
    {
      input: JSON.stringify({ ack: ackVector.ack }),
      encoding: "utf8",
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    },
  );
  assert.equal(py.status, 0, py.stderr);
  const [pyCanon, pyHash] = py.stdout.trim().split("\n");
  assert.equal(pyCanon, ackVector.canonical_utf8);
  assert.equal(pyHash, ackVector.canonical_sha256);
});

test("pinned field order and bytes match a signature from the test seed", () => {
  const { a, b } = pair();
  assert.equal(a.handle, vector.handle_a);
  assert.equal(b.handle, vector.handle_b);
  const body = { ...vector.frame };
  delete body.sig;
  assert.deepEqual(Object.keys(body).sort(), vector.field_order);
  assert.equal(canonical(body), vector.canonical_utf8);
  assert.equal(sha256Hex(canonicalBytes(body)), vector.canonical_sha256);
  assert.equal(signBytes(a.privateKey, canonicalBytes(body)), vector.sig);
  const checked = verifyFrame(vector.frame, { payload: Buffer.from(vector.payload_utf8, "utf8") });
  assert.equal(checked.ok, true, checked.reason);
  assert.equal(checked.decryption_complete, false);
});

test("a generated key accepts one frame and refuses the five bad cases", () => {
  const src = generated();
  const dst = generated();
  const payload = Buffer.from("generated-packet", "utf8");
  const frame = packet(src, dst, 1, GENESIS, payload);
  const chain = emptyChain();
  const ok = acceptFrame(chain, frame, { ...ALLOW, payload, expected_tip: GENESIS });
  assert.equal(ok.ok, true, ok.reason);
  assert.equal(ok.decryption_complete, false);

  const tampered = verifyFrame(frame, { payload: Buffer.from("other-bytes", "utf8") });
  assert.equal(tampered.reason, "payload does not match payload_hash");

  const badSig = { ...frame, sig: `${frame.sig.slice(0, -1)}${frame.sig.endsWith("A") ? "B" : "A"}` };
  assert.equal(verifyFrame(badSig, { payload }).reason, "signature does not verify");

  const mismatch = { ...frame, public_key: dst.publicKey };
  assert.equal(verifyFrame(mismatch, { payload }).reason, "handle does not match the public key");

  const replay = acceptFrame(chain, frame, { ...ALLOW, payload, expected_tip: ok.frame_hash });
  assert.equal(replay.reason, "sequence replay");

  const broken = packet(src, dst, 2, "11".repeat(32), payload);
  assert.equal(
    acceptFrame(chain, broken, { ...ALLOW, payload, expected_tip: ok.frame_hash }).reason,
    "prev_hash does not match the previous frame",
  );
});

test("the first frame must use the genesis prev, uppercase hex is refused, and src cannot equal dst", () => {
  const src = generated();
  const payload = Buffer.from("edge", "utf8");
  const badPrev = packet(src, generated(), 1, "11".repeat(32), payload);
  assert.equal(
    acceptFrame(emptyChain(), badPrev, { ...ALLOW, payload, expected_tip: GENESIS }).reason,
    "prev_hash does not match the previous frame",
  );
  const upper = packet(src, generated(), 1, GENESIS, payload);
  upper.payload_hash = "ab".repeat(32).toUpperCase();
  assert.equal(verifyFrame(upper, { payload }).reason, "hash must be 64 lowercase hex");
  const same = withSig(src.privateKey, {
    v: WIRE,
    kind: "packet",
    src_handle: src.handle,
    dst_handle: src.handle,
    seq: 1,
    prev_hash: GENESIS,
    payload_hash: createHash("sha256").update(payload).digest("hex"),
    public_key: src.publicKey,
  });
  assert.equal(verifyFrame(same, { payload }).reason, "source and destination are the same handle");
  const zero = packet(src, generated(), 0, GENESIS, payload);
  assert.equal(verifyFrame(zero, { payload }).reason, "sequence must start at 1");
  const huge = packet(src, generated(), 2 ** 53, GENESIS, payload);
  assert.equal(verifyFrame(huge, { payload }).reason, "unsafe integer");
});

function ack(signer, to, seq, prev, payloadHash, packetId, ackLevel) {
  return withSig(signer.privateKey, {
    v: WIRE,
    kind: "ack",
    src_handle: signer.handle,
    dst_handle: to.handle,
    seq,
    prev_hash: prev,
    payload_hash: payloadHash,
    packet_id: packetId,
    ack_level: ackLevel,
    public_key: signer.publicKey,
  });
}

test("acks bind to the destination signer and an accepted packet", () => {
  const src = generated();
  const dst = generated();
  const other = generated();
  const payload = Buffer.from("ack-packet", "utf8");
  const payloadHash = createHash("sha256").update(payload).digest("hex");
  const chain = emptyChain();
  const opened = acceptFrame(chain, packet(src, dst, 1, GENESIS, payload), {
    ...ALLOW,
    payload,
    expected_tip: GENESIS,
  });
  assert.equal(opened.ok, true, opened.reason);
  const packetId = opened.frame_hash;
  assert.equal(chain.records.packets[packetId].dst_handle, dst.handle);
  assert.equal(chain.tips.packets[src.handle].hash, packetId);
  assert.equal(Object.hasOwn(chain.records.packets[packetId], "tip"), false);

  const unknown = ack(dst, src, 1, GENESIS, payloadHash, "ab".repeat(32), "received");
  assert.equal(
    acceptFrame(chain, unknown, { ...ALLOW, payload, expected_tip: GENESIS }).reason,
    "packet is not in the chain",
  );

  const stranger = ack(other, src, 1, GENESIS, payloadHash, packetId, "received");
  assert.equal(
    acceptFrame(chain, stranger, { ...ALLOW, payload, expected_tip: GENESIS }).reason,
    "ack signer is not the destination",
  );
  assert.equal(Object.keys(chain.records.acks).length, 0);

  const skipped = ack(dst, src, 1, GENESIS, payloadHash, packetId, "stored");
  assert.equal(
    acceptFrame(chain, skipped, { ...ALLOW, payload, expected_tip: GENESIS }).reason,
    "ack level out of order",
  );

  let prev = GENESIS;
  let tip = GENESIS;
  for (const [index, ackLevel] of ["received", "verified", "stored"].entries()) {
    const frame = ack(dst, src, index + 1, prev, payloadHash, packetId, ackLevel);
    const result = acceptFrame(chain, frame, { ...ALLOW, payload, expected_tip: tip });
    assert.equal(result.ok, true, result.reason);
    prev = result.frame_hash;
    tip = result.frame_hash;
  }
  const key = `${packetId}\n${dst.handle}`;
  assert.deepEqual(chain.records.acks[key].levels, ["received", "verified", "stored"]);
  assert.equal(chain.tips.acks[key].hash, tip);
  assert.equal(Object.keys(chain.tips.acks).length, 1);

  const fresh = emptyChain();
  const again = acceptFrame(fresh, packet(src, dst, 1, GENESIS, payload), {
    ...ALLOW,
    payload,
    expected_tip: GENESIS,
  });
  const first = acceptFrame(fresh, ack(dst, src, 1, GENESIS, payloadHash, again.frame_hash, "received"), {
    ...ALLOW,
    payload,
    expected_tip: GENESIS,
  });
  assert.equal(first.ok, true, first.reason);
  const jump = ack(dst, src, 2, GENESIS, payloadHash, again.frame_hash, "stored");
  assert.equal(
    acceptFrame(fresh, jump, { ...ALLOW, payload, expected_tip: first.frame_hash }).reason,
    "ack level out of order",
  );
});

test("expected_tip is required and a mismatch does not store", () => {
  const src = generated();
  const dst = generated();
  const payload = Buffer.from("tip-packet", "utf8");
  const frame = packet(src, dst, 1, GENESIS, payload);
  const chain = emptyChain();
  assert.equal(acceptFrame(chain, frame, { ...ALLOW, payload }).reason, "expected_tip is required");
  assert.equal(Object.keys(chain.records.packets).length, 0);
  assert.equal(
    acceptFrame(chain, frame, { ...ALLOW, payload, expected_tip: "11".repeat(32) }).reason,
    "expected_tip does not match",
  );
  assert.equal(Object.keys(chain.records.packets).length, 0);
  assert.equal(chain.tips.packets[src.handle], undefined);
});

test("an ack must name the packet source and the packet payload hash", () => {
  const src = generated();
  const dst = generated();
  const other = generated();
  const payload = Buffer.from("bind-packet", "utf8");
  const payloadHash = createHash("sha256").update(payload).digest("hex");
  const chain = emptyChain();
  const opened = acceptFrame(chain, packet(src, dst, 1, GENESIS, payload), {
    ...ALLOW,
    payload,
    expected_tip: GENESIS,
  });
  const wrongDest = ack(dst, other, 1, GENESIS, payloadHash, opened.frame_hash, "received");
  assert.equal(
    acceptFrame(chain, wrongDest, { ...ALLOW, payload, expected_tip: GENESIS }).reason,
    "ack destination is not the packet source",
  );
  const wrongPayload = ack(dst, src, 1, GENESIS, "cd".repeat(32), opened.frame_hash, "received");
  assert.equal(
    acceptFrame(chain, wrongPayload, { ...ALLOW, expected_tip: GENESIS }).reason,
    "payload does not match payload_hash",
  );
  assert.equal(Object.keys(chain.records.acks).length, 0);
});
