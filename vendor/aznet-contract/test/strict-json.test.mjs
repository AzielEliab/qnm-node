import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import {
  canonical,
  canonicalBytes,
  emptyChain,
  keyFromSeed,
  parseStrictJson,
  sha256Hex,
  signBytes,
  verifyBytes,
  verifyFrame,
  verifyFrameBytes,
  acceptFrame,
  acceptFrameBytes,
  GENESIS,
  WIRE,
  StrictJsonError,
} from "../lib/spine.mjs";
import { pair, withSig } from "./helpers.mjs";

function pythonAgrees(body, publicKey, sig) {
  const run = spawnSync(
    "python3",
    [
      "-c",
      [
        "import json, sys",
        "sys.path.insert(0, '.')",
        "from aznet.names.codec import canonicalize, b64url_decode",
        "from aznet.names.ed25519 import verify",
        "msg = json.loads(sys.stdin.read())",
        "canon = canonicalize(msg['body'])",
        "ok = verify(b64url_decode(msg['public_key']), canon.encode(), b64url_decode(msg['sig']))",
        "print(canon)",
        "print('true' if ok else 'false')",
      ].join("\n"),
    ],
    {
      input: JSON.stringify({ body, public_key: publicKey, sig }),
      encoding: "utf8",
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    },
  );
  assert.equal(run.status, 0, run.stderr);
  const [bytes, verdict] = run.stdout.trim().split("\n");
  return { bytes, ok: verdict === "true" };
}

test("duplicate json keys are rejected for a frame and for a pin file", () => {
  assert.throws(
    () => parseStrictJson('{"v":"AZN-SPINE-FRAME-1.0","v":"OTHER"}'),
    (err) => err.code === "DUPLICATE_JSON_KEY",
  );
  const nfc = '{"caf\u00e9":1,"cafe\u0301":2}';
  assert.throws(
    () => parseStrictJson(nfc),
    (err) => err instanceof StrictJsonError && err.code === "DUPLICATE_JSON_KEY",
  );
  assert.equal(pythonStrict(nfc).detail, "DUPLICATE_JSON_KEY");
  const compat = '{"\uFB01":1,"fi":2}';
  assert.throws(
    () => parseStrictJson(compat),
    (err) => err instanceof StrictJsonError && err.code === "DUPLICATE_JSON_KEY",
  );
  assert.equal(pythonStrict(compat).detail, "DUPLICATE_JSON_KEY");
});

test("an own __proto__ key is covered or rejected, and Python agrees", () => {
  const { a, b } = pair();
  const payload = Buffer.from("proto-packet", "utf8");
  const payloadHash = sha256Hex(payload);
  const plain = withSig(a.privateKey, {
    v: WIRE,
    kind: "packet",
    src_handle: a.handle,
    dst_handle: b.handle,
    seq: 1,
    prev_hash: GENESIS,
    payload_hash: payloadHash,
    public_key: a.publicKey,
  });
  const stripped = { ...plain };
  delete stripped.sig;
  const withProto = parseStrictJson(`{"__proto__":{"x":1},${canonical(stripped).slice(1)}`);
  assert.equal(Object.keys(withProto).includes("__proto__"), true);
  const covered = canonical(withProto);
  const nodeBytes = canonicalBytes(withProto).toString("utf8");
  assert.equal(nodeBytes, covered);
  const coveredSig = signBytes(a.privateKey, Buffer.from(covered, "utf8"));
  assert.equal(verifyBytes(a.raw, Buffer.from(covered, "utf8"), coveredSig), true);
  const pyCovered = pythonAgrees(withProto, a.publicKey, coveredSig);
  assert.equal(pyCovered.bytes, covered);
  assert.equal(pyCovered.ok, true);

  const omitted = pythonAgrees(withProto, a.publicKey, plain.sig);
  assert.equal(omitted.ok, false);
  assert.equal(verifyBytes(a.raw, Buffer.from(covered, "utf8"), plain.sig), false);

  const smuggled = `{"__proto__":{"x":1},${canonical(stripped).slice(1, -1)},"sig":${JSON.stringify(plain.sig)}}`;
  const clean = verifyFrameBytes(canonical(plain), { payload });
  assert.equal(clean.ok, true, clean.reason);
  const refused = verifyFrameBytes(smuggled, { payload });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, "frame fields refused");
  const chain = emptyChain();
  const stored = acceptFrame(chain, parseStrictJson(smuggled), {
    scope: "low_risk_write",
    confirm: true,
    payload,
    expected_tip: GENESIS,
  });
  assert.equal(stored.ok, false);
  assert.equal(stored.reason, "frame fields refused");
  assert.equal(Object.keys(chain.records.packets).length, 0);
  const protoBefore = Object.getPrototypeOf({});
  assert.equal(Object.getPrototypeOf(withProto), null);
  assert.equal(Object.getPrototypeOf({}), protoBefore);
  assert.equal({}.admin, undefined);
});

test("unsafe integers and deep nesting throw StrictJsonError", () => {
  assert.throws(
    () => parseStrictJson('{"seq":9007199254740993}'),
    (err) => err instanceof StrictJsonError && err.code === "UNSAFE_INTEGER",
  );
  let deep = "0";
  for (let i = 0; i < 40; i += 1) deep = `{"n":${deep}}`;
  assert.throws(
    () => parseStrictJson(deep),
    (err) => err instanceof StrictJsonError && err.code === "JSON_DEPTH" && !(err instanceof RangeError),
  );
});

test("accessors, symbols, and non-enumerable keys are refused, and a proxy is snapshotted", () => {
  const { a, b } = pair();
  const payload = Buffer.from("snap-packet", "utf8");
  const payloadHash = sha256Hex(payload);
  const base = {
    v: WIRE,
    kind: "packet",
    src_handle: a.handle,
    dst_handle: b.handle,
    seq: 1,
    prev_hash: GENESIS,
    payload_hash: payloadHash,
    public_key: a.publicKey,
  };
  const body = withSig(a.privateKey, base);
  const accessor = Object.defineProperty({ ...body }, "dst_handle", {
    enumerable: true,
    configurable: true,
    get() {
      return "#NOTADESTINATION";
    },
  });
  assert.equal(acceptFrame(emptyChain(), accessor, {
    scope: "low_risk_write",
    confirm: true,
    payload,
    expected_tip: GENESIS,
  }).reason, "accessor refused");
  const hidden = { ...body };
  Object.defineProperty(hidden, "extra", { enumerable: false, value: 1 });
  assert.equal(verifyFrameBytes(JSON.stringify(body), { payload }).ok, true);
  assert.equal(acceptFrame(emptyChain(), hidden, {
    scope: "low_risk_write",
    confirm: true,
    payload,
    expected_tip: GENESIS,
  }).reason, "non-enumerable key refused");
  const marked = { ...body };
  marked[Symbol.for("extra")] = 1;
  assert.equal(acceptFrame(emptyChain(), marked, {
    scope: "low_risk_write",
    confirm: true,
    payload,
    expected_tip: GENESIS,
  }).reason, "symbol key refused");
  const target = { ...body };
  const proxy = new Proxy(target, { get: (obj, key, recv) => Reflect.get(obj, key, recv) });
  assert.equal(acceptFrame(emptyChain(), proxy, {
    scope: "low_risk_write",
    confirm: true,
    payload,
    expected_tip: GENESIS,
  }).reason, "proxy refused");
});

function packetBody(src, dst, payload) {
  return withSig(src.privateKey, {
    v: WIRE,
    kind: "packet",
    src_handle: src.handle,
    dst_handle: dst.handle,
    seq: 1,
    prev_hash: GENESIS,
    payload_hash: sha256Hex(payload),
    public_key: src.publicKey,
  });
}

function allow(payload) {
  return {
    scope: "low_risk_write",
    confirm: true,
    payload,
    expected_tip: GENESIS,
  };
}

function pythonStrict(text) {
  const run = spawnSync(
    "python3",
    [
      "-c",
      [
        "import json, sys",
        "sys.path.insert(0, 'contract')",
        "from strict_json import parse_strict, StrictJsonError",
        "raw = sys.stdin.read()",
        "try:",
        "    value = parse_strict(raw)",
        "    print('ok')",
        "    print(json.dumps(value, separators=(',', ':')))",
        "except StrictJsonError as err:",
        "    print('no')",
        "    print(err.code)",
      ].join("\n"),
    ],
    {
      input: text,
      encoding: "utf8",
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    },
  );
  assert.equal(run.status, 0, run.stderr);
  const [status, detail] = run.stdout.trim().split("\n");
  return { ok: status === "ok", detail };
}

function pythonCanonicalizes(text) {
  const run = spawnSync(
    "python3",
    [
      "-c",
      [
        "import json, sys",
        "sys.path.insert(0, '.')",
        "from aznet.names.codec import canonicalize",
        "try:",
        "    print(canonicalize(json.loads(sys.stdin.read())))",
        "except TypeError:",
        "    print('rejected')",
      ].join("\n"),
    ],
    {
      input: text,
      encoding: "utf8",
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    },
  );
  assert.equal(run.status, 0, run.stderr);
  return run.stdout.trim();
}

test("non-canonical number tokens are refused by Node and Python", () => {
  const vectors = [
    { text: '{"seq":1}', ok: true },
    { text: '{"seq":1.0}', code: "NONCANONICAL_NUMBER" },
    { text: '{"seq":1e0}', code: "NONCANONICAL_NUMBER" },
    { text: '{"seq":1E0}', code: "NONCANONICAL_NUMBER" },
    { text: '{"seq":10e-1}', code: "NONCANONICAL_NUMBER" },
    { text: '{"seq":-0}', code: "NONCANONICAL_NUMBER" },
    { text: '{"seq":9007199254740993}', code: "UNSAFE_INTEGER" },
    { text: '{"note":"1.0"}', ok: true },
  ];
  for (const vector of vectors) {
    if (vector.ok) {
      assert.equal(parseStrictJson(vector.text).seq ?? parseStrictJson(vector.text).note, vector.text.includes("note") ? "1.0" : 1);
      assert.equal(pythonStrict(vector.text).ok, true, vector.text);
      assert.notEqual(pythonCanonicalizes(vector.text), "rejected");
      continue;
    }
    assert.throws(
      () => parseStrictJson(vector.text),
      (err) => err instanceof StrictJsonError && err.code === vector.code,
      vector.text,
    );
    const py = pythonStrict(vector.text);
    assert.equal(py.ok, false, vector.text);
    assert.equal(py.detail, vector.code, vector.text);
  }
  for (const token of ["1.0", "1e0", "10e-1"]) {
    assert.equal(pythonCanonicalizes(`{"seq":${token}}`), "rejected");
  }
  const { a, b } = pair();
  const payload = Buffer.from("number-packet", "utf8");
  const plain = packetBody(a, b, payload);
  const good = verifyFrameBytes(canonical(plain), { payload });
  assert.equal(good.ok, true, good.reason);
  for (const token of ["1.0", "1e0", "10e-1"]) {
    const text = canonical(plain).replace('"seq":1', `"seq":${token}`);
    const refused = verifyFrameBytes(text, { payload });
    assert.equal(refused.ok, false, token);
    assert.equal(refused.reason, "non-canonical number");
    assert.equal(refused.frame_hash, undefined);
    assert.equal(pythonStrict(text).detail, "NONCANONICAL_NUMBER");
    const chain = emptyChain();
    const stored = acceptFrameBytes(chain, text, allow(payload));
    assert.equal(stored.reason, "non-canonical number");
    assert.equal(stored.code, "NONCANONICAL_NUMBER");
    assert.equal(Object.keys(chain.records.packets).length, 0);
  }
});

test("duplicate keys are refused on the bytes path", () => {
  const { a, b } = pair();
  const payload = Buffer.from("dup-packet", "utf8");
  const plain = packetBody(a, b, payload);
  const text = canonical(plain);
  const dup = text.replace('"seq":1,', '"seq":1,"seq":1,');
  assert.notEqual(dup, text);
  assert.equal(verifyFrameBytes(dup, { payload }).reason, "duplicate json key");
  const chain = emptyChain();
  const storedDup = acceptFrameBytes(chain, dup, allow(payload));
  assert.equal(storedDup.reason, "duplicate json key");
  assert.equal(storedDup.code, "DUPLICATE_JSON_KEY");
  assert.equal(Object.keys(chain.records.packets).length, 0);
  const collapsed = JSON.parse(dup);
  assert.equal(collapsed.seq, 1);
  const viaParse = acceptFrame(chain, collapsed, allow(payload));
  assert.equal(viaParse.ok, true, viaParse.reason);
  assert.equal(chain.records.packets[viaParse.frame_hash].dst_handle, b.handle);
});

test("the stored record is taken from the snapshot", () => {
  const { a, b } = pair();
  const payload = Buffer.from("store-packet", "utf8");
  const body = packetBody(a, b, payload);
  const proxy = new Proxy(body, {
    get(obj, key, recv) {
      if (key === "dst_handle") return "#ZZZZZZZZZZZ";
      return Reflect.get(obj, key, recv);
    },
  });
  assert.equal(acceptFrame(emptyChain(), proxy, allow(payload)).reason, "proxy refused");
  const plain = { ...body };
  const chain = emptyChain();
  const stored = acceptFrame(chain, plain, allow(payload));
  assert.equal(stored.ok, true, stored.reason);
  plain.dst_handle = "#ZZZZZZZZZZZ";
  assert.equal(chain.records.packets[stored.frame_hash].dst_handle, b.handle);
});

test("toJSON does not replace the snapshotted frame", () => {
  const { a, b } = pair();
  const c = keyFromSeed(Buffer.alloc(32, 3));
  const payload = Buffer.from("tojson-packet", "utf8");
  const body = packetBody(a, b, payload);
  const other = packetBody(a, c, payload);
  let ownCalls = 0;
  const own = {
    ...body,
    toJSON() {
      ownCalls += 1;
      return other;
    },
  };
  assert.equal(acceptFrame(emptyChain(), own, allow(payload)).reason, "toJSON refused");
  assert.equal(ownCalls, 0);
  let inheritedCalls = 0;
  const inherited = Object.assign(Object.create({
    toJSON() {
      inheritedCalls += 1;
      return other;
    },
  }), body);
  const chain = emptyChain();
  const stored = acceptFrame(chain, inherited, allow(payload));
  assert.equal(stored.ok, true, stored.reason);
  assert.equal(inheritedCalls, 0);
  assert.equal(chain.records.packets[stored.frame_hash].dst_handle, b.handle);
  assert.notEqual(b.handle, c.handle);
  let nestedCalls = 0;
  const nested = {
    ...body,
    dst_handle: {
      toJSON() {
        nestedCalls += 1;
        return b.handle;
      },
    },
  };
  assert.equal(acceptFrame(emptyChain(), nested, allow(payload)).reason, "toJSON refused");
  assert.equal(nestedCalls, 0);
  let seqCalls = 0;
  const seqObject = {
    ...body,
    seq: {
      toJSON() {
        seqCalls += 1;
        return 1;
      },
    },
  };
  assert.equal(acceptFrame(emptyChain(), seqObject, allow(payload)).reason, "toJSON refused");
  assert.equal(seqCalls, 0);
  const boxedChain = emptyChain();
  const boxed = { ...body, seq: new Number(1) };
  const unwrapped = acceptFrame(boxedChain, boxed, allow(payload));
  assert.equal(unwrapped.ok, false);
  assert.equal(unwrapped.reason, "frame json refused");
  assert.equal(Object.keys(boxedChain.records.packets).length, 0);
  const hidden = { ...body };
  Object.defineProperty(hidden, "extra", { enumerable: true, writable: true, configurable: true, value: undefined });
  assert.equal(acceptFrame(emptyChain(), hidden, allow(payload)).reason, "frame json refused");
});

test("trailing json, control characters, digit caps, and the depth boundary are refused", () => {
  assert.throws(
    () => parseStrictJson('{"a":1} true'),
    (err) => err instanceof StrictJsonError && err.code === "MALFORMED_JSON",
  );
  assert.equal(pythonStrict('{"a":1} true').detail, "MALFORMED_JSON");
  assert.throws(
    () => parseStrictJson('{"a":"\u0001"}'),
    (err) => err instanceof StrictJsonError && err.code === "MALFORMED_JSON",
  );
  assert.throws(
    () => parseStrictJson(`{"a":"${String.fromCharCode(1)}"}`),
    (err) => err instanceof StrictJsonError && err.code === "MALFORMED_JSON",
  );
  const pyControl = spawnSync(
    "python3",
    [
      "-c",
      [
        "import sys",
        "sys.path.insert(0, 'contract')",
        "from strict_json import parse_strict, StrictJsonError",
        "text = '{\"a\":\"' + chr(1) + '\"}'",
        "try:",
        "    parse_strict(text)",
        "    print('ok')",
        "except StrictJsonError as err:",
        "    print(err.code)",
      ].join("\n"),
    ],
    { encoding: "utf8", env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" } },
  );
  assert.equal(pyControl.status, 0, pyControl.stderr);
  assert.equal(pyControl.stdout.trim(), "MALFORMED_JSON");
  const over = `{"n":${"1" + "0".repeat(4300)}}`;
  assert.throws(
    () => parseStrictJson(over),
    (err) => err instanceof StrictJsonError && err.code === "UNSAFE_INTEGER",
  );
  assert.equal(pythonStrict(over).detail, "UNSAFE_INTEGER");
  const cap = `{"n":${"1" + "0".repeat(4299)}}`;
  assert.throws(
    () => parseStrictJson(cap),
    (err) => err instanceof StrictJsonError && err.code === "UNSAFE_INTEGER",
  );
  assert.equal(pythonStrict(cap).detail, "UNSAFE_INTEGER");
  const nest = (levels) => {
    let text = "0";
    for (let i = 0; i < levels; i += 1) text = `{"n":${text}}`;
    return text;
  };
  assert.equal(typeof parseStrictJson(nest(32)), "object");
  assert.throws(
    () => parseStrictJson(nest(33)),
    (err) => err instanceof StrictJsonError && err.code === "JSON_DEPTH",
  );
  assert.equal(pythonStrict(nest(32)).ok, true);
  assert.equal(pythonStrict(nest(33)).detail, "JSON_DEPTH");
  assert.equal(pythonStrict('{"a":"\\u12"}').detail, "MALFORMED_JSON");
  assert.equal(pythonStrict('{"a":"\\uD800"}').ok, true);
  const split = '{"\\uD800\\u0041":1}';
  const splitKey = Object.keys(parseStrictJson(split))[0];
  assert.equal(splitKey.charCodeAt(0), 0xd800);
  assert.equal(splitKey.charCodeAt(1), 0x41);
  assert.equal(pythonStrict(split).ok, true);
  const low = String.fromCharCode(0xdc00);
  const paired = `{"\\uD800${low}":1,"\u{10000}":2}`;
  assert.throws(
    () => parseStrictJson(paired),
    (err) => err instanceof StrictJsonError && err.code === "DUPLICATE_JSON_KEY",
  );
  const pyPair = spawnSync(
    "python3",
    [
      "-c",
      [
        "import sys",
        "sys.path.insert(0, 'contract')",
        "from strict_json import parse_strict, StrictJsonError",
        "text = '{\"\\\\uD800' + chr(0xDC00) + '\":1,\"' + chr(0x10000) + '\":2}'",
        "try:",
        "    parse_strict(text)",
        "    print('ok')",
        "except StrictJsonError as err:",
        "    print(err.code)",
      ].join("\n"),
    ],
    { encoding: "utf8", env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" } },
  );
  assert.equal(pyPair.status, 0, pyPair.stderr);
  assert.equal(pyPair.stdout.trim(), "DUPLICATE_JSON_KEY");
});

test("the snapshot depth cap, a revoked proxy, and a polluted toJSON stay refusals", () => {
  const { a, b } = pair();
  const payload = Buffer.from("depth-packet", "utf8");
  const body = packetBody(a, b, payload);
  const nest = (levels) => {
    let node = 0;
    for (let i = 0; i < levels; i += 1) node = { n: node };
    return node;
  };
  assert.equal(verifyFrame({ ...body, dst_handle: nest(33) }, { payload }).reason, "frame json refused");
  assert.notEqual(verifyFrame({ ...body, dst_handle: nest(32) }, { payload }).reason, "frame json refused");
  const { proxy, revoke } = Proxy.revocable(body, {});
  revoke();
  assert.equal(verifyFrame(proxy, { payload }).reason, "proxy refused");
  assert.equal(acceptFrame(emptyChain(), proxy, allow(payload)).reason, "proxy refused");
  const malformed = { records: { packets: {}, acks: {}, receipts: {} }, tips: null };
  const atomic = acceptFrameBytes(malformed, canonical(body), allow(payload));
  assert.equal(atomic.code, "CHAIN-INCONSISTENT");
  assert.equal(Object.keys(malformed.records.packets).length, 0);
  assert.equal(malformed.tips, null);
  const chain = emptyChain();
  Object.prototype.toJSON = () => ({ same: true });
  try {
    const stored = acceptFrame(chain, body, allow(payload));
    assert.equal(stored.ok, true, stored.reason);
    assert.equal(chain.records.packets[stored.frame_hash].dst_handle, b.handle);
  } finally {
    delete Object.prototype.toJSON;
  }
});

test("a held chain ref stays the same object after a parse refusal and a mid-accept failure", () => {
  const { a, b } = pair();
  const payload = Buffer.from("held-packet", "utf8");
  const body = packetBody(a, b, payload);
  const chain = emptyChain();
  const heldPackets = chain.records.packets;
  const heldTips = chain.tips.packets;
  const parsed = acceptFrameBytes(chain, "{", allow(payload));
  assert.equal(parsed.code, "MALFORMED_JSON");
  assert.equal(chain.records.packets, heldPackets);
  assert.equal(chain.tips.packets, heldTips);
  assert.equal(Object.keys(heldPackets).length, 0);
  const saved = acceptFrame(chain, body, allow(payload));
  assert.equal(saved.ok, true, saved.reason);
  assert.equal(chain.records.packets, heldPackets);
  assert.equal(chain.tips.packets, heldTips);
  assert.equal(Object.keys(heldPackets).length, 1);
  assert.equal(Object.keys(heldTips).length, 1);

  const again = emptyChain();
  const heldAgain = again.records.packets;
  Object.freeze(again.tips.packets);
  const mid = acceptFrame(again, body, allow(payload));
  assert.equal(mid.code, "INTERNAL");
  assert.equal(again.records.packets, heldAgain);
  assert.equal(Object.keys(heldAgain).length, 0);
  again.tips.packets = {};
  const after = acceptFrame(again, body, allow(payload));
  assert.equal(after.ok, true, after.reason);
  assert.equal(again.records.packets, heldAgain);
  assert.equal(Object.keys(heldAgain).length, 1);
});

test("plainCopy refuses a symbol and does not call toJSON", () => {
  const { a, b } = pair();
  const payload = Buffer.from("copy-packet", "utf8");
  const body = packetBody(a, b, payload);
  const marked = emptyChain();
  marked[Symbol.for("extra")] = 1;
  assert.equal(acceptFrame(marked, body, allow(payload)).code, "INTERNAL");
  let calls = 0;
  const hooked = emptyChain();
  hooked.toJSON = () => {
    calls += 1;
    return {};
  };
  const refused = acceptFrame(hooked, body, allow(payload));
  assert.equal(refused.ok, false);
  assert.equal(calls, 0);
});

test("a revoked proxy chain container is a refusal and does not throw", () => {
  const { a, b } = pair();
  const payload = Buffer.from("revoked-chain", "utf8");
  const body = packetBody(a, b, payload);
  const text = canonical(body);
  const revoked = () => {
    const made = Proxy.revocable({}, {});
    made.revoke();
    return made.proxy;
  };
  const places = ["chain", "records", "tips", "packets", "acks", "receipts"];
  for (const place of places) {
    const dead = revoked();
    const chain = place === "chain" ? dead : emptyChain();
    if (place === "records") chain.records = dead;
    if (place === "tips") chain.tips = dead;
    if (place === "packets") chain.records.packets = dead;
    if (place === "acks") chain.records.acks = dead;
    if (place === "receipts") chain.records.receipts = dead;
    const fromObject = acceptFrame(chain, body, allow(payload));
    const fromBytes = acceptFrameBytes(chain, text, allow(payload));
    assert.equal(fromObject.ok, false, place);
    assert.equal(fromBytes.ok, false, place);
    assert.equal(fromObject.code, "CHAIN-INCONSISTENT", place);
    assert.equal(fromBytes.code, "CHAIN-INCONSISTENT", place);
  }
});

test("a frozen chain is refused and stays refused", () => {
  const { a, b } = pair();
  const payload = Buffer.from("frozen-packet", "utf8");
  const body = packetBody(a, b, payload);
  const chain = emptyChain();
  Object.freeze(chain);
  Object.freeze(chain.records.packets);
  const first = acceptFrame(chain, body, allow(payload));
  assert.equal(first.code, "CHAIN-INCONSISTENT");
  assert.equal(Object.keys(chain.records.packets).length, 0);
  const later = acceptFrame(chain, { ...body, kind: "ack" }, allow(payload));
  assert.equal(later.code, "CHAIN-INCONSISTENT");
});

test("python refuses a duplicate key and a document past the depth cap", () => {
  assert.equal(pythonStrict('{"a":1,"a":2}').detail, "DUPLICATE_JSON_KEY");
  let deep = "0";
  for (let i = 0; i < 40; i += 1) deep = `{"n":${deep}}`;
  assert.equal(pythonStrict(deep).detail, "JSON_DEPTH");
  let shallow = "0";
  for (let i = 0; i < 32; i += 1) shallow = `{"n":${shallow}}`;
  assert.equal(pythonStrict(shallow).ok, true);
});

test("a surrogate pair and the same astral key are one duplicate", () => {
  const emoji = '{"\\ud83d\\ude00":1,"\u{1F600}":2}';
  assert.throws(
    () => parseStrictJson(emoji),
    (err) => err instanceof StrictJsonError && err.code === "DUPLICATE_JSON_KEY",
  );
  assert.equal(pythonStrict(emoji).detail, "DUPLICATE_JSON_KEY");
  const astral = "\u{10000}";
  const escaped = "\\uD800\\uDC00";
  const text = `{"${escaped}":1,"${astral}":2}`;
  assert.throws(
    () => parseStrictJson(text),
    (err) => err instanceof StrictJsonError && err.code === "DUPLICATE_JSON_KEY",
  );
  const py = pythonStrict(text);
  assert.equal(py.ok, false);
  assert.equal(py.detail, "DUPLICATE_JSON_KEY");
  const once = `{"${escaped}":1}`;
  const key = Object.keys(parseStrictJson(once))[0];
  assert.equal(key.codePointAt(0), 0x10000);
  assert.equal([...key].length, 1);
  const run = spawnSync(
    "python3",
    [
      "-c",
      [
        "import sys",
        "sys.path.insert(0, 'contract')",
        "from strict_json import parse_strict",
        "value = parse_strict(sys.stdin.read())",
        "key = next(iter(value))",
        "print(len(key))",
        "print(ord(key))",
      ].join("\n"),
    ],
    {
      input: once,
      encoding: "utf8",
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    },
  );
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(run.stdout.trim().split("\n"), ["1", "65536"]);
});
