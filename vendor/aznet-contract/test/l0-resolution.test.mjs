import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { canonicalBytes, keyFromSeed, resolveL0, sha256Hex, signBytes, verifyBytes } from "../lib/spine.mjs";

const source = readFileSync(new URL("../lib/spine.mjs", import.meta.url), "utf8");

test("the resolver source does not open a network", () => {
  assert.equal(source.includes("fetch("), false);
  assert.equal(source.includes("http.request"), false);
  assert.equal(source.includes("net.connect"), false);
  assert.equal(source.includes("node:net"), false);
});

test("sidenet up uses the sidenet and does not fall back", () => {
  const up = resolveL0({ sidenetAvailable: true, query: "garden.aziel" });
  assert.equal(up.path, "aznet-sidenet");
  assert.equal(up.order, 1);
  assert.equal(up.used_fallback, false);
  assert.equal(up.answer_scope, "aznet-sidenet");
  assert.equal(Object.hasOwn(up, "resolves_to_hub"), false);
  assert.equal(up.decryption_complete, false);
  assert.equal(up.receipt, undefined);
});

test("sidenet down falls back to hub sites and carries a receipt", () => {
  const down = resolveL0({ sidenetAvailable: false, query: "garden.aziel" });
  assert.equal(down.path, "hub-sites-fraggate");
  assert.equal(down.order, 2);
  assert.equal(down.used_fallback, true);
  assert.equal(down.answer_scope, "hub-sites-fraggate");
  assert.equal(Object.hasOwn(down, "resolves_to_hub"), false);
  assert.equal(down.reason, "sidenet down or not up yet");
  assert.equal(down.receipt.kind, "l0-fallback");
  assert.equal(sha256Hex(canonicalBytes(down.receipt.four_field)), down.receipt.receipt_hash);
  assert.notEqual(down.receipt.prev_hash, down.receipt.receipt_hash);
});

test("cap-7 does not fall back, decoys are marked, and pairing is a gate", () => {
  for (const query of ["azgrid", "azgrid.az", "azbooth.aziel"]) {
    const up = resolveL0({ sidenetAvailable: true, query });
    const down = resolveL0({ sidenetAvailable: false, query });
    assert.equal(up.path, "cap7");
    assert.equal(down.path, "cap7");
    assert.equal(up.cap7_resolves_to_hub, false);
    assert.equal(down.cap7_resolves_to_hub, false);
    assert.equal(down.used_fallback, false);
    assert.equal(up.ok, true);
  }
  assert.equal(resolveL0({ sidenetAvailable: true, query: "azbooth" }).decoy, true);
  assert.equal(resolveL0({ sidenetAvailable: true, query: "azbooth" }).pairing_required, false);
  assert.equal(resolveL0({ sidenetAvailable: true, query: "azgrid" }).decoy, false);
  const closed = resolveL0({ sidenetAvailable: false, query: "azflag.aziel" });
  assert.equal(closed.ok, false);
  assert.equal(closed.decoy, true);
  assert.equal(closed.pairing_required, true);
  assert.equal(closed.reason, "pairing and azbrowser flag required");
  const open = resolveL0({ sidenetAvailable: false, query: "azflag", paired: true });
  assert.equal(open.ok, true);
  assert.equal(open.decoy, true);
  const cloak = resolveL0({ sidenetAvailable: true, query: "azcloak" });
  assert.equal(cloak.ok, false);
  assert.equal(cloak.decoy, false);
  assert.equal(cloak.pairing_required, true);
});

test("whitespace, non-ASCII, xn--, and non-strings are refused", () => {
  const hostile = [
    " garden.aziel",
    "garden.aziel\n",
    "garden.aziel\t",
    "\uFEFFgarden.aziel",
    "garden\u00A0.aziel",
    "gar\tden.aziel",
    "azcloa\u212A",
    "xn--azgrid.aziel",
  ];
  for (const query of hostile) {
    const answer = resolveL0({ sidenetAvailable: false, query });
    assert.equal(answer.ok, false, JSON.stringify(query));
    assert.equal(answer.path, undefined);
    assert.equal(answer.receipt, undefined);
  }
  assert.equal(resolveL0({ sidenetAvailable: true, query: "azcloa\u212A" }).path, undefined);
  for (const query of ["azcloa\u212A", "g\u0430rden.aziel", "\uFF47arden.aziel", "gar\u200bden.aziel", "\uFEFFgarden.aziel"]) {
    const answer = resolveL0({ sidenetAvailable: false, query });
    assert.notEqual(answer.path, "hub-sites-fraggate", JSON.stringify(query));
    assert.notEqual(answer.used_fallback, true);
    assert.notEqual(answer.cap7_resolves_to_hub, true);
    assert.equal(answer.receipt, undefined);
  }
  for (const input of [null, ["garden.aziel"], { query: ["garden.aziel"] }, { query: { toString() { throw new Error("boom"); } } }]) {
    const answer = resolveL0(input);
    assert.equal(answer.ok, false);
    assert.equal(answer.reason, "name refused");
  }
});

test("NUL, zero-width, and fullwidth names do not fall back", () => {
  for (const query of ["garden\u0000.aziel", "gar\u200bden.aziel", "\uFF47arden.aziel"]) {
    const answer = resolveL0({ sidenetAvailable: false, query });
    assert.equal(answer.ok, false, query);
    assert.equal(answer.reason, "name refused");
    assert.equal(answer.path, undefined);
    assert.equal(answer.receipt, undefined);
  }
});

test("fallback prevHash is separate from the four-field hash", () => {
  const supplied = "ab".repeat(32);
  const withPrev = resolveL0({ sidenetAvailable: false, query: "garden.aziel", prevHash: supplied });
  const plain = resolveL0({ sidenetAvailable: false, query: "garden.aziel" });
  const upper = resolveL0({ sidenetAvailable: false, query: "garden.aziel", prevHash: supplied.toUpperCase() });
  assert.equal(withPrev.label, "garden");
  assert.equal(withPrev.name, "garden.aziel");
  assert.equal(withPrev.receipt.four_field.request, "garden.aziel");
  assert.equal(withPrev.receipt.prev_hash, supplied);
  assert.equal(plain.receipt.prev_hash, "0".repeat(64));
  assert.equal(upper.receipt.prev_hash, "0".repeat(64));
  assert.notEqual(withPrev.receipt.receipt_hash, plain.receipt.receipt_hash);
  assert.notEqual(withPrev.receipt.prev_hash, withPrev.receipt.receipt_hash);
});

test("azgrid.az.aziel is refused", () => {
  const answer = resolveL0({ sidenetAvailable: true, query: "azgrid.az.aziel" });
  assert.equal(answer.ok, false);
  assert.equal(answer.reason, "name refused");
  assert.equal(answer.path, undefined);
});

test("garden.az and garden.aziel do not share a fallback receipt", () => {
  const az = resolveL0({ sidenetAvailable: false, query: "garden.az" });
  const aziel = resolveL0({ sidenetAvailable: false, query: "garden.aziel" });
  const bare = resolveL0({ sidenetAvailable: false, query: "garden" });
  assert.equal(az.label, "garden");
  assert.equal(aziel.label, "garden");
  assert.equal(az.receipt.four_field.request, "garden.az");
  assert.equal(aziel.receipt.four_field.request, "garden.aziel");
  assert.equal(bare.receipt.four_field.request, "garden");
  assert.notEqual(az.receipt.receipt_hash, aziel.receipt.receipt_hash);
  assert.notEqual(az.receipt.receipt_hash, bare.receipt.receipt_hash);
});

test("a throwing query is refused, and the label length stops at 63", () => {
  const input = { sidenetAvailable: false };
  Object.defineProperty(input, "query", {
    enumerable: true,
    get() {
      throw new Error("boom");
    },
  });
  const thrown = resolveL0(input);
  assert.equal(thrown.ok, false);
  assert.equal(thrown.reason, "name refused");
  assert.equal(thrown.decryption_complete, false);
  assert.equal(thrown.receipt, undefined);
  const label63 = "a".repeat(63);
  const up = resolveL0({ sidenetAvailable: true, query: `${label63}.aziel` });
  assert.equal(up.ok, true, up.reason);
  assert.equal(up.path, "aznet-sidenet");
  const down = resolveL0({ sidenetAvailable: false, query: `${label63}.az` });
  assert.equal(down.ok, true, down.reason);
  assert.equal(down.receipt.four_field.request, `${label63}.az`);
  const label64 = "b".repeat(64);
  const refused = resolveL0({ sidenetAvailable: false, query: `${label64}.aziel` });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, "name refused");
  assert.equal(refused.path, undefined);
  assert.equal(refused.receipt, undefined);
  const hyphen = `${"a".repeat(31)}-${"b".repeat(31)}`;
  assert.equal(hyphen.length, 63);
  assert.equal(resolveL0({ sidenetAvailable: true, query: hyphen }).path, "aznet-sidenet");
  assert.equal(resolveL0({ sidenetAvailable: true, query: `${"a".repeat(62)}-` }).reason, "name refused");
  assert.equal(resolveL0({ sidenetAvailable: true, query: "azcloak", paired: "true" }).ok, false);
  assert.equal(resolveL0({ sidenetAvailable: true, query: "azcloak", paired: "true" }).reason, "pairing and azbrowser flag required");
});

test("the fallback receipt is hash-linked and unsigned, and a caller hook can be checked", () => {
  const plain = resolveL0({ sidenetAvailable: false, query: "garden.aziel" });
  assert.equal(plain.receipt.linkage, "hash-linked, unsigned");
  assert.equal(plain.receipt.hook_sig, undefined);
  const key = keyFromSeed(Buffer.alloc(32, 9));
  const hooked = resolveL0({
    sidenetAvailable: false,
    query: "garden.aziel",
    sign: (bytes) => signBytes(key.privateKey, bytes),
  });
  assert.equal(hooked.receipt.linkage, "hash-linked, unsigned");
  assert.equal(
    verifyBytes(key.raw, canonicalBytes(hooked.receipt.four_field), hooked.receipt.hook_sig),
    true,
  );
});

test("the same inputs always return the same path", () => {
  const first = resolveL0({ sidenetAvailable: false, query: "notes.aziel" });
  const second = resolveL0({ sidenetAvailable: false, query: "notes.aziel" });
  assert.deepEqual(first, second);
});
