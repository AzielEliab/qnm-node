import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { checkManifest, handleFromPublicKey, keyFromSeed, parseStrictJson } from "../lib/spine.mjs";

const manifest = parseStrictJson(readFileSync(new URL("../node-manifest.example.json", import.meta.url), "utf8"));

test("published test vector derives the handle", () => {
  const key = keyFromSeed(Buffer.from("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", "hex"));
  assert.equal(key.publicKey, "ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ");
  assert.equal(key.handle, "#CPV0CWYPXP4");
  assert.equal(handleFromPublicKey(key.raw).handle, "#CPV0CWYPXP4");
});

test("example manifest stays off and needs one bootstrap address", () => {
  const result = checkManifest(manifest);
  assert.equal(result.ok, true, result.reason);
  assert.equal(result.decryption_complete, false);
  assert.equal(manifest.relay_opt_in, false);
  assert.equal(manifest.paid_satellite, "HELD");
  assert.equal(manifest.decryption_complete, false);
  assert.equal(manifest.cap7_is_icann, false);
  assert.equal(manifest.public_icann, false);
  assert.equal(manifest.public_egress, false);
  assert.equal(manifest.nat_hole_punch, false);
  assert.equal(manifest.bootstrap_addresses.length, 1);
  for (const value of Object.values(manifest.bearers)) assert.equal(value, false);
});

test("relay opt-in and a different author are refused", () => {
  const relay = structuredClone(manifest);
  relay.relay_opt_in = true;
  assert.equal(checkManifest(relay).reason, "relay opt-in defaults off");
  const author = structuredClone(manifest);
  author.author = "someone else";
  assert.equal(checkManifest(author).reason, "author refused");
  const license = structuredClone(manifest);
  license.license = "MIT";
  assert.equal(checkManifest(license).reason, "license refused");
});

test("a bearer that is on is refused", () => {
  const broken = structuredClone(manifest);
  broken.bearers.lan = true;
  assert.equal(checkManifest(broken).reason, "bearers default off");
});

test("zero bootstrap addresses are refused", () => {
  const broken = structuredClone(manifest);
  broken.bootstrap_addresses = [];
  assert.equal(checkManifest(broken).reason, "one bootstrap address is needed");
});

test("a manifest proxy, toJSON, getter, or symbol is refused", () => {
  let calls = 0;
  const withJson = structuredClone(manifest);
  withJson.toJSON = () => {
    calls += 1;
    return manifest;
  };
  assert.equal(checkManifest(withJson).reason, "toJSON refused");
  assert.equal(calls, 0);
  const getter = structuredClone(manifest);
  Object.defineProperty(getter, "relay_opt_in", {
    enumerable: true,
    configurable: true,
    get() {
      return false;
    },
  });
  assert.equal(checkManifest(getter).reason, "accessor refused");
  const marked = structuredClone(manifest);
  marked[Symbol.for("extra")] = 1;
  assert.equal(checkManifest(marked).reason, "symbol key refused");
  assert.equal(checkManifest(new Proxy(structuredClone(manifest), {})).reason, "proxy refused");
});

test("cap7_is_icann cannot be turned on", () => {
  const broken = structuredClone(manifest);
  broken.cap7_is_icann = true;
  assert.equal(checkManifest(broken).reason, "public icann and egress stay false");
  const egress = structuredClone(manifest);
  egress.public_egress = true;
  assert.equal(checkManifest(egress).reason, "public icann and egress stay false");
});

test("decryption_complete cannot be turned on", () => {
  const broken = structuredClone(manifest);
  broken.decryption_complete = true;
  assert.equal(checkManifest(broken).reason, "decryption_complete stays false");
});

test("paid satellite other than HELD is refused", () => {
  const broken = structuredClone(manifest);
  broken.paid_satellite = "OPEN";
  assert.equal(checkManifest(broken).reason, "paid satellite stays HELD");
});

test("a handle that does not match the key is refused", () => {
  const broken = structuredClone(manifest);
  broken.handle = "#D8W07NFGB68";
  assert.equal(checkManifest(broken).reason, "handle does not match the public key");
});

test("the earlier 9-bearer manifest still checks and any other set is refused", () => {
  const current = checkManifest(manifest);
  assert.equal(current.ok, true, current.reason);
  assert.equal(current.legacy_bearers, false);
  const legacy = structuredClone(manifest);
  for (const name of ["nfc", "serial", "usb", "sd", "sat_rx"]) delete legacy.bearers[name];
  const old = checkManifest(legacy);
  assert.equal(old.ok, true, old.reason);
  assert.equal(old.legacy_bearers, true);
  assert.deepEqual(Object.keys(legacy.bearers).sort(), ["am", "bluetooth", "fm", "lan", "photon", "rf", "satellite", "wifi", "xm"]);
  legacy.bearers.lan = true;
  assert.equal(checkManifest(legacy).reason, "bearers default off");
  const partial = structuredClone(manifest);
  delete partial.bearers.nfc;
  assert.equal(checkManifest(partial).reason, "bearer list refused");
});
