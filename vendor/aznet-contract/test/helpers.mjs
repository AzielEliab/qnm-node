import { canonicalBytes, keyFromSeed, signBytes } from "../lib/spine.mjs";

export function withSig(privateKey, body) {
  return { ...body, sig: signBytes(privateKey, canonicalBytes(body)) };
}

export function pair() {
  const a = keyFromSeed(Buffer.from("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", "hex"));
  const b = keyFromSeed(Buffer.alloc(32, 2));
  return { a, b };
}
