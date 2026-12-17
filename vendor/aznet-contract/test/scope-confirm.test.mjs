import assert from "node:assert/strict";
import { test } from "node:test";
import { emptyChain, gateMutation } from "../lib/spine.mjs";
import { pair, withSig } from "./helpers.mjs";
import { acceptFrame, GENESIS, WIRE } from "../lib/spine.mjs";
import { createHash } from "node:crypto";

test("only boolean true confirms", () => {
  const allowed = gateMutation({ scope: "low_risk_write", confirm: true });
  assert.equal(allowed.ok, true);
  assert.equal(allowed.decryption_complete, false);
  for (const cost of [true, 1, "true", null]) {
    assert.equal(gateMutation({ scope: "low_risk_write", confirm: true, costIncurring: cost }).reason, "COST-HELD");
  }
  for (const confirm of ["true", "yes", 1, "1", false, null]) {
    assert.equal(gateMutation({ scope: "high_risk", confirm }).reason, "CONFIRM-REQUIRED");
  }
  assert.equal(gateMutation({ scope: "read_only", confirm: true }).reason, "TOOL-OUT-OF-SCOPE");
  assert.equal(gateMutation({ scope: "low_risk_write", confirm: true, costIncurring: true }).reason, "COST-HELD");
});

test("a valid frame is not stored without confirm", () => {
  const { a, b } = pair();
  const payload = Buffer.from("spine-packet-1", "utf8");
  const frame = withSig(a.privateKey, {
    v: WIRE,
    kind: "packet",
    src_handle: a.handle,
    dst_handle: b.handle,
    seq: 1,
    prev_hash: GENESIS,
    payload_hash: createHash("sha256").update(payload).digest("hex"),
    public_key: a.publicKey,
  });
  const chain = emptyChain();
  const before = JSON.stringify(chain);
  const refused = acceptFrame(chain, frame, { scope: "low_risk_write", confirm: "true", payload });
  assert.equal(refused.reason, "CONFIRM-REQUIRED");
  assert.equal(JSON.stringify(chain), before);
});
