# AZN-SPINE-FRAME-1.0

**Author:** Aziel Eliab
**License:** Apache-2.0

This contract pins one wire: `AZN-SPINE-FRAME-1.0`. It is a cleartext hash-linked frame with an Ed25519 signature. Kinds are `packet`, `ack`, and `receipt`. It is not `AZRT-SEALED-FRAME-1.0` and it is not `FED-MESH-ENVELOPE-2`. Those two are different wires. The runtime vector file says so, and this contract does not claim otherwise.

## Bytes

Canonical bytes are UTF-8 JSON of the object without `sig`. Keys are sorted. Separators are a comma and a colon. No extra whitespace. That is the same rule as `qnm.fedmesh.wire.canonical` (`qnm/fedmesh/wire.py` lines 118–121 at `73c442fec0b106008f905777e62b9d7c8df6ec6a`) and `aznet.names.codec.canonicalize`.

Frame numbers are canonical integers. `parseStrictJson` and `contract/strict_json.py` refuse a number token that contains `.`, `e`, or `E`, and they refuse an integer whose token is not the canonical digit form. `1.0`, `1e0`, and `10e-1` are not `1`. They do not verify, and they do not share the frame hash of `seq` 1. `aznet.names.codec.canonicalize` refuses the float `json.loads` would build from those tokens. A surrogate-pair escape and the same character are one key in both parsers, so `{"\ud83d\ude00":1,"😀":2}` is a duplicate key.

`sig` is Ed25519 over those bytes, unpadded base64url, and is not inside the hash. The next `prev_hash` is SHA-256 of those same bytes.

Packet field order inside the pinned bytes:

`dst_handle`, `kind`, `payload_hash`, `prev_hash`, `public_key`, `seq`, `src_handle`, `v`

The pinned string, its SHA-256 `117a3f130a23d1d10a1e8332a1bd3af66b3d3c28de2e9dd4121a72829f759379`, and the test signature are in [plane-p-frame.vector.json](plane-p-frame.vector.json). Seeds there are test seeds. They are not production keys. `decryption_complete` stays false: this wire carries a digest, not ciphertext, and it does not decrypt.

`payload_hash` is SHA-256 of the raw payload bytes. The payload is not a field. qnm-node `73c442fec0b106008f905777e62b9d7c8df6ec6a` hashes `canonical(payload)` for a dict (`qnsd/lan/node.py` line 490, and the preview at line 323). Those bytes are not these bytes. `payload`, `keys`, `user_content`, `plaintext`, and `ciphertext` are refused.

## Ack levels

Copied from qnm-node, not renamed:

- `ACK_LEVELS = ("received", "verified", "stored")` at `qnsd/lan/contract.py` line 44.
- Order check `require_ack_level` at `qnsd/lan/session.py` lines 201–209.
- The ack object is `kind: delivery-ack` with `level`, `from_handle`, `to_handle`, `prev`, `packet_id`, `payload_hash`, `public_key`, and `sig` at `qnsd/lan/session.py` lines 684–699.
- `prev` and `sig` on the stored hop receipt are `qnsd/lan/receipts.py` lines 23, 26, and 107. `sign_document` signs the object without `sig` (`qnsd/lan/sign.py` lines 16–19).

On this wire the ack kind is `ack`. `ack_level received`, then `ack_level verified`, then `ack_level stored`. `from_handle` is `src_handle`. `to_handle` is `dst_handle`. `level` is `ack_level`. `prev` is `prev_hash`. The first ack uses 64 zero hex. Each later ack uses the previous ack hash. `seq` starts at 1 for `received`. qnm's delivery-ack has no `seq`; it is added here so a repeated ack is a sequence replay.

## Chains

Packets chain per `src_handle`. Receipts chain per `handle` (the identity anchor). An ack ladder is keyed by `(packet_id, signer)`. `packet_id` is the frame hash of a packet already in the chain. The signer (`src_handle`) must be that packet's `dst_handle`. Another signer cannot open or extend that ladder.

`prev_hash` is always the previous frame hash: SHA-256 of the canonical bytes with `sig` removed. It is not `receipt_hash`. `receipt_hash` is only the four-field hash, and the checker recomputes it from the four-field object.

A repeated `seq` is `sequence replay`. A `prev_hash` that is not the previous frame hash is `prev_hash does not match the previous frame`. An ack that skips or reorders levels is `ack level out of order`. An ack whose `packet_id` is not an accepted frame hash is `packet is not in the chain`. An ack from any other handle is `ack signer is not the destination`.

Tips sit outside the records they guard (`tips` beside `records`). Every accept requires `expected_tip`, the current tip hash, or 64 zero hex when that chain is empty. A mismatch is `expected_tip does not match` and the tip is not rewritten. The node keeps the last good tip and waits (phoenix-WAIT). Repair is a trusted pull of that tip. It is not a neighbor vote. That is the REHEAL rule: own last good tip, or phoenix-WAIT. Those sentences are words in this file. There is no wait loop, no trusted pull, and no REHEAL function in this repository. `chain.tips` is a plain object the caller holds, and nothing here stops a later edit of it.

Accepting a frame stores that link and needs [scope-confirm.md](scope-confirm.md). A check that does not store does not.

An ack vector is in [plane-p-ack.vector.json](plane-p-ack.vector.json). `packet_id` there is the packet frame hash.

## What this checker does not do

The handle is 55 bits of SHA-256. Matching the handle to the public key is not an extra ack authority. The ack check is the destination handle and the packet source. This code does not add a 55-bit authority proof. Bytes enter through `parseFrame`, `verifyFrameBytes`, and `acceptFrameBytes`. Those use the strict JSON parser, then a snapshot that walks own data properties at every depth. The snapshot does not call `toJSON` and does not unwrap a boxed number. An own `toJSON` at any depth is refused, including on an array and including `seq` set to an object whose `toJSON` returns `1`. `new Number(1)` is refused. Accessors, every own symbol including `Symbol.iterator`, and non-enumerable keys are refused. Every proxy is refused: a proxy chain, a proxy frame, and a proxy Cap-7 table, including a revoked proxy and a proxy whose get trap changes a value. `verifyFrame`, `acceptFrame`, and `acceptFrameBytes` return a refusal. They do not throw. `checkCap7` uses that same snapshot. The chain comparison copies own data onto null-prototype objects. It does not call `JSON.stringify` on the chain object. Frames, Cap-7 tables, and node manifests are checked as those null-prototype copies. A restore writes back into the caller's existing objects and does not replace them. An array with a key that is not an index is refused. A parse refusal returns before the chain is changed, so the objects the caller already holds stay the same objects. A failure after a write restores those same objects in place. If that restore cannot finish, or the chain is not writable, the code is `CHAIN-INCONSISTENT` and later accepts and acks on that chain are refused. On a refusal that comes from the parser or from an internal failure, `acceptFrameBytes` sets `code` to one of: `DUPLICATE_JSON_KEY`, `UNSAFE_INTEGER`, `NONCANONICAL_NUMBER`, `MALFORMED_JSON`, `JSON_DEPTH`, `INTERNAL`, or `CHAIN-INCONSISTENT`. The reason for the first three is `duplicate json key`, `unsafe integer`, or `non-canonical number`. The reason for `MALFORMED_JSON` and `JSON_DEPTH` is `frame json refused`. The reason for `INTERNAL` is `internal error`. The reason for `CHAIN-INCONSISTENT` is `chain inconsistent`.

Correction 2026-12-17: Author remains Aziel Eliab. Paid satellite stays HELD.

`JSON.parse` followed by `acceptFrame` loses duplicate detection. `JSON.parse` keeps the last duplicate key, so the object no longer has a duplicate, and `acceptFrame` cannot see it. The same collapse turns `1.0` into `1` before `acceptFrame`. Duplicate keys and non-canonical number tokens are refused on the bytes path.

## Compatibility

| Field | AZRT-SEALED-FRAME-1.0 (runtime pull 390, vector `qnm-node/sealed-frame-vectors.json`) | FED-MESH-ENVELOPE-2 (`qnm/fedmesh/wire.py` `MSG_FIELDS` lines 77–89, AAD lines 458–472) | AZN-SPINE-FRAME-1.0 |
| --- | --- | --- | --- |
| Endpoints | `from`, `to` (`#` handles). No `prev`. | `handle` and `to`. AAD uses `sender` and `recipient`. | `src_handle`, `dst_handle`. Same handles, different names. |
| `seq` | Yes, on the header and in the AAD. | Yes, in the object covered by `sig` and in the AAD. | Yes. |
| Previous hash | Absent. The vector's `wire_relation.wire_identical` is false. | `prev` on the object covered by `sig`. Not in the AAD. | `prev_hash`, the previous frame hash. Added on the cleartext frame because the sealed-frame vector has none. Not `receipt_hash`. |
| Payload | AES-GCM ciphertext. Header is AAD at version 2. | `ciphertext`, `nonce`, `eph_public_key`. AAD binds sender, recipient, seq, type, version. | `payload_hash` only. No ciphertext. |
| Signature | Not an Ed25519 field on the vector. The box is X25519 and AES-GCM. | `sig` over the sorted object without `sig`. | `sig`, same Ed25519 rule as `sign_document`. |
| Ack | Not in the vector. | Not an envelope field. | `ack_level` `received`, `verified`, `stored`, from the LAN session. |
| `author` | Absent. | Absent on that object. | Absent. qnm-node `PACKET_KEYS` includes `author`. This wire drops that field. |

Why this wire: the sealed-frame vector and the envelope are not the same bytes, and neither object is the LAN ack. One named frame is what a later send/receive can implement. qnm-node at the pinned sha still sends `QNS-PACKET-1.0` (`kind: packet`, `src_handle`, `dst_handle`, `payload_hash`, `sig`, and a `body` that is `FED-MESH-ENVELOPE-2`). That outer packet has no `seq` or `prev`; those sit inside `body` (`qnsd/lan/node.py` `_seal`, lines 494–525, and `PACKET_KEYS` at `qnsd/lan/session.py` lines 53–68). This contract does not say those bytes are `AZN-SPINE-FRAME-1.0`.
