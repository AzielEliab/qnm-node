# AZN-VAULT-LAYER-1.0

**Author:** Aziel Eliab
**License:** Apache-2.0
**Status:** NOT-READY
**Readout anchor:** Lumen `main` `a4f859a4` (paraphrase of the interface only)

This file is an interface. It does not import Lumen source, it does not copy Lumen prose, and it does not turn a bearer on. The vault is NOT-READY. This repo does not include a stand-in that pretends the layer runs. `decryption_complete` stays false. The spine wire stays `AZN-SPINE-FRAME-1.0`. Receipts are self-attested and hash-linked, unsigned. The binding is SHA-256 of the canonical body and uses no key.

AZnet and Lumen meet in both directions.

- AZnet to Lumen. On relay TTL expiry, or on an ack, the ciphertext and `{packet_hash, frame_hash, ack_hashes}` go into `first_layer`.
- Lumen to AZnet. Lumen emits `AZN-SPINE-FRAME-1.0` frames. Those frames are checked with the same spine checker as any other frame. That path is egress. It is not a Mirage door run backwards.

## Tiers

The order is `first_layer`, then `midterm`, then `historical_master` (the historical master tier). The Cleaner runs on every hop. A hop without `cleaner_fresh` set to boolean `true` refuses `AZN-VAULT-CLEANER-STALE`.

Promotion has no scheduler. `scheduler: true` refuses `AZN-VAULT-NO-SCHEDULER`. Promotion is a manual call by Oracle or Guards, after a fresh Cleaner pass. It is a scope-tier mutate: [scope-confirm.md](scope-confirm.md) applies, so `confirm` must be boolean `true`. Any other mutate uses that same gate. A role other than `oracle` or `guards` refuses `AZN-VAULT-PROMOTER-ROLE`. A skip or a step backward refuses `AZN-VAULT-TIER-ORDER`. `promoteTier` writes the current tier on the spool next to the handoff. The handoff record keeps the admission tier `first_layer`. A receipt names the current tier. Naming an earlier tier, including a step from `historical_master` back to `first_layer`, refuses `AZN-VAULT-TIER-ORDER` and leaves the current tier in place.

Age counts from first admission, not from each step. `age_from` is `first_admission`. Any other basis refuses `AZN-VAULT-AGE-BASIS`. Age and traffic timing are parameters whose values are TBD. The published tier records store `null` and the status `TBD`. This repo does not invent a duration. A missing age refuses `AZN-VAULT-TIER-AGE-UNSET`. A missing traffic timing refuses `AZN-VAULT-TIER-TIMING-UNSET`. When the three timings are present they must differ. Equals refuse `AZN-VAULT-TIER-TIMING-SAME`. A handoff record keeps age and timing at `null` even if a caller passes a number.

## Primary/secondary lattice

`primary` is online. `secondary` is offline. The tiebreak is `synced`. Frames that arrive on an offline carrier land on `secondary`: `photon_qr`, `sd_card`, `usb`, and `nfc`. An online frame lands on `primary`. Sync uses the tiebreak and does not copy the frame onto the other lattice.

A frame hash that is already on either lattice refuses `LATTICE-DOUBLE`. A sync for a frame that is not on `secondary`, or a lattice whose tiebreak is not `synced`, refuses `LATTICE-SYNC-NO-OFFLINE`. A carrier that is not one of those four, and not `online`, refuses `AZN-VAULT-LATTICE-CARRIER`. Forcing an offline carrier onto `primary` is the same refusal.

## Hash rules

| Boundary | Rule label | What this checker does |
| --- | --- | --- |
| Spine frame, AZnet lattice link, handoff, receipt binding, `packet_hash`, `frame_hash`, ack rollup | `sha256-sorted-canonical` | SHA-256 over sorted-key canonical JSON. Same bytes as [plane-p-frame.md](plane-p-frame.md). |
| Lumen custodial chain and Lumen quarantine chain | `sha512-insertion-order` | The receipt stores the digest and the rule label. This checker does not calculate it. |

A digest is not re-hashed under the other rule. `rehash: true`, a `preimage` field, a swapped rule, or a call that asks this checker to cross the boundary refuses `AZN-VAULT-HASH-RULE-CROSS`. An AZnet label whose hex does not match the bound field, or a binding that is not the SHA-256 of the canonical body, refuses `AZN-VAULT-HASH-MISMATCH`. Each `hashes` entry is exactly `{name, hex, rule, side}`. An extra key, a missing key, a different capitalisation, `__proto__`, or `constructor` refuses `AZN-VAULT-LINKAGE`. The receipt carries each hash with its rule label. Linkage is the string `hash-linked, unsigned`. `self_attested` is true and `attestation` is `self`. There is no receipt signing path. A field outside the receipt schema refuses `AZN-VAULT-LINKAGE`. That includes `sig`, `signature`, `signed_by`, `signer`, `public_key`, `key_id`, and `hmac`. If a signing path is added later, it has to verify with an Ed25519 key the caller already holds. This repo does not generate that key.

The Lumen hex on the first receipt is stored as given. This checker does not recompute it. A later receipt whose bytes differ, including a swap of either Lumen digest, refuses `AZN-VAULT-RECEIPT-OVERWRITE` and leaves the first receipt in place.

## Ciphertext

The vault keeps the encrypted packet contents. Vault ciphertext is the AZnet-side frame ciphertext, stored as the same string that arrived. Cipher, nonce, and size limits sit outside this interface. This file does not name a cipher, a nonce, or a maximum size. The ciphertext string must match `[A-Za-z0-9._~-]`. A lone surrogate is outside that set and refuses `AZN-VAULT-CIPHERTEXT-MUTATED`. This contract does not claim that Lumen encrypted those bytes. A `lumen_encrypted: true` claim refuses `AZN-VAULT-LUMEN-ENCRYPT-CLAIM`. A stored string that differs from the received string refuses `AZN-VAULT-CIPHERTEXT-MUTATED`. A missing ciphertext refuses `AZN-VAULT-CIPHERTEXT-ABSENT`.

The spine frame still refuses `payload`, `keys`, `user_content`, `plaintext`, and `ciphertext` on the frame itself. Those first four names are also refused on the handoff. The handoff is the record that keeps ciphertext. It does not decrypt it.

Pointer-observer keys are not vault keys. The role check is case-insensitive, and `_` is treated as `-`, so `Pointer-Observer` and `pointer_observer` are the same refusal: `AZN-VAULT-POINTER-OBSERVER-KEY`. A path that contains that phrase is the same refusal.

## Keys

The vault encryption key is operator-local. This repo does not commit a key, generate a key, or invent a key. Callers pass a path and an `exists` hook. A missing path, a missing hook, or a hook that does not report the path refuses `AZN-VAULT-KEY-ABSENT`. The hook result sets `key_bytes` to `ABSENT` and `loaded` to false. No key bytes are returned.

The personal ARK vault is never mesh-visible. `mesh_visible` must be boolean `false`. Any other value, including a missing value, refuses `AZN-VAULT-ARK-MESH`.

## Spool

The spool holds a packet until a vault receipt names that same `packet_hash` and `frame_hash`. Deleting before that receipt refuses `AZN-VAULT-DELETE-BEFORE-RECEIPT` and leaves the packet in place. That refusal is an ordering guard only. The receipt is self-attested, so the guard does not prove the Lumen digests. A handoff alone is not a receipt. The receipt's `ack_hashes` must be the handoff's `ack_hashes`. A difference refuses `AZN-VAULT-RECEIPT-BIND`. The ack label must still be the SHA-256 of the canonical ack-hash array.

A second handoff for the same packet and frame, with any different field, refuses `AZN-VAULT-HANDOFF-OVERWRITE`. A different trigger is that refusal. The first handoff object stays in place. An identical handoff is a replay and does not replace it.

The receipt stores `ciphertext_sha256`, the SHA-256 of the ciphertext string's UTF-8 bytes. That digest is not the sorted-key canonical hash. Commit refuses `AZN-VAULT-REHOLD` when the digest is not the handoff ciphertext. Release refuses the same code when the held ciphertext digest is not the receipt digest, and it leaves the packet in place. A hold after a receipt already exists for those hashes refuses `AZN-VAULT-REHOLD` and does not store the new ciphertext. The old receipt cannot delete a later packet.

Those hashes cannot be held again. Recovery is a new `packet_hash` and a new `frame_hash`. The old receipt and the old handoff stay. There is no path that puts a different ciphertext under the hashes a receipt already names.

Limitation: the first receipt can be minted by a caller who passes the scope gate, the key-path hook, and the ACL write for that receipt's tier. Oracle or Guards are required when the write is band 200 or the tier is `historical_master`. They are not required for a lower band on `first_layer` or `midterm`. The mint is self-attested. It does not prove the Lumen digests.

Promotion re-issues a stored receipt. The receipt `tier` becomes the current tier and `binding` is recomputed. The handoff record stays the admission record at `first_layer`. Release uses the current spool tier for the ACL write, not a fixed `first_layer`.

## ACL and doors

Vault reads and writes carry a Lumen ACL band from 1 through 200. `MASTER` is band 200. A write at band 200, and any write into `historical_master`, is Oracle or Guards only. A band outside 1 through 200 refuses `AZN-VAULT-ACL-BAND`. A master-tier write by any other role, or a master-tier write that is not on band 200, refuses `AZN-VAULT-ACL-MASTER-ROLE`. A read at band 200 is not a master write.

Mirage doors run one way: Jeeves to Oracle, then Oracle to Lumen. Any other pair refuses `AZN-VAULT-DOOR-REVERSAL`. Lumen to AZnet is not that door. It is egress of an `AZN-SPINE-FRAME-1.0` frame. The frame is accepted only when all of the following hold:

- the strict parser accepts the bytes
- the spine checker accepts the frame, which means an Ed25519 signature over the canonical bytes
- `public_key` equals the caller-supplied pin
- the scope tier and boolean `confirm` pass [scope-confirm.md](scope-confirm.md)

A missing pin refuses `AZN-VAULT-LUMEN-KEY-UNPINNED`. A different key refuses `AZN-VAULT-LUMEN-KEY-MISMATCH`. The pin is not a file in this repo. The vector's test pin is the spine test public key already published in [plane-p-frame.vector.json](plane-p-frame.vector.json). That key is not a production Lumen key and it is not the vault encryption key.

Egress without a chain is stateless. The checker verifies the frame and the pin, and it does not store the frame. `stored` is false. A chain is optional. When a chain is passed, acceptance uses the same store path as any other spine frame, including scope and boolean `confirm`.

## Quarantine and shelves

Nothing in quarantine is durable beyond the operator's local quarantine path. `durable` must be boolean `false`, and `path` must equal `operator_local_path`. Anything else refuses `AZN-VAULT-QUARANTINE-NOT-DURABLE`. A receipt carries `quarantine_durable: false`.

`COLD-MULTI-SHELF` still requires at least 3 independent shelves. The vault is not a shelf. A claim that the vault is a shelf, or that this set is complete, or that fewer than 3 shelves is enough, refuses `AZN-VAULT-SHELF-COUNT`. A passing check still reports `complete: false` and `met_by_vault: false`.

## Refusals

| Code | When |
| --- | --- |
| `AZN-VAULT-TIER-AGE-UNSET` | Age parameter missing. No default is filled in. |
| `AZN-VAULT-TIER-TIMING-UNSET` | Traffic timing missing. No default is filled in. |
| `AZN-VAULT-TIER-TIMING-SAME` | Two tiers share one timing string. |
| `AZN-VAULT-AGE-BASIS` | Age is not counted from first admission. |
| `AZN-VAULT-TIER-ORDER` | Tier id, handoff tier, promotion step, or a receipt tier that is not the current spool tier. A rollback from `historical_master` to `first_layer` is this refusal. |
| `AZN-VAULT-CLEANER-STALE` | Hop without a fresh Cleaner pass. |
| `AZN-VAULT-NO-SCHEDULER` | Promotion asked for a scheduler. |
| `AZN-VAULT-PROMOTER-ROLE` | Promoter is not Oracle or Guards. |
| `AZN-VAULT-DELETE-BEFORE-RECEIPT` | Ordering guard only. Spool delete before a self-attested receipt names both hashes. It does not attest the Lumen digests. |
| `AZN-VAULT-KEY-ABSENT` | Vault key path hook does not see a path. |
| `AZN-VAULT-POINTER-OBSERVER-KEY` | Pointer-observer key offered as the vault key. |
| `AZN-VAULT-ARK-MESH` | Personal ARK vault marked mesh-visible. |
| `AZN-VAULT-CIPHERTEXT-ABSENT` | Ciphertext missing. |
| `AZN-VAULT-CIPHERTEXT-MUTATED` | Stored ciphertext is not the received string. |
| `AZN-VAULT-LUMEN-ENCRYPT-CLAIM` | Claim that Lumen encrypted the vault bytes. |
| `AZN-VAULT-PLAINTEXT` | `plaintext`, `keys`, `payload`, or `user_content` on a vault object. |
| `AZN-VAULT-HASH` | Hash is not lowercase hex of the right width. |
| `AZN-VAULT-HASH-RULE-CROSS` | Re-hash across the AZnet and Lumen rules. |
| `AZN-VAULT-HASH-MISMATCH` | AZnet label does not match the bound field, or the binding does not match. |
| `AZN-VAULT-ACK-HASH` | Ack trigger with an empty ack list. |
| `AZN-VAULT-TRIGGER` | Trigger is not `relay_ttl_expiry` or `ack`. |
| `AZN-VAULT-SPOOL-MISS` | Packet is not on the spool. |
| `AZN-VAULT-SPOOL-DUP` | Packet is already on the spool. |
| `AZN-VAULT-HANDOFF-OVERWRITE` | A second handoff differs, including a different trigger or a different ack list. |
| `AZN-VAULT-RECEIPT-UNBOUND` | Receipt or promotion has no matching handoff. |
| `AZN-VAULT-RECEIPT-BIND` | Receipt `ack_hashes` are not the handoff `ack_hashes`. |
| `AZN-VAULT-RECEIPT-OVERWRITE` | A second receipt differs, including a Lumen digest swap. |
| `AZN-VAULT-REHOLD` | A hold while a receipt already names those hashes, a receipt digest that is not the handoff ciphertext, or a release whose held ciphertext digest is not the receipt digest. The packet is not stored or not deleted. |
| `AZN-VAULT-LINKAGE` | Linkage is not `hash-linked, unsigned`, `self_attested` is not true, `attestation` is not `self`, the receipt version or author is wrong, or a field outside the receipt schema is present. |
| `AZN-VAULT-STATUS` | Status is not `NOT-READY`. |
| `AZN-VAULT-DECRYPT-CLAIM` | `decryption_complete` is not false. |
| `AZN-VAULT-INPUT` | Object is not plain data. |
| `LATTICE-DOUBLE` | Frame hash placed twice. |
| `LATTICE-SYNC-NO-OFFLINE` | Sync with no offline copy, or tiebreak is not `synced`. |
| `AZN-VAULT-LATTICE-CARRIER` | Carrier and lattice side do not match. |
| `AZN-VAULT-LUMEN-KEY-UNPINNED` | Lumen egress has no pin. |
| `AZN-VAULT-LUMEN-KEY-MISMATCH` | Frame key is not the pin. |
| `AZN-VAULT-DOOR-REVERSAL` | Mirage door reversed, or egress marked as a door reversal. |
| `AZN-VAULT-ACL-BAND` | Band is outside 1 through 200, or the op is not `read` or `write`. |
| `AZN-VAULT-ACL-MASTER-ROLE` | Master write is not Oracle or Guards on band 200. |
| `AZN-VAULT-QUARANTINE-NOT-DURABLE` | Quarantine claimed past the operator-local path. |
| `AZN-VAULT-SHELF-COUNT` | `COLD-MULTI-SHELF` claim is short, or the vault is counted as a shelf. |
| `CONFIRM-REQUIRED` | Reused from the scope gate. Confirm is not boolean `true`. |
| `TOOL-OUT-OF-SCOPE` | Reused from the scope gate. |
| `COST-HELD` | Reused from the scope gate. Paid satellite stays HELD. |
| `MALFORMED_JSON` | Strict parser refusal, also used when egress bytes are not an object. |

Spine checker reasons and the other strict-parser codes pass through on egress. They are not renamed.

## Schemas and vector

| Piece | File |
| --- | --- |
| Handoff | [vault-handoff.schema.json](vault-handoff.schema.json) |
| Tier | [vault-tier.schema.json](vault-tier.schema.json) |
| Receipt | [vault-receipt.schema.json](vault-receipt.schema.json) |
| Vector | [vault-layer.vector.json](vault-layer.vector.json) |

The vector's Lumen digests are samples of insertion order. They are not production data. The checker does not recompute them. The handoff ciphertext sample is the string `vault-ciphertext-exact`. It is not a key.
