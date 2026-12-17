# Receipt envelope

**Author:** Aziel Eliab
**License:** Apache-2.0
**Wire:** `AZN-SPINE-FRAME-1.0`, kind `receipt`

The receipt extends the FED-MESH `ACT-RECEIPT-1.1` identity anchor. That anchor is a section of `AzielEliab/aziel-runtime` `docs/designs/FED-MESH-1.0.md` section 7 at `2f916f747bcf273b84ae63cf449e6db530c449f6`, not its own file. `docs/designs/ACT-RECEIPT-1.0.md` is the four-field hash only. There is no `ACT-RECEIPT-1.1.md`.

Anchor statement from that section: `{ v, handle, public_key, seq, prev, receipt_hash }`. `v` there is `ACT-RECEIPT-1.1`. `receipt_hash` is the four-field hash of canonical `{ previous_hash, request, output, event }` from `ACT-RECEIPT-1.0`. The chain link is the anchor statement hash. A 1.0 receipt with no anchor stays valid there. This contract does not append to the corpus.

## Spine fields

The object covered by `sig` (`sig` itself excluded) is:

| Field | Role |
| --- | --- |
| `v` | `AZN-SPINE-FRAME-1.0` |
| `kind` | `receipt` |
| `handle` | Signer. Must match the Ed25519 public key. |
| `public_key` | Raw key, unpadded base64url. |
| `seq` | Per-handle integer, starting at 1. |
| `prev_hash` | Previous frame hash on that handle (SHA-256 of the canonical bytes with `sig` removed), or 64 zero hex. The anchor calls this `prev`. It is not `receipt_hash`. |
| `payload_hash` | SHA-256 of the packet bytes. Those bytes are not a field. |
| `receipt_hash` | The four-field hash. The checker recomputes it from `{ previous_hash, request, output, event }`. It is not `payload_hash` and it is not the chain link. |

`sig` is Ed25519 over those canonical bytes. The chain is hash-linked, sealed, and tamper-evident.

Correction 2026-12-10: the previous sentence stays as first published on this page. The words sealed and tamper-evident in that sentence are withdrawn. The spine chain is hash-linked. A vault receipt is self-attested and hash-linked, unsigned. See [vault-layer.md](vault-layer.md).

`payload_hash` is the hop-receipt field of that name (`qnsd/lan/receipts.py` lines 16–31 at qnm-node `73c442fec0b106008f905777e62b9d7c8df6ec6a`). Hop receipts chain `prev` per `packet_id` (`prev_for`, lines 63–68 and 107). This receipt follows the identity anchor instead: one sequence per handle. Those two chains are not the same bytes.

Pinned bytes are in [plane-p-frame.vector.json](plane-p-frame.vector.json). The test seed is not a production key.
