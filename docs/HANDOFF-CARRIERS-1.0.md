# HANDOFF-CARRIERS-1.0

**Author:** Aziel Eliab
**License:** Apache-2.0
**Date:** 2026-12-17
**Status:** NOT-READY

This note is an addition. It does not change the vendored contract.

Carriers still move raw `AZN-SPINE-FRAME-1.0` bytes. The checker above
the carrier is unchanged. A chunk header is carrier framing. It is not
a spine field.

## Chunks

The header is 74 bytes: magic `AZN` + `0x01`, index, total, the SHA-256
of the raw frame, the SHA-256 of the slice, and the slice length. A
non-empty frame needs a unit of at least 75 bytes. The same index with
the same slice hash is one chunk. The same index with a different slice
hash is a refusal. A gap waits.

## Fountain repair

Repair symbols are a systematic fountain. The first symbols are the
source blocks. Later symbols are XOR mixes chosen from a hash of the
frame. This is not an RFC 6330 RaptorQ code. The decoder output has to
be the raw frame, the raw-frame hash has to match, and the normal frame
check still runs. A recovered frame is not delivery.

## Ack

The sender keeps its copy until an ack passes three checks:

- `packet_id` is the packet hash (SHA-256 of the canonical bytes with
  the signature field removed)
- `src_handle` is that packet's `dst_handle`, and the Ed25519 signature
  verifies under the ack public key
- `ack_level` is `stored`

`received` and `verified` leave the copy in place. A bad signature, a
wrong signer, or a different hash does not release it. An operator drop
does not claim delivery. Reassembly does not claim delivery. `live`
stays false. `decryption_complete` stays false.

## Resume and dedupe

Chunk indexes the peer already holds are not sent again. The remaining
indexes can leave on another carrier. The seen-set is keyed by the
packet hash, holds 4096 entries, and drops an entry 86400 seconds after
it was stored. A hit is not a second packet. It is not a chain tip.

## Readiness

`d2d_lan` TCP in the same-host rehearsal is the only row that can read
`READY`, and only inside that scope. Every other carrier stays
`NOT-READY`. `xm_sdars` and `satellite_relay` stay HELD. Flipping
`held`, `enabled`, or `transmit` on those rows does not open send or
receive. No row here is a two-host proof.
