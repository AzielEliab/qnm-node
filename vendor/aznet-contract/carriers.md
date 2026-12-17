# AZN-CARRIERS-1.0

**Author:** Aziel Eliab
**License:** Apache-2.0
**Date:** 2026-12-10
**Status:** draft
**Wire:** `AZN-SPINE-FRAME-1.0`

Carriers move raw `AZN-SPINE-FRAME-1.0` bytes and nothing else. The same checker runs above every carrier. This file is a draft. It adds no sender, no socket, and no key. `decryption_complete` stays false. Paid satellite stays HELD. Cap-7 is not ICANN. L0 stays sidenet-first, and a carrier never resolves to a hub. This contract does not read or change the Remain-OFF set in `AzielEliab/aziel-runtime` `docs/designs/REMAIN-OFF-BY-DESIGN-2026-09-10.md`.

Nothing in this file is a working hop. No row is painted as one. A hardware-present reading is not a packet hop. There is no mock hop.

The frame hash is the packet hash. It is SHA-256 of the canonical bytes with `sig` removed, the same bytes [plane-p-frame.md](plane-p-frame.md) already pins. `sig` is an Ed25519 signature over those bytes. This draft invents no key. Test seeds stay in the vector files. They are not production keys.

## Where the rows are logged

Design text below was read on 2026-12-10 from `AzielEliab/aziel-runtime` main `52ccab1d6ccb3f87bafdb9a7b022425a2b6ba1ea`. The qnm-node pin in [pins.json](pins.json) stays `73c442fec0b106008f905777e62b9d7c8df6ec6a`. That pin does not send this wire. The `nfc` via is also on that pin (`qnsd/vias/nfc.py`). qnm-node main on the same day was `f0ba950d4cf399c4dff2d4bdeac56ec31c21c995`. This draft does not move either pin.

Failover table in `docs/designs/D2D-CARRIERS-1.0.md`, section "Carrier failover":

| Order | Op | Row in that table |
| --- | --- | --- |
| 1 | `d2d_lan` | LAN. Public door NOT-READY / `FG-STUB`. |
| 2 | `d2d_wifi` | Wi-Fi. Local arm is `ARMED-when-HW`. |
| 3 | `d2d_bluetooth` | Bluetooth. Local arm is `ARMED-when-HW`. |
| 4 | `d2d_rf` | RF. Cellular / ModemManager when that radio is present. Absent is `QNM-RADIO-ABSENT`. |
| 5 | `d2d_photon` | Photon. Camera and flash or LED. Absent is `QNM-RADIO-ABSENT`. |
| 6 | `store_forward` | Satellite relay. HELD. Not in the failover preference string. |

The "What stays put" bullet in that same file says there is no Wi-Fi Direct exchange and no Bluetooth exchange. Wi-Fi Direct is a mode of `d2d_wifi` in this contract. It is not a second verifier. It is NOT-READY.

Switch table in `docs/designs/QNM-RF-BANDS-1.0.md`, section "Switches in this tree":

| Switch | Row |
| --- | --- |
| `am` | Receive-only sub-row under `rf`. SDR. Absent is `QNM-RADIO-ABSENT`. |
| `fm` | Receive-only sub-row under `rf`. SDR. Absent is `QNM-RADIO-ABSENT`. |
| `xm_sdars` | Receive-only sub-row under `rf`. HELD. No SKU. |
| `sat_rx` | Receive-only sub-row under `rf`. SDR. Absent is `QNM-RADIO-ABSENT`. |
| `satellite_relay` | Carrier after photon. HELD. `enabled` false. `transmit` false. Radio-presence false. |

`xm_sdars` and `satellite_relay` are HELD. `enabled` is false. `transmit` is false. Radio-presence is false. No spend. No SKU. No plan. No checkout. `paid_ok` stays false. `purchased` stays false. `GET /v1/mesh` never enables.

Sneakernet is the logged file move. `docs/designs/QNM-WP-1.0.md` section 3, bearer row "Ethernet / Wi-Fi / internet / Bluetooth / sneakernet": the operator moves an outbox file plus a hash. That row is `usb_drop` here. Plane C USB airgap (`docs/designs/COLD-MULTI-SHELF-1.0.md`) is a shelf, not this carrier.

`d2d_nfc`, `d2d_serial`, and `sd_card` are real rows in this contract, not a proposal list. `d2d_nfc` cites the qnm-node via `nfc` (`qnsd/vias/nfc.py`, and `nfc` in `VIA_ORDER` in `qnsd/vias/base.py`, on the pin above and on main `f0ba950d4cf399c4dff2d4bdeac56ec31c21c995`). The D2D failover table does not name it. `d2d_serial` and `sd_card` are not via names in qnm-node, aziel-runtime, or this repo. UART shows up as a device path (`pn532_uart`, GNSS USB/UART in `qnsd/phy.py`). An SD card shows up as an AZOS bootstrap sentence in `src/operator-surfaces.js` (`id` `bootstrap`). Those mentions are not packet carriers. This contract defines the two rows anyway. Each is `ARMED-when-HW` when the hardware is present and `REFUSE-without-HW` with `QNM-RADIO-ABSENT` when it is absent. Each is NOT-READY.

`negotiateBearer` still refuses `icann` and `cap7-egress` with `AZP-BEARER-REFUSE`. This draft does not change that refusal.

## Adapter

A carrier adapter has four operations. None of them parses a frame.

| Operation | What it does |
| --- | --- |
| `send` | Writes the raw UTF-8 frame bytes onto that carrier. |
| `recv` | Returns those same bytes, or a refusal. |
| `present` | `ARMED-when-HW` when the hardware for that row is present. `REFUSE-without-HW` and `QNM-RADIO-ABSENT` when it is absent. |
| `mtu` | The largest byte string this hop will put on the wire in one unit. Above that, the adapter chunks. The chunk wrapper is not part of the frame. |

The bytes above the adapter are the spine frame only. `payload`, `keys`, `user_content`, `plaintext`, and `ciphertext` stay absent. `decryption_complete` stays false. A carrier that needs a smaller unit (QR, NFC, BLE) chunks those raw bytes and puts them back together before anything above the adapter sees them.

Turning a carrier or a relay on is a mutation. It needs [scope-confirm.md](scope-confirm.md). This draft does not do it. Relay opt-in stays false. One bootstrap address is still required. Hole punch stays off.

## One checker above every carrier

Verification does not depend on which carrier delivered the bytes. The accepting node runs the checker already named in [plane-p-frame.md](plane-p-frame.md):

1. Strict parse of the raw bytes (`parseStrictJson`). Duplicate keys, non-canonical numbers, and unsafe integers fail here.
2. The own-data snapshot. `toJSON`, accessors, boxed numbers, symbol keys, and non-enumerable keys fail here.
3. The Ed25519 signature over the canonical bytes with `sig` removed.
4. `prev_hash` against the previous frame hash on that chain.
5. `expected_tip` against the tip the caller holds. A mismatch does not rewrite the tip.

A pass stores a link only when scope and confirm allow it. A check that does not store does not. The same five steps run for LAN-TCP, Wi-Fi, Bluetooth, RF, photon, NFC, serial, USB, SD card, and a file that arrived on a desk. The carrier name is not an input to the checker.

## Store-and-forward

A node that has two carriers is a bridge. It may forward a frame from one carrier to another. The bridge is untrusted for content. It does not hold the sender's private key, and this draft does not give it one.

Before a hop forwards a packet, it runs the strict parse and the snapshot, then verifies the Ed25519 signature. A byte string that does not parse is not a packet. A packet whose signature does not verify is not forwarded. An ack or a receipt is refused `BRIDGE-PACKET-ONLY` and is not forwarded. The accepting node checks those.

The hop also checks `prev_hash`, and it forwards a packet only when it holds the previous packet. The first packet uses 64 zero hex. An empty chain tip is that value, so the hop may forward that first packet once. The seen-set records that packet hash, and a second forward of the same hash is refused `BRIDGE-SEEN` while the entry is held. Every later packet needs the previous packet in this hop's store, and `prev_hash` must equal that packet's hash and this hop's chain tip. If the previous packet is not in the store, the hop refuses `BRIDGE-PREV-UNHELD` and forwards nothing. If the stored record's `frame_hash` is not that `prev_hash`, the hop refuses `BRIDGE-PREV-UNHELD` and forwards nothing. If the store has moved on and `prev_hash` is not the tip, the hop refuses `BRIDGE-PREV-MISMATCH` and forwards nothing. The hop does not invent a missing packet. It does not accept the packet into a chain. `expected_tip` stays the accepting node's check. A relay does not rewrite a tip. The bridge does not check `seq`. A packet may carry a `seq` the chain will later refuse. The accepting node enforces `seq` in `acceptFrame`.

A failed verification is not forwarded. The hop drops the bytes. It does not repair them. A forward, when it happens, is the same bytes the hop received. Re-serializing the packet is a rewrite. The relay does not add, drop, or reorder fields. It does not wrap the spine frame in another spine frame. Chunk wrappers and file headers come off before the forward, and the next carrier puts on only its own wrapper. The vector is [bridge-forward.vector.json](bridge-forward.vector.json).

Cap-7 is not a forward bearer. `icann` and `cap7-egress` stay `AZP-BEARER-REFUSE`.

## Any-to-any matrix

Rows are the carrier a frame arrived on. Columns are the carrier it may leave on. `R` means the hop holds the previous frame or the empty-chain tip, verifies the Ed25519 signature and `prev_hash`, then forwards the unchanged frame, or refuses. `no-tx` means that column does not transmit. `HELD` means no forward and no spend. `—` is the same carrier, which is not a bridge.

`lan` is `d2d_lan`. `wifi` is `d2d_wifi`, including Wi-Fi Direct. `bt` is `d2d_bluetooth`. `rf` is the `d2d_rf` hop, not a receive-only band. `ph` is `d2d_photon`. `usb` is `usb_drop`. `sd` is `sd_card`. `nfc` is `d2d_nfc`. `ser` is `d2d_serial`. `am`, `fm`, and `srx` (`sat_rx`) are ingress-only. `xm` is `xm_sdars`. `sat` is `satellite_relay`.

| From \ to | lan | wifi | bt | rf | ph | usb | sd | nfc | ser | am | fm | srx | xm | sat |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| lan | — | R | R | R | R | R | R | R | R | no-tx | no-tx | no-tx | HELD | HELD |
| wifi | R | — | R | R | R | R | R | R | R | no-tx | no-tx | no-tx | HELD | HELD |
| bt | R | R | — | R | R | R | R | R | R | no-tx | no-tx | no-tx | HELD | HELD |
| rf | R | R | R | — | R | R | R | R | R | no-tx | no-tx | no-tx | HELD | HELD |
| ph | R | R | R | R | — | R | R | R | R | no-tx | no-tx | no-tx | HELD | HELD |
| usb | R | R | R | R | R | — | R | R | R | no-tx | no-tx | no-tx | HELD | HELD |
| sd | R | R | R | R | R | R | — | R | R | no-tx | no-tx | no-tx | HELD | HELD |
| nfc | R | R | R | R | R | R | R | — | R | no-tx | no-tx | no-tx | HELD | HELD |
| ser | R | R | R | R | R | R | R | R | — | no-tx | no-tx | no-tx | HELD | HELD |
| am | R | R | R | R | R | R | R | R | R | — | no-tx | no-tx | HELD | HELD |
| fm | R | R | R | R | R | R | R | R | R | no-tx | — | no-tx | HELD | HELD |
| srx | R | R | R | R | R | R | R | R | R | no-tx | no-tx | — | HELD | HELD |
| xm | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD |
| sat | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD | HELD |

An ingress row (`am`, `fm`, `srx`) may leave only on a carrier that transmits. The ack for that frame does not go back out the receive-only radio. It leaves on another carrier. `xm` stays HELD and does not carry mesh traffic, even as ingress. The bands note says the signal is encrypted, one-way, and not a mesh path. `sat` stays HELD, `transmit` false, and is not in the failover preference string.

`usb` and `sd` share one file format. The bridge is the node that reads the file. The card and the stick do not verify anything. The node verifies before it forwards, the same as any other `R` cell.

## Dedupe

The seen-set is keyed by the packet hash and by nothing else. It is a forward cache. It is not the chain and it is not a tip. The bridge writes a forwarded packet hash into that cache and refuses `BRIDGE-SEEN` on a hit.

| Rule | Value in this draft |
| --- | --- |
| Key | 64 lowercase hex, the canonical frame hash. |
| Bound | 4096 entries. |
| Clock | The node's own clock, in whole seconds. The clock is not a signature. |
| Expiry | Drop an entry 86400 seconds after it was first stored. |
| Overflow | At 4096, drop the oldest entry, then store the new one. |
| Hit | A hash that is still in the set is not forwarded again. |
| Miss after expiry | The frame may be forwarded again. The chain still applies `seq`, `prev_hash`, and `expected_tip`. |

Expiry does not accept a replay into a chain. A repeated `seq` is still `sequence replay`. A bad `prev_hash` is still `prev_hash does not match the previous frame`. A clock step does not rewrite a frame.

## Acks

An ack is the `ack` frame in [plane-p-frame.md](plane-p-frame.md). `packet_id` is the frame hash of the packet. The ack signer (`src_handle`) must be that packet's `dst_handle`. The ladder key is `(packet_id, signer)`. Levels stay `received`, then `verified`, then `stored`. The bridge does not forward an ack (`BRIDGE-PACKET-ONLY`). The ack record stores `levels` and does not store `frame_hash`, because the bridge never looks an ack up as a previous packet. The accepting node binds the ack to the packet record's `frame_hash`. A record whose `frame_hash` is not `packet_id` is not that packet.

The ack may leave on any carrier that transmits, including a different carrier from the one that carried the packet. It may arrive late. The sender matches `packet_id` and the Ed25519 signature under the ack's `public_key`. The arrival carrier is not part of the match. A late ack that passes those checks still counts. A late ack that fails them does not.

The sender keeps its own copy of the packet until `ack_level stored`, or until the operator drops the send. Dropping a send does not rewrite the chain. An ack that arrives after the seen-set entry expired is still an ack. The seen-set does not speak for the ladder.

A receive-only arrival uses this same ack. The ack's return carrier is one that transmits. If the sender has no such carrier yet, the ack waits. This draft does not invent a return radio.

## Chunks (photon QR and NFC)

`d2d_photon` framing in this contract is a QR sequence. The D2D photon row is camera and flash or LED. Local `qnsd` is not this flash path. One QR symbol carries at most 2953 bytes, the binary capacity of a version-40 symbol at error correction L. A smaller symbol is allowed. A chunk larger than 2953 bytes is refused.

`d2d_nfc` is a short-range tap. It uses the same chunk layout. The default cap is 128 bytes for the whole chunk, the LLCP default MIU. A larger MIU negotiated by the two radios may raise that cap. The cap is never a different checker. Absent NFC hardware is `QNM-RADIO-ABSENT`. A reader that is merely plugged in is `ARMED-when-HW` and is not a demonstrated tap.

Each chunk, QR or NFC, is:

| Field | Bytes | Role |
| --- | --- | --- |
| Magic | 4 | `AZN` then `0x01`. |
| `index` | 2 | Big-endian, from 0. |
| `total` | 2 | Big-endian, at least 1. `index` must be less than `total`. |
| `frame_hash` | 32 | SHA-256 of the whole raw frame. Every chunk in the sequence carries the same value. |
| `chunk_hash` | 32 | SHA-256 of this slice only. |
| `length` | 2 | Big-endian length of the slice. |
| slice | `length` | The next raw frame bytes. Not a rewrite. |

The header is 74 bytes. It is carrier framing. It is not a spine field. The receiver checks `chunk_hash`, concatenates slices in `index` order, and checks that the concatenation's SHA-256 equals `frame_hash`. Two chunks with the same index and the same `chunk_hash` are one chunk. The same index with a different `chunk_hash` is a refusal. A gap waits. After the whole-frame hash matches, the receiver runs the normal frame verify on those bytes. A hash match is not a substitute for the Ed25519 signature, `prev_hash`, or `expected_tip`.

Fountain codes are optional. This draft requires none and names no parameter set. If a later change adds one, the decoder's output must be the raw frame bytes, the whole-frame hash must match, and the normal verify must run. A fountain code is not a second verifier.

## Bluetooth

`d2d_bluetooth` is BLE GATT or RFCOMM. The D2D row arms when Bluetooth hardware is present (`ARMED-when-HW`) and refuses `QNM-RADIO-ABSENT` when it is absent. BlueZ presence is not a demonstrated hop. This draft does not claim a GATT service or an RFCOMM channel number. Those belong to the two-host proof.

BLE GATT chunks to the negotiated ATT payload, which is the ATT MTU minus 3 bytes. When no MTU exchange has happened, the cap is 20 bytes. The chunk header is 74 bytes, which is larger than that 20-byte payload, so the default write cannot carry a chunk. The hop refuses that write as oversize until an MTU exchange raises the payload to at least 74 bytes plus the slice. A frame that fits in the negotiated payload goes in one write. A larger frame uses the chunk layout above, and the cap applies to the whole chunk.

RFCOMM is a byte stream. It uses the serial framing in the next section, not the QR chunk. The bytes after reassembly are the raw frame.

A PC with only Bluetooth still syncs, once this carrier has a two-host proof. Until that proof, the row is NOT-READY. The sync is the same frame the LAN would have carried.

## Serial

`d2d_serial` is a byte stream on UART, RS-232, or USB-serial. Those three are one row. The framing is a length plus a hash:

| Field | Bytes | Role |
| --- | --- | --- |
| `length` | 4 | Big-endian unsigned length `N` of the raw frame. |
| frame | `N` | One whole spine frame. Not a slice. |
| `frame_hash` | 32 | SHA-256 of those `N` bytes. |

`N` above 65536 is oversize. The hop forwards nothing. A hash that does not match the `N` bytes is a failed verification and is not forwarded. The checker then runs on the `N` bytes alone. Absent UART, RS-232, or USB-serial hardware is `QNM-RADIO-ABSENT`. Present hardware is `ARMED-when-HW`. The row is NOT-READY.

## USB and SD card

`usb_drop` and `sd_card` are one path. The operator moves the file. `sd_card` is the offline card. `usb_drop` is the stick or any other file the operator carries, including the sneakernet outbox the QNM-WP bearer row already names. The format is `AZN-FILE-DROP-1.0`.

The file starts with one line of canonical JSON. Keys sort as `count`, `file_hash`, `v`. Separators are a comma and a colon. No extra whitespace. `v` is `AZN-FILE-DROP-1.0`. `count` is the number of frames. `file_hash` is SHA-256 of the raw frame bytes concatenated in order, without the length prefixes and without the per-frame hashes.

Correction 2026-12-17: the paragraph above stays as first published. A header whose keys are not exactly `count`, `file_hash`, and `v` is `FILE-DROP-HEADER`.

After that line, `count` records follow. Each record is the serial framing: 4-byte length, the raw frame, 32-byte frame hash. A reader checks each frame hash, then `file_hash`, then runs the normal verify on each frame. Bytes after the last record are trailing bytes. The reader refuses `FILE-DROP-TRAILING` and forwards nothing. A bad hash, a bad count, or a failed verify drops that file. The reader does not rewrite a frame inside it.

Caps: at most 64 frames, each at most 65536 bytes, and the file at most 1 MiB. Over that is oversize. A missing volume is `QNM-RADIO-ABSENT`. A volume that is present is `ARMED-when-HW`. Both rows are NOT-READY. The shelf attest for Plane C USB is a different file and stays out of this path.

## Other rows

`d2d_lan` is LAN-TCP. It is the first carrier a later qnm-node change may land. This repository does not send the frame. The pinned qnm-node sha still sends `QNS-PACKET-1.0` wrapping `FED-MESH-ENVELOPE-2`, as [drift-check.md](drift-check.md) already says. A TCP segment carries the raw frame bytes. If a segment is short, the receiver waits for the length from the serial framing, then verifies. LAN-TCP is not a different checker.

`d2d_wifi` is 802.11, including Wi-Fi Direct. Both modes move the raw frame. A channel-plane cite is not this hop. Absent radio is `QNM-RADIO-ABSENT`. Present radio is `ARMED-when-HW`. The D2D paper already says the Wi-Fi Direct exchange is not demonstrated.

`d2d_rf` is the cellular / ModemManager hop beyond Wi-Fi and Bluetooth. It is not `am`, `fm`, `xm_sdars`, or `sat_rx`. Those four stay sub-rows. The hop does not transmit on AM or FM. Absent radio is `QNM-RADIO-ABSENT`. An SDR on the bench does not make a band into this hop, and it does not make the hop a working exchange.

`plc` is a qnm-node via (`qnsd/vias/plc.py` on the pinned sha) and is outside this contract. It is not a carrier row, not a matrix column, and not a bearer name. Power-line bytes are not a forward.

## Security

| Risk | What this draft requires |
| --- | --- |
| Replay | The seen-set drops a second forward of the same frame hash. The chain still refuses a repeated `seq` and a bad `prev_hash` after the cache entry expires. |
| Reorder | A carrier may deliver out of order. The carrier does not sort and does not rewrite. The accepting node follows `prev_hash`. A gap waits. `expected_tip` does not move on a mismatch. |
| Relay injection | A bridge that inserts a frame must produce an Ed25519 signature under the claimed `src_handle`. The bridge does not hold that key. The next hop does not forward a failed signature. |
| Oversize | One frame is at most 65536 bytes. A file drop is at most 64 frames and 1 MiB. A QR chunk is at most 2953 bytes. An NFC chunk is at most its MIU, 128 bytes unless a larger MIU was negotiated. A BLE chunk is at most the ATT payload, 20 bytes unless an MTU exchange raised it. Bigger than the cap is refused before parse. |
| QR shoulder-surfing | A QR symbol is visible. The frame is cleartext. It carries handles, `seq`, hashes, `public_key`, and an Ed25519 signature. It does not carry a payload, a private key, or user content. A photograph reveals that frame and not a private key. This wire does not add ciphertext to hide the symbol. `decryption_complete` stays false. Who can see the symbol is an operator fact. This draft does not claim a screen lock. |
| BLE pairing | A bond is a property of the radio. It is not the Ed25519 check. A bond does not accept a frame. A missing bond does not reject a frame that verifies. A pairing that a bystander can observe does not weaken the signature check, and it does not replace it. |

## Readiness

LAN-TCP lands first, in qnm-node, in a later pull request. Every other row is NOT-READY until its own pull request. That pull request needs a two-host proof: two machines, the same frame bytes on both, the receiver's verify result, and a receipt. A fixture in one process is not that proof. This draft has no proof and no receipt.

| Carrier | Hardware | Absent | Readiness |
| --- | --- | --- | --- |
| `d2d_lan` (LAN-TCP) | A named interface. Not a hub. | No peer. The public door stays `FG-STUB`. | Lands first in qnm-node. Not sent from this repo. |
| `d2d_wifi` (Wi-Fi and Wi-Fi Direct) | `ARMED-when-HW` | `QNM-RADIO-ABSENT` | NOT-READY |
| `d2d_bluetooth` (BLE GATT or RFCOMM) | `ARMED-when-HW` | `QNM-RADIO-ABSENT` | NOT-READY |
| `d2d_rf` (cellular / ModemManager) | `ARMED-when-HW` | `REFUSE-without-HW` / `QNM-RADIO-ABSENT` | NOT-READY |
| `d2d_photon` (camera, flash or LED, QR) | `ARMED-when-HW` | `REFUSE-without-HW` / `QNM-RADIO-ABSENT` | NOT-READY |
| `d2d_nfc` | `ARMED-when-HW` | `QNM-RADIO-ABSENT` | NOT-READY |
| `d2d_serial` (UART, RS-232, USB-serial) | `ARMED-when-HW` | `QNM-RADIO-ABSENT` | NOT-READY |
| `usb_drop` | `ARMED-when-HW` when the volume is present | `QNM-RADIO-ABSENT` | NOT-READY |
| `sd_card` | `ARMED-when-HW` when the card is present | `QNM-RADIO-ABSENT` | NOT-READY |
| `am` | Receive-only. The bands note leaves the path switch on. Radio-presence false. This row does not transmit. | `QNM-RADIO-ABSENT` | NOT-READY |
| `fm` | Receive-only. The bands note leaves the path switch on. Radio-presence false. This row does not transmit. | `QNM-RADIO-ABSENT` | NOT-READY |
| `sat_rx` | Receive-only. The bands note leaves the path switch on. Radio-presence false. This row does not transmit. | `QNM-RADIO-ABSENT` | NOT-READY |
| `xm_sdars` | HELD. `enabled` false. `transmit` false. Radio-presence false. No spend. No SKU. | `QNM-RADIO-ABSENT`. The plan stays HELD. | NOT-READY |
| `satellite_relay` | HELD. `enabled` false. `transmit` false. Radio-presence false. No spend. No SKU. | `QNM-RADIO-ABSENT`. Paid terminals stay HELD. | NOT-READY |

## Invariants

- L0 is sidenet-first. A carrier is not a name resolver. `resolves_to_hub` stays false. A carrier never resolves to a hub. The hub fallback in [l0-resolution.md](l0-resolution.md) is not a packet hop.
- Cap-7 is not ICANN. `cap7_is_icann` stays false. `public_icann` stays false. `public_egress` stays false. `AZP-BEARER-REFUSE` for `icann` and `cap7-egress` stays as it is.
- `decryption_complete` stays false. The wire carries a digest. It does not decrypt.
- Remain-OFF is untouched.
- Paid satellite stays HELD. `satellite_relay` is not a purchase.
- The chain is hash-linked and tamper-evident. A relay that rewrites a frame breaks the Ed25519 signature. The next hop drops it.
- An Ed25519 signature is the only signature this wire has. This draft calls nothing else that.
- No row here is a working hop.
