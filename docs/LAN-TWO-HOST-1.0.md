# LAN-TWO-HOST-1.0 — two physical machines

**Author:** Aziel Eliab only
**Date:** 2026-10-24
**Status:** **planned** as an operator run. The software behind it is **partial**. This file is the procedure. It is not a result.
**Contract:** [PACKET-ADAPTER-1.0](PACKET-ADAPTER-1.0.md) · [THREAT-MODEL-1.0](THREAT-MODEL-1.0.md)
**License:** Apache-2.0

Phase 1 is **not done** until Aziel runs this on two independent
physical machines. CI cannot show that. A loopback session cannot
show that. The adapter keeps `live` false and `cross_host_proven`
false even after a real exchange. Those fields are not a stamp you
flip. The evidence is this procedure's receipts.

Do not bind `0.0.0.0`. Do not use the HTTP port 8891 for this. Do not
point the nodes at the same data directory. Do not call a relay.

## AZN-SPINE-FRAME-1.0 on two machines

This section is the operator procedure for spine frames. It is not a
result. CI runs a same-host rehearsal on `127.0.0.1` with two ports.
That rehearsal is the only place LAN TCP is labelled `READY`, and
only after a loopback socket exists. A configured host string with
no socket is not `READY`. It does not prove two machines. `live`
stays false. `decryption_complete` stays false. `cross_host_proven`
stays false until you run this and the receipts verify. Do not call
that run LIVE.

The contract pin is aznet `ec26b668a1e7c2fc47034864d4b0cd0b6d2e946c`
(the hardening on PR 19). The carrier papers are aziel-runtime
`52ccab1d6ccb3f87bafdb9a7b022425a2b6ba1ea`.

Note 2026-12-17: the paragraph above stays as published. The current
contract lock is aznet main `36ac7213535f4a566a34dd03f24abe53376bac90`
after #19 (`73e07a723722b3d0098af087c3f66a0eab23fa21`) and #20
(`36ac7213535f4a566a34dd03f24abe53376bac90`) merged. The carrier papers
pin is unchanged. Cap-7 is not ICANN. `.az` stays the internal mesh
suffix. `.aziel` stays the public index. Paid satellite and `xm_sdars`
stay HELD. `decryption_complete` stays false.

LAN TCP (`d2d_lan`) is the only implemented carrier. Wi-Fi and Wi-Fi
Direct, Bluetooth (BLE GATT and RFCOMM), cellular RF, photon and QR,
NFC tap, serial (UART, RS-232, USB-serial), USB file drop, SD card,
AM, FM, satellite receive, XM SDARS, and the satellite relay are
`NOT-READY`. Each of those needs its own two-host procedure later.
XM SDARS and `satellite_relay` stay HELD: `enabled` false, `live`
false, `transmit` false, no spend, no SKU. Receive-only rows do not
send. Paid satellite stays HELD. Cap-7 is not ICANN. Remain-OFF is
untouched.

### Install

On each machine, the same commit:

```bash
git rev-parse HEAD
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Keys

Each host generates its own key in its own data directory. The seed
stays on that disk, mode `0600`. Do not copy it. Do not commit it.
Do not type a key into this file or into git.

```bash
python scripts/spine_lan.py --data-dir "$HOME/qns-spine" init
python scripts/spine_lan.py --data-dir "$HOME/qns-spine" show > "$HOME/qns-spine-public.json"
```

`show` prints `handle` and `public_key` only. Copy the public JSON to
the other machine on a channel you already trust. Confirm the two
handles differ.

### Firewall and port

Pick a port that is not 8891. The examples use 8896. On B, allow only
A's address:

```bash
sudo ufw allow from 192.168.1.10 to any port 8896 proto tcp
```

Do not open the port to the world. Do not bind `0.0.0.0`. `--bind`
must be a literal sidenet IPv4 address. `foo.az`, `dns.google`, and
`8.8.8.8` are refused before any socket call. A hub hostname such as
`aziel-runtime.vibelock.workers.dev`, and an ICANN name such as
`example.com`, are refused before any connect.

### Start

On B (`192.168.1.20`):

```bash
python scripts/spine_lan.py --data-dir "$HOME/qns-spine" listen \
  --bind 192.168.1.20 --port 8896 \
  --peer-card /path/to/a-public.json \
  --accept-timeout 30 \
  --expected-tip 0000000000000000000000000000000000000000000000000000000000000000
```

On A (`192.168.1.10`), after B is listening:

```bash
python scripts/spine_lan.py --data-dir "$HOME/qns-spine" send \
  --bind 192.168.1.10 \
  --address 192.168.1.20:8896 \
  --card /path/to/b-public.json \
  --text 'lan-two-host' \
  --expected-tip 0000000000000000000000000000000000000000000000000000000000000000
```

`--expected-tip` is required on `listen` and on `send`. There is no
default. The first frame uses 64 zero hex as `prev_hash` and as
`expected_tip`, and you pass that value yourself. A frame without
`expected_tip`, or with a tip that is not B's current tip, is refused
and B's tip stays where it was. Omitting the flag exits with
`EXPECTED-TIP-REQUIRED`.

`listen` requires `--peer-card`. Without it the command exits with
`PEER-CARD-REQUIRED` and does not accept a frame. The card is the
only sender B will accept.

### Expected output

Readiness on these commands is `UNPROVEN`, not `READY`. `READY` is
only the same-host rehearsal. Every line has `"live": false` and
`"decryption_complete": false`.

B's first line is the listen banner:

```json
{"ok": true, "readiness": "UNPROVEN", "live": false, "decryption_complete": false, "bind": "192.168.1.20", "port": 8896, "accept_timeout": 30.0}
```

After the frame, B prints one hash-linked step receipt. A prints one
too. Hashes differ on every run because each host generated its own
key. Compare the fields, not a sample hash from another machine.

| Field | Pass |
| --- | --- |
| `ok` | true |
| `step` | `listen` on B, `send` on A |
| `readiness` | `UNPROVEN` |
| `live` | false |
| `decryption_complete` | false |
| `prev_hash` | 64 zero hex on the first receipt |
| `record_hash` | 64 lowercase hex |
| `sig` | present (Ed25519 over the receipt body) |
| `frame_hash` | the same 64 hex on A's send receipt and B's listen receipt |

A refusal is `"ok": false` plus a `reason`. A missing or stale
`expected_tip` says `expected_tip is required` or `expected_tip does
not match`. A bad ack hash says `packet is not in the chain`. A bad
ack signer says `ack signer is not the destination`. Parser refusals
use `DUPLICATE_JSON_KEY`, `UNSAFE_INTEGER`, `NONCANONICAL_NUMBER`,
`MALFORMED_JSON`, or `JSON_DEPTH`.

### Receipts

On each host:

```bash
python scripts/spine_lan.py --data-dir "$HOME/qns-spine" receipts
```

That prints `spine/receipts.jsonl` and `spine/refusals.jsonl` from
that data directory. Copy both files from both hosts. A pass is:

- A's `frame_hash` equals B's `frame_hash`
- each file's `prev_hash` matches the previous `record_hash` (64
  zeros for the first)
- each `sig` verifies with that host's `public_key`
- `live` is false and `decryption_complete` is false on every line
- readiness is `UNPROVEN`, not `READY`

A fail is a broken `prev_hash`, a signature that does not verify, a
different `frame_hash` on the two hosts, `"ok": false` on the send or
the listen receipt, or a connect to a hub or an ICANN name.

The same-host command `python scripts/spine_rehearsal.py` prints one
hash-linked receipt per step, including refusals. A zero exit there
is the rehearsal. It is still one machine.

`listen` waits at most `--accept-timeout` seconds (default 30) for
one peer. `--peer-card` is required. B accepts only that sender, and
only a frame whose `dst_handle` is B. A numeric address such as
`134744072` or `0x8080808` is the same address as `8.8.8.8` and is
refused. `.az` is an internal Cap-7 mesh suffix, including a name
with a trailing dot. Azerbaijan holds that string as an ICANN ccTLD,
so this node never sends a `.az` lookup to system DNS. The public
index form is `.aziel`. Cap-7 is not ICANN. 6to4 (`2002::/16`),
Teredo (`2001:0::/32`), and IPv4-mapped addresses are not sidenet
targets.

The accept chain is stored at `spine/chain.json` in the data directory
and reloaded when the process starts again. The file mode is `0600`.
It has no hash link and is not authenticated. A local writer who
deletes or replaces that file resets the tip. The next process then
accepts a replay of a frame this data directory had already accepted.
That is a known limit. `0600` keeps other accounts from reading the
file. It does not stop the account that owns the directory.

Pass the tip from the last receipt as `--expected-tip`. The zero tip
is only for a chain that has not accepted a frame. `send` stores the frame on this data directory's chain before it
opens a socket. A frame that does not link is not transmitted. `send`
uses the next `seq` from that chain. `--seq` overrides that. A second
packet is not seq 1. `--seq` below 1 is refused. The
bridge forward-dedup set is separate. It lives in that process, stops
at 1024 hashes, and does not drop older ones. A restart forgets which
hashes were forwarded. The refusal log stops at 1024 records and
answers `REFUSAL-LOG-FULL`. Each stored refusal line has an Ed25519
signature over the body that was written. `verify_all` checks that
signature and the hash link.

The vendored copy under `vendor/aznet-contract` is the contract
directory only. Its node tests expect the aznet repository layout
(`node --test contract/test/*.test.mjs` from that repo, including
`aznet.names`). They are not run from this checkout. The Python pin
test checks the vendored bytes.

## Packet adapter on two machines

The steps below are the earlier QNS-LAN packet adapter. They are a
different socket from the spine frames above. They are also unproven
until two machines run them. `live` stays false.

## What you need

- Two machines on the same LAN. Different OS users are not enough if they share one kernel and one disk.
- This repo at the same commit on both. Record `git rev-parse HEAD`.
- Python 3.10+ and `pip install -e ".[dev]"`.
- Each machine's own data directory, empty at the start.
- An interface address you choose, for example `192.168.1.10` on A and `192.168.1.20` on B. Not `0.0.0.0`. Not a public address. Not `192.0.2.0/24` and not `198.18.0.0/15`.
- Linux for a non-loopback bind. The assigned-address check reads `/sys/class/net` and `SIOCGIFADDR`. macOS and Windows fail closed and can bind only with the explicit loopback opt-in, which is still not a two-host proof and still leaves `live` false.

The CLI is `python scripts/qns_lan.py`. It imports `qnm` before
`qnsd`. `python -m qnsd.lan` hits a pre-existing import cycle and is
not the entry point.

## Steps

1. **Distinct roots.** On each machine:

```bash
git rev-parse HEAD
python scripts/qns_lan.py --data-dir "$HOME/qns-lan" init
python scripts/qns_lan.py --data-dir "$HOME/qns-lan" show > "$HOME/qns-public.json"
```

`show` prints the public card, the certificate PEM, the cert sha256,
and `machine_id`, a salted SHA-256 of `/etc/machine-id` when that file
is present. It does not print the raw machine-id or the private key.
It does not invent an id when the file is missing.
Confirm the two handles differ and the two `key_id` values differ.
`key_id` is the SHA-256 of the signing public key. The 11-character
handle is not the pin. Copy `qns-public.json` to the other machine
(USB or an already trusted channel). Record both handles, both
`key_id` values, both `cert_sha256` values, both `machine_id` values,
and both commit ids in your notes.

Replacing a peer's key is `peer-rotate`. The new card file is that
peer's new `show` output. The rotation file is a `QNS-CARD-ROTATE-1`
statement signed by the previous signing key. A card that only
reuses the old handle is refused.

2. **Pin, then listen.** On B, bind only B's LAN address:

```bash
python scripts/qns_lan.py --data-dir "$HOME/qns-lan" peer-add \
  --card-file /path/to/a-public.json --address 192.168.1.10:9
python scripts/qns_lan.py --data-dir "$HOME/qns-lan" listen \
  --bind 192.168.1.20 --port 8894
```

The `9` on A's address is only the approved source host. The match is
the IP, not that port. On A:

```bash
python scripts/qns_lan.py --data-dir "$HOME/qns-lan" peer-add \
  --card-file /path/to/b-public.json --address 192.168.1.20:8894
```

3. **Small packet.** On A:

```bash
python scripts/qns_lan.py --data-dir "$HOME/qns-lan" send \
  --to 'HANDLE_OF_B' --text 'two-host-small'
python scripts/qns_lan.py --data-dir "$HOME/qns-lan" verify
```

On B, `verify` must say `"ok": true` and `"live": false`. Open the
one inbox file under `data/lan/inbox/` and check `packet_id` equals
the photon's `photon_id`, `payload_hash` matches the send result, and
the hop receipt's `prev` is 64 zeroes for the first receipt. `verify`
checks the receipt hash, the predecessor, and the signature.

4. **Larger than one fragment.** Stop B's listener. Start a sender
that uses a small fragment cap (the CLI default is 4096; a reviewer
can call `LanNode(..., max_fragment_bytes=300)` as
`tests/test_lan_transport.py` does) and send a payload over 300 bytes.
B's send log line `fragment_count` must be greater than 1. Inbox
bytes must match. Logs must not contain the payload text.

5. **Relay off.** On both machines, before the next send:

```bash
python - << 'PY'
import os
import qnm
from qnsd.lan.node import LanNode
node = LanNode(os.path.expanduser("~/qns-lan"), enabled=True)
assert node.relay_contacts == 0
assert node.relay_urls == ()
print({"relay_contacts": 0, "live": False})
PY
```

Send another small packet. It must still store. No relay URL is contacted.

6. **Disconnect, queue, restart.** Stop B's listener. On A, send two
texts. Both results are `temporary` / `QNS-LAN-UNAVAILABLE`. Stop the
A process. Start it again with the same `--data-dir`. Start B's
listener on the same address. On A:

```bash
python scripts/qns_lan.py --data-dir "$HOME/qns-lan" flush
```

Both results must be `ack_level` `stored` and `live` false. B's inbox
has both packet ids. Receipts still verify.

7. **Replay, reorder, tamper, duplicate, expire, fork.** Use the same
data roots. Expected outcomes, which CI already checks on loopback
and which this step repeats on the LAN:

| Case | Expected |
| --- | --- |
| Same payload again | `stored`, same `packet_id`, no second seq, no second inbox file |
| Second packet delivered before the first | `FED-GAP`, temporary, not stored. After the first is stored, the second stores |
| Earlier packet already sealed, then permanently refused | The later packet keeps that `prev`. Each attempt is `FED-GAP` (temporary) until the retry budget becomes `QNS-LAN-RETRY`. The first refusal does not drop the later packet, and it does not rewrite `prev` |
| Flipped signature | `QNS-LAN-REFUSED`, security, empty inbox |
| `expiry_utc` in the past, re-signed | `QNS-LAN-EXPIRED`, permanent, security |
| Same `packet_id`, different `payload_hash` | `QNS-LAN-FORK`, security |
| Peer pin revoked | `QNS-LAN-REVOKED`, security. No lower route |

8. **Export.** On each machine:

```bash
python scripts/qns_lan.py --data-dir "$HOME/qns-lan" verify > verify.json
sha256sum data/lan/receipts.jsonl data/lan/seq.jsonl verify.json
```

Run that from the data directory, or pass full paths. Copy `verify.json`
and the hashes into the notes. Confirm `"live": false` on every line.
Confirm the payload text is absent from `data/lan/log.jsonl` and from
`data/lan/receipts.jsonl`. Repeat from a clean checkout at the same
commit if you are the second reviewer.

## Optional pytest hook

On the sender, with B already listening and the peer file in place:

```bash
export QNS_LAN_TWO_HOST=1
export QNS_LAN_DATA="$HOME/qns-lan"
export QNS_LAN_PEER_FILE=/path/to/b-public.json
export QNS_LAN_PEER_ADDRESS=192.168.1.20:8894
python -m pytest -o addopts= -q tests/test_lan_two_host.py
```

Leave `QNS_LAN_TWO_HOST` unset in CI. The send skips. The honesty
checks in the same file still run. A pass still does not set `live`.

`show` on B writes `machine_id` into `b-public.json`. That value is
`SHA-256(b"qns-lan-host-v1" || /etc/machine-id)`, not the raw file.
The sender compares it with the same hash of its own machine-id. The
test then reports:

| What you observed | `same_machine` | `second_device` |
| --- | --- | --- |
| Peer address is loopback | true | false |
| The two `machine_id` values match | true | false |
| The ids differ, the address is not loopback, and the packet was stored | false | true |
| Either id is missing, and the address is not loopback | false | false |

`second_device` stays false when the id is missing. That is not a
second computer. Set `QNS_LAN_EXPECT_SECOND=1` on the sender only
when you want the test to fail unless those ids differ. You can pass
`QNS_LAN_MACHINE_ID` and `QNS_LAN_PEER_MACHINE_ID` instead of the file
field. Do not copy one machine's id onto the other to make the flag
true.

```bash
export QNS_LAN_TWO_HOST=1
export QNS_LAN_EXPECT_SECOND=1
export QNS_LAN_DATA="$HOME/qns-lan"
export QNS_LAN_PEER_FILE=/path/to/b-public.json
export QNS_LAN_PEER_ADDRESS=192.168.1.20:8894
python -m pytest -o addopts= -q tests/test_lan_two_host.py
```

## Not this procedure

BLE, NAT traversal, optical links, adaptive multipath, and RF bands
are out of this phase. Do not treat a green CI run as this procedure.

## Addition 2026-12-17

UDP multicast discovery sits beside the LAN-TCP path. The group is the
numeric address `239.192.42.1` and the port is `47891`. A name, including
a `.az` name, is refused before any system resolver call. `AI_NUMERICHOST`
is the only lookup used for that group. Public and ICANN targets stay
refused. A beacon is presence and a tip hash. Discovery does not set
readiness to READY, does not set `live`, and is not a two-host proof.

