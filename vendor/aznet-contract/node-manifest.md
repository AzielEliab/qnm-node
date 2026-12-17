# AZN-NODE-MANIFEST-1.0

**Author:** Aziel Eliab
**License:** Apache-2.0

A node manifest names one Ed25519 public key and the `#handle` derived from it. Bearers default off. `relay_opt_in` is false. Paid satellite stays HELD and `satellite_spend` is false. `decryption_complete` stays false. `dns` and `registers_tld` are false. `cap7_is_icann`, `public_icann`, and `public_egress` are false.

Correction 2026-12-17: the paragraph above stays as published on main `73e07a723722b3d0098af087c3f66a0eab23fa21`. The current bearer names are `lan`, `wifi`, `bluetooth`, `rf`, `photon`, `nfc`, `serial`, `usb`, `sd`, `am`, `fm`, `sat_rx`, `xm`, and `satellite`. `am`, `fm`, and `sat_rx` are receive-only. `xm` and `satellite` stay off. A manifest written before those five carrier rows names the earlier 9: `lan`, `wifi`, `bluetooth`, `rf`, `photon`, `am`, `fm`, `xm`, and `satellite`. That exact set still checks, with `legacy_bearers` true. The five added names are absent on it, not on. Any other set is refused.

## Handle

Same derivation as `aznet/names/codec.py` `handle_from_public` and `qnm/fedmesh/wire.py` `handle_from_pubkey` (qnm-node `73c442fec0b106008f905777e62b9d7c8df6ec6a`, lines 163–183):

1. SHA-256 the raw 32-byte Ed25519 public key.
2. Read that digest from the high end, MSB first.
3. Emit 11 Crockford symbols (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, no I, L, O, or U), 5 bits each. That is the first 55 bits.
4. Prefix `#`.

Published test vector in `tests/vectors/azn-name-1.0.json`: seed `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20` produces public key `ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ` and handle `#CPV0CWYPXP4`. That seed is a test vector, not a production key.

## Limits

One bootstrap address is needed (`one bootstrap address` in the pin). Paid satellite stays HELD (`paid satellite stays HELD` in the pin). The example uses `bootstrap.example.invalid:8894` (the port matches qnm-node `DEFAULT_PORT` in `qnsd/lan/contract.py`). NAT hole punch stays off. NAT peers fall back to relays, and the relay stays opt-in, default false. A node with no relay opt-in and no reachable peer does not pretend the packet moved.

Turning a bearer or a relay on is a mutation. It needs a scope tier and boolean `confirm`, and this manifest does not do it. See [scope-confirm.md](scope-confirm.md).
