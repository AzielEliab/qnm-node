# AZnet spine contract

**Author:** Aziel Eliab
**License:** Apache-2.0
**Date:** 2026-12-10
**Wire:** `AZN-SPINE-FRAME-1.0`

This directory is an additive design source. It does not change the hash ledger, the name resolver, or any existing test. `payload`, `keys`, and `user_content` stay absent. `decryption_complete` stays false. Paid satellite stays HELD. Cap-7 is not ICANN. This contract does not read or change the Remain-OFF set in `AzielEliab/aziel-runtime` `docs/designs/REMAIN-OFF-BY-DESIGN-2026-09-10.md`.

Nothing here turns a bearer on. Relay opt-in defaults off. One bootstrap address is needed. NAT peers fall back to relays. Hole punch stays off (`FED-MESH-NAT-REFUSE` in runtime `docs/designs/FED-MESH-1.0.md`).

| Piece | Spec | Schema |
| --- | --- | --- |
| Node manifest | [node-manifest.md](node-manifest.md) | [node-manifest.schema.json](node-manifest.schema.json) |
| Cap-7 table | [cap7-table.md](cap7-table.md) | [cap7-table.schema.json](cap7-table.schema.json) |
| Receipt envelope | [receipt-envelope.md](receipt-envelope.md) | [receipt-envelope.schema.json](receipt-envelope.schema.json) |
| L0 order | [l0-resolution.md](l0-resolution.md) | [l0-resolution.schema.json](l0-resolution.schema.json) |
| Plane P frame | [plane-p-frame.md](plane-p-frame.md) | [plane-p-frame.schema.json](plane-p-frame.schema.json) |
| Carriers | [carriers.md](carriers.md) | draft text, no schema |
| Scope and confirm | [scope-confirm.md](scope-confirm.md) | [scope-confirm.schema.json](scope-confirm.schema.json) |
| Vault layer | [vault-layer.md](vault-layer.md) | [vault-handoff.schema.json](vault-handoff.schema.json), [vault-tier.schema.json](vault-tier.schema.json), [vault-receipt.schema.json](vault-receipt.schema.json) |
| Drift check | [drift-check.md](drift-check.md) | [pins.json](pins.json) |

Checks: `node --test contract/test/*.test.mjs` from the repo root, then `node contract/drift-check.mjs`. No network.
