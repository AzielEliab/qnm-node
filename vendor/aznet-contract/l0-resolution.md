# AZN-L0-ORDER-1.0

**Author:** Aziel Eliab
**License:** Apache-2.0

L0 is both the AZnet sidenet and the hub sites / FragGate path. Resolution tries the sidenet first. When the sidenet is down or not up yet, it uses the hub sites / FragGate path. The check is a pure function. It does not open a socket.

Cap-7 names do not use that fallback. On a Cap-7 answer the field is `cap7_resolves_to_hub`, and it stays false. The hub fallback does not use that field. Its `answer_scope` is `hub-sites-fraggate`, and the answer carries a receipt whose `receipt_hash` is the four-field hash of the fallback.

A Cap-7 decoy (`azbooth`, `azflag`, `azstandby`) is marked `decoy: true`. `azflag`, `azstandby`, `azcloak`, `azvault`, and `azshift` also set `pairing_required` and refuse until `paired` is true. `azgrid.az.aziel` is refused. A query is one label, `label.az`, or `label.aziel`. The query is checked with NFKC. If that form is not the same string, the name is refused. It is not stripped into a hub name. After validation the label contains only `[a-z0-9-]`. The dots are separators, not part of the label. BOM, NBSP, tab, newline, zero-width characters, and other space are refused, not trimmed. Non-ASCII is refused, including a Kelvin sign and other look-alikes. A look-alike does not fall back to the hub, and it does not make `cap7_resolves_to_hub` true. `xn--` labels are refused. Arrays and other non-strings are refused. They do not fall back to the hub and they do not get a receipt.

Correction 2026-12-17: `.az` stays inside the Cap-7 mesh. `.aziel` is the public mesh name.

The fallback receipt records the validated name, not the raw query. A suffix that was present stays in that name, so `garden.az` and `garden.aziel` do not share a `receipt_hash`. A bare label stays the label. The `label` field on the answer is only the left-hand label. The receipt is hash-linked, unsigned. No key is stored for it. A caller may pass a `sign` function; the hook return is kept as `hook_sig` and the linkage label stays `hash-linked, unsigned`. `prev_hash` on it is the caller-supplied `prevHash` when that value is 64 lowercase hex, otherwise 64 zero hex. `receipt_hash` is a separate four-field hash. A label is at most 63 characters. 64 is refused.

Correction 2026-12-17: Paid satellite stays HELD.

| Order | Path | When |
| --- | --- | --- |
| 1 | `aznet-sidenet` | The sidenet is up. |
| 2 | `hub-sites-fraggate` | The sidenet is down or not up yet. |
| none | `cap7` | A Cap-7 label. No hub fallback. |

## What the code does today

This order is not implemented in this repo. `docs/AZN-SIDENET-1.0.md` still says L0 is the public FragGate path, and the mesh layer sits beside it. `AzielEliab/aziel-runtime` `docs/designs/ORIGIN-CUTOVER-1.0.md` at `2f916f747bcf273b84ae63cf449e6db530c449f6` calls L0 the existing AZNet side-net. `docs/designs/FED-MESH-1.0.md` calls L0 the public path. This file records the 2026-12-10 order. It does not change `aznet/sidenet.py`.
