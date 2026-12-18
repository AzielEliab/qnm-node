# LUMEN-INGRESS-1.0

**Author:** Aziel Eliab
**License:** Apache-2.0
**Date:** 2026-12-17
**Status:** NOT-READY

This note is an addition. It does not change the vendored contract,
`vendor/aznet-contract`, or `qnsd/spine/contract_pin.json`. It matches
the public vault-layer contract `AZN-VAULT-LAYER-1.0` (aznet #21) and
the settled egress signing rule in lumen #40. It holds no Lumen source,
no Lumen key, and no secret.

## What changed

Before this note, any ingress that named `lumen` was refused by the
Airlock Poison Gate, a chain append of kind `Lumen` was refused as a
forbidden live symbol, and the FragGate stub ops `lumen` and
`lumen_hook` were stub refusals.

Those paths now run one signed, scoped Lumen frame check
(`qnsd/spine/lumen_ingress.py`). Every other input that names
`lumen` is still poison. `Mandible`, `lattice_online`, and
`mesh_complete` are unchanged.

## The check

Lumen to AZnet is egress of an `AZN-SPINE-FRAME-1.0` frame. The frame
is accepted only when all of these hold:

- the direction is Lumen to AZnet (`lumen_to_aznet` or
  `lumen-to-aznet`) and the Mirage door is not reversed
- the strict parser accepts the bytes
- the frame carries an Ed25519 signature. lumen #40 labels an egress
  with no signing seed `hash-linked, unsigned`. That frame is refused
  `LUMEN-UNSIGNED`
- the spine checker accepts the frame
- `public_key` equals the caller-supplied pin
- the scope is `low_risk_write` or `high_risk`, and `confirm` is
  boolean `true`

The pin and the scope gate come from the caller. They are never read
from the frame or the envelope. The pin is not a file in this repo.

The input may be the Lumen egress envelope (`egress`, `spine.body`,
`spine.sig`) or a bare spine frame. A bare frame needs the caller to
pass the direction.

## Refusals

| Code | When |
| --- | --- |
| `AZN-VAULT-DOOR-REVERSAL` | Direction is not Lumen to AZnet, or the Mirage door is reversed. |
| `AZN-VAULT-LUMEN-KEY-UNPINNED` | The caller supplied no pin. |
| `AZN-VAULT-LUMEN-KEY-MISMATCH` | The frame key is not the pin. |
| `LUMEN-UNSIGNED` | The egress is `hash-linked, unsigned`, or `sig` is missing. |
| `LUMEN-TAMPERED` | `spine.canonical_utf8` or `spine.frame_hash` does not match the frame. |
| `AZN-VAULT-STATUS` | The envelope status is not `NOT-READY`. |
| `AZN-VAULT-LUMEN-ENCRYPT-CLAIM` | The envelope claims Lumen encrypted the bytes. |
| `TOOL-OUT-OF-SCOPE` | Scope is missing, `read_only`, or unknown. |
| `CONFIRM-REQUIRED` | `confirm` is not boolean `true`. |
| `COST-HELD` | `cost_incurring` is not boolean `false`. |
| `MALFORMED_JSON`, `DUPLICATE_JSON_KEY`, `NUL` | Strict parser refusal. |
| spine reasons | Passed through, for example `signature does not verify` and `sequence replay`. |

## Where it runs

- APG (`qnm/apg.py`, and the qnsd wrapper): a Lumen envelope is checked
  against `APG.lumen_gate`. With no gate it refuses
  `AZN-VAULT-LUMEN-KEY-UNPINNED`.
- Node ingress (`qnm.node.Node.ingress`, `qnsd.node.Node.ingress`):
  a verified Lumen frame stops at the check. It is not read as a node
  op, it does not become a photon, and it is not stored there.
- Chain (`qnm/chain.py`, `qnsd/chain.py`): `append("Lumen", envelope,
  lumen_gate=gate)` stores kind `lumen_ingress` with the frame hash.
  The stored kind is never the live symbol. Without a gate, kind
  `Lumen` is still refused `QNM-APG-POISON`.
- FragGate shape (`fraggate_lumen_ingress`): a local call for ops
  `lumen` and `lumen_hook` runs the check. Other ops stay `FG-STUB`.
  The hosted FragGate Worker is not changed here.

## Readiness

Status stays `NOT-READY`. `live` and `decryption_complete` stay
false. A passed check is not delivery and does not open the vault. The
four carrier methods `discover`, `plan_bluetooth`, `plan_rf`, and
`plan_photon` are unchanged. `xm_sdars` and `satellite_relay` stay
HELD.
