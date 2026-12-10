# AZN-CAP7-TABLE-1.0

**Author:** Aziel Eliab
**License:** Apache-2.0

Exactly 7 names. Exactly 4 real: `azgrid`, `azcloak`, `azvault`, `azshift`. Exactly 3 decoy: `azbooth`, `azflag`, `azstandby`. `v` is `AZN-CAP7-TABLE-1.0`. `author` is Aziel Eliab. `license` is Apache-2.0. `cap7_is_icann` is false. `public_icann` is false. `public_egress` is false. Unknown keys are refused at the table, at a row, and at the slot object. A null row, a non-array `reserved` list, a getter on a row label, and a getter on an entries index are refused.

Exactly 2 public gateways: `azgrid` and `azbooth`. The other 5 need an AZnet pairing token and the azbrowser flag. That split is MirageGrid `docs/AZNET-CAP7-PAIR.md` at `ee6a2b790ef6734cedaacf06538839f2c7bbedfa`.

`resolves_to_hub` is false on every entry, including the real four. Aziel set that on 2026-12-10. The same false stamp is already what `aznet/sidenet.py` writes. MirageGrid `docs/CAP7-SHUFFLE-1.0.md` still says the real four resolve to the hub. The code stamp is `miragegrid/cap7_shuffle.py` `site_record`, line 431, at `ee6a2b790ef6734cedaacf06538839f2c7bbedfa`: `resolves_to_hub` is set from `real`. This contract does not edit that file. The AZ-domain rows in `az_domain_rows` (line 387) are a different table. Those rows set `cap7` false.

## Slots are not the decoys

Per-node `.aziel` slots stay separate: 4 reserved (`ae`, `corpus`, `godlock`, `hdj`) and 3 user-claimable. They never replace `azbooth`, `azflag`, or `azstandby`. `replaces_decoys` is false. Those slot rules are `AZN-NAME-1.0` in this repo. Factory labels claimed as `.aziel` names are still `RESERVED` there.
