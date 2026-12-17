# Local pin check

**Author:** Aziel Eliab
**License:** Apache-2.0

`AZ-LOCKSTEP-1.0` exists at `AzielEliab/aziel-runtime` `docs/LOCKSTEP.md` (`2f916f747bcf273b84ae63cf449e6db530c449f6`). This script does not read that file, does not diff its key names, and does not import `src/lockstep/consumer.js`. It checks local pins only.

[pins.json](pins.json) is the reviewed anchor. It is not hashed, because it holds the hashes. `files` is SHA-256 of each contract file, each file under `test/`, and `.github/workflows/contract.yml`. JSON is hashed as canonical bytes from a parser that rejects duplicate keys. Other files are hashed as raw UTF-8. The script recomputes each digest and fails closed when one differs, when a pin is missing, when a pin is all zeros, or when JSON repeats a key. A feature is `required` or `gap`. A missing `required` marker is missing wiring. A `gap` is reported and is not deleted. The script does not rewrite a pin and it does not open a socket.

Pinned commits, read on 2026-12-10:

| Repo | SHA |
| --- | --- |
| qnm-node | `73c442fec0b106008f905777e62b9d7c8df6ec6a` |
| miragegrid | `ee6a2b790ef6734cedaacf06538839f2c7bbedfa` |
| azbrowser | `da254b7425872d9e7d585fd34d352a474b44fc5d` |
| azieltether | `69cada3f614801ae317ef930c30d52d0e38c6e8f` |

Gaps at those commits: qnm-node does not send `AZN-SPINE-FRAME-1.0`; azbrowser and azieltether have no spine frame; `docs/CAP7-SHUFFLE-1.0.md` still stamps `resolves_to_hub` true for the real four.

Required markers from [carriers.md](carriers.md) are `AZN-CARRIERS-1.0`, `d2d_nfc`, `d2d_serial`, and `sd_card`. A missing one is missing wiring. Those rows stay NOT-READY.

`AZN-VAULT-LAYER-1.0` is a required local marker. It is an interface. Status is NOT-READY. Lumen custodial code is not imported. That gap stays in the pin and is not deleted. `COLD-MULTI-SHELF` still requires at least 3 independent shelves. This contract does not count the vault as a shelf.
