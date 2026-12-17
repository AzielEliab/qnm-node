# NO-REWRITE-1.0

**Author:** Aziel Eliab only
**Companion:** [NO-LIE-1.0](NO-LIE-1.0.md) · [COLD-COPY-1.0](COLD-COPY-1.0.md) · [QNM-BUILD-1.0](QNM-BUILD-1.0.md)
**License:** Apache-2.0
**Date:** September 2026

Public identity is **Aziel Eliab** only.

Keep no-lie, split-the-wires, cold-copy, and die-with-the-pull.

## Locked law

### No rewrite key

There is **no rewrite key**. No operator, admin, or identity key
authorizes rewriting a published tip. Aziel Eliab is the author, not a
rewrite authority. `rewrite_key` / `apply_rewrite_key` refuse
(`QNM-NO-REWRITE-KEY`).

### Published tip is immutable

A tip announced after own verify is **published**. `rewrite` /
`mutate` of that tip refuse (`QNM-NO-REWRITE`). Chain and receipts stay
append-only. There is no silent edit that keeps the old hash.

Chain load recomputes each record and refuses when the stored hash
does not match, including the tip hash of the last record
(`QNM-CHAIN-TIP`). Each `prev` must equal the previous record's hash,
the first `prev` must be 64 zeros, and `seq` must be an int equal to
its position. A replaced `data/chain/node.jsonl` whose records
recompute and whose tip matches the last record is loaded.
Truncation (tail deletion) is a disclosed limit: `Chain` does not keep a tip or a count outside that file,
so a shorter file that still recomputes is not detected here.
Two `Chain` instances on one root do not fork the file. `append` holds an exclusive lock and refuses when the file no longer matches this instance (`QNM-CHAIN-WRITER`). A file forked by an older concurrent writer still refuses to load (`QNM-CHAIN-TIP`). Repair does not modify that file. `fork_prefix` returns the leading records whose prev links and hashes still recompute. Write those bytes to a new chain file. The forked tail stays in the old file.
A chain record that is too deeply nested, or an integer past the conversion limit, also refuses (`QNM-CHAIN-TIP`) rather than raising `RecursionError` or `ValueError`.

### Copies not all on one tunnel

Replicas must not concentrate on a single tunnel. A tunnel pull must
not erase every copy. `one_tunnel` / `all_on_tunnel` and placing every
replica of a tip on one tunnel host refuse (`QNM-NO-ONE-TUNNEL`).
Named hosts remain; this is not a VPN.

## Close tests

- `rewrite` / `mutate` of a published tip refused.
- `rewrite_key` refused even when the caller is the author identity.
- Chain `rewrite` / `mutate` refused; tip unchanged; receipts still hash.
- Three named replicas refuse concentration onto one tunnel.
- `one_tunnel` / `all_on_tunnel` refused.
- Local + mesh-vault + reader still allowed (not one tunnel).

Specified 2026-09-14. Author: Aziel Eliab only.
