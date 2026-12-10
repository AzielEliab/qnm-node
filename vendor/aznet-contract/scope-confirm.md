# AZN-SCOPE-CONFIRM-1.0

**Author:** Aziel Eliab
**License:** Apache-2.0

Any operation that mutates state is gated by a scope tier and an explicit confirm. That is the lesson of aziel-runtime pull request 402 (`cursor/tool-scope-rib066-b7dd` at `05821e0cc740c17c5bf75c29ec77486c5d7a3945`). That pull request was still an open draft on 2026-12-10. It is not on runtime `main` at `2f916f747bcf273b84ae63cf449e6db530c449f6`. This contract copies the gate. It does not claim the runtime already enforces it on main.

| Scope | May mutate |
| --- | --- |
| `read_only` | No. Refusal `TOOL-OUT-OF-SCOPE`. |
| `low_risk_write` | Only when `confirm` is the boolean `true`. |
| `high_risk` | Only when `confirm` is the boolean `true`. |

The strings `"true"` and `"yes"`, and the numbers `1` and `"1"`, do not confirm. Missing or non-boolean confirm refuses `CONFIRM-REQUIRED` and writes nothing.

`cost_incurring` refuses `COST-HELD` even when confirm is true. Paid satellite stays HELD. No spend.

Accepting a frame into a chain is a mutation. Checking a signature is not.
