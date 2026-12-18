"""Airlock Poison Gate — QNM-BUILD-1.0 §7.

Every ingress is scanned as raw bytes first. Poison is refused, not
interpreted. Forbidden live symbols (Lumen, Mandible, lattice_online,
mesh_complete) never become success tokens.

2026-12-17: a raw input that names ``lumen`` and parses as a Lumen egress
envelope is not refused by the marker sweep alone. It is admitted only
when the signed, scoped Lumen frame check passes against the gate the
caller configured on this APG (``lumen_gate``). With no gate, or when
that check refuses, the input is refused. Any other input that names
``lumen`` is still poison.
"""

from __future__ import annotations

import json
import re
from typing import Any

from qnm.boot import AUTHOR, FORBIDDEN_LIVE_SYMBOLS, SPEC, QNMRefuse

# Raw markers scanned before JSON parse. Case-insensitive.
_POISON_MARKERS = (
    "lumen",
    "mandible",
    "lattice_online",
    "mesh_complete",
    "account_resurrect",
    "account_restore",
    "account_create",
    "controller_hunt",
    "hunt_controller",
    "scorch_remote",
    "anon-broadcast/publish",
    "anon_broadcast_publish",
)

_POISON_RE = re.compile(
    "|".join(re.escape(m) for m in _POISON_MARKERS),
    re.IGNORECASE,
)

MAX_INGRESS_BYTES = 64 * 1024


class APG:
    """Refuse-first ingress gate. Does not interpret poison."""

    def __init__(self, lumen_gate: dict[str, Any] | None = None) -> None:
        self.refused: list[dict[str, Any]] = []
        # Caller-held Lumen pin and scope gate. Never read from the input.
        self.lumen_gate = dict(lumen_gate) if isinstance(lumen_gate, dict) else None
        self.lumen_result: dict[str, Any] | None = None

    def scan_raw(self, raw: bytes | str) -> None:
        if isinstance(raw, str):
            data = raw.encode("utf-8")
        else:
            data = raw
        if len(data) > MAX_INGRESS_BYTES:
            self._refuse("QNM-APG-POISON", "ingress too large")
        text = data.decode("utf-8", errors="replace")
        found = _POISON_RE.search(text)
        if found:
            marker = found.group(0).lower()
            others = [
                m.group(0).lower()
                for m in _POISON_RE.finditer(text)
                if m.group(0).lower() != "lumen"
            ]
            if marker == "lumen" and not others:
                from qnsd.spine.lumen_ingress import looks_like_lumen_ingress

            if marker == "lumen" and not others and looks_like_lumen_ingress(data):
                return
            self._refuse("QNM-APG-POISON", f"marker:{marker}")

    def admit(self, raw: bytes | str) -> dict[str, Any]:
        """Scan raw, then parse JSON. Poison never reaches the parser path."""
        self.lumen_result = None
        self.scan_raw(raw)
        if isinstance(raw, bytes):
            text = raw.decode("utf-8")
        else:
            text = raw
        if not text.strip():
            return {}
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            self._refuse("QNM-APG-REFUSE", "malformed")
        if not isinstance(payload, dict):
            self._refuse("QNM-APG-REFUSE", "object required")
        self._refuse_forbidden_values(payload)
        from qnsd.spine.lumen_ingress import is_lumen_envelope

        if is_lumen_envelope(payload):
            self.lumen_result = self.check_lumen(raw)
        return payload

    def check_lumen(self, raw: bytes | str) -> dict[str, Any]:
        """Run the signed, scoped Lumen frame check with the configured gate."""
        from qnsd.spine.lumen_ingress import check_with_gate

        result = check_with_gate(raw, self.lumen_gate)
        if not result.get("ok"):
            self._refuse(str(result.get("code") or "LUMEN-REFUSED"), str(result.get("reason") or ""))
        return result

    def _refuse_forbidden_values(self, payload: dict[str, Any]) -> None:
        for key, value in payload.items():
            if key in FORBIDDEN_LIVE_SYMBOLS or str(value) in FORBIDDEN_LIVE_SYMBOLS:
                self._refuse("QNM-APG-POISON", "forbidden live symbol")
            if key in ("views",) and payload.get("op") == "score":
                self._refuse("QNM-SCORE-NO-VIEWS", "score never reads views")

    def _refuse(self, code: str, detail: str) -> None:
        rec = {
            "ok": False,
            "refused": True,
            "code": code,
            "detail": detail,
            "interpreted": False,
            "spec": SPEC,
            "author": AUTHOR,
        }
        self.refused.append(rec)
        raise QNMRefuse(code, detail)
