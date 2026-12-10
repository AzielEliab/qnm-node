"""Any-to-any store-and-forward.

Every hop verifies the frame before a carrier is asked to send. The
frame is stored and its hash is marked seen only after that send
succeeds. A failed send leaves the chain where it was, so a retry
forwards again.

``seen`` is process memory. A restart forgets it. That replay state
is volatile. It is capped so a long run cannot grow it without bound.
"""

from __future__ import annotations

import copy
from typing import Any

from qnsd.spine.carrier import CARRIER_HELD, CARRIER_NOT_READY, NOT_READY, RECEIVE_ONLY, Carrier, CarrierError
from qnsd.spine.codec import AUTHOR
from qnsd.spine.frame import accept_frame_bytes, verify_frame
from qnsd.spine.strict import parse_ingested

FLAGS = {"enforce_verify_before_forward": True, "enforce_seen_after_send": True}
SEEN_MAX = 1024


class Bridge:
    def __init__(self, carriers: dict[str, Carrier], chain: dict[str, Any], *, seen_max: int = SEEN_MAX) -> None:
        self.carriers = carriers
        self.chain = chain
        self.seen: set[str] = set()
        self.seen_max = seen_max

    def ingest(self, raw: bytes, carrier_id: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
        result = accept_frame_bytes(self.chain, raw, options)
        result["carrier_id"] = carrier_id
        result["verify_path"] = "spine.accept_frame_bytes"
        result["verified_before_forward"] = True
        result["decryption_complete"] = False
        result["live"] = False
        return result

    def relay(self, raw: bytes, *, src: str, dst: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
        if src not in self.carriers or dst not in self.carriers:
            return _bridge_refusal("CARRIER-NOT-READY", "carrier is not in the bridge")
        checked = self._preview(raw, src, options)
        digest = str(checked.get("frame_hash") or "")
        if digest and digest in self.seen and checked.get("reason") in ("", "sequence replay"):
            return {
                **checked,
                "ok": True,
                "deduped": True,
                "forwarded": False,
                "reason": "frame hash already forwarded",
                "author": AUTHOR,
            }
        if not checked["ok"] and FLAGS["enforce_verify_before_forward"]:
            checked["forwarded"] = False
            return checked
        return self._commit_after_send(raw, dst, checked, options)

    def _preview(self, raw: bytes, carrier_id: str, options: dict[str, Any] | None) -> dict[str, Any]:
        """Parser, snapshot, signature, and expected_tip on a copy of the chain."""
        if isinstance(raw, bytes):
            try:
                text = raw.decode("utf-8")
            except UnicodeError:
                return self._mark(carrier_id, {"ok": False, "reason": "frame json refused", "code": "MALFORMED_JSON"})
        else:
            text = raw
        value, code, reason = parse_ingested(text)
        if code:
            return self._mark(carrier_id, {"ok": False, "reason": reason, "code": code})
        checked = verify_frame(value, options or {})
        if not checked["ok"]:
            return self._mark(carrier_id, checked)
        preview = accept_frame_bytes(copy.deepcopy(self.chain), raw, options)
        if not preview.get("frame_hash"):
            preview["frame_hash"] = checked.get("frame_hash") or ""
        return self._mark(carrier_id, preview)

    def _commit_after_send(
        self,
        raw: bytes,
        dst: str,
        checked: dict[str, Any],
        options: dict[str, Any] | None,
    ) -> dict[str, Any]:
        digest = str(checked.get("frame_hash") or "")
        if digest and digest in self.seen:
            return {
                **checked,
                "ok": True,
                "deduped": True,
                "forwarded": False,
                "reason": "frame hash already forwarded",
                "author": AUTHOR,
            }
        if digest and len(self.seen) >= self.seen_max:
            return _bridge_refusal("BRIDGE-SEEN-FULL", "replay set is full")
        if digest and not FLAGS["enforce_seen_after_send"]:
            self.seen.add(digest)
        forwarded = self._forward(checked, self.carriers[dst], raw)
        if not forwarded.get("forwarded"):
            return forwarded
        if not checked.get("ok"):
            return forwarded
        stored = accept_frame_bytes(self.chain, raw, options)
        stored = self._mark(str(checked.get("carrier_id") or dst), stored)
        stored["forwarded"] = True
        stored["deduped"] = False
        stored["readiness"] = self.carriers[dst].readiness()
        if stored.get("ok") and digest and FLAGS["enforce_seen_after_send"]:
            self.seen.add(digest)
        return stored

    def return_ack(self, raw: bytes, *, ingress: str, transmit: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
        if ingress == transmit:
            return _bridge_refusal("ACK-CARRIER", "ack must return on a different carrier")
        if ingress not in self.carriers or transmit not in self.carriers:
            return _bridge_refusal("CARRIER-NOT-READY", "carrier is not in the bridge")
        source = self.carriers[ingress]
        if not source.receive_only:
            return _bridge_refusal("ACK-CARRIER", "ingress is not receive-only")
        checked = self._preview(raw, ingress, options)
        if not checked["ok"] and FLAGS["enforce_verify_before_forward"]:
            checked["forwarded"] = False
            return checked
        return self._commit_after_send(raw, transmit, checked, options)

    def _forward(self, checked: dict[str, Any], carrier: Carrier, raw: bytes) -> dict[str, Any]:
        try:
            carrier.send(raw)
        except CarrierError as exc:
            return {
                **checked,
                "ok": False,
                "forwarded": False,
                "code": exc.code,
                "reason": exc.detail,
                "decryption_complete": False,
                "live": False,
                "held": carrier.held,
                "enabled": False if carrier.held else carrier.enabled,
                "transmit": False if carrier.held or carrier.receive_only else carrier.transmit,
                "spend": False,
                "sku": False,
            }
        return {
            **checked,
            "forwarded": True,
            "deduped": False,
            "readiness": carrier.readiness(),
            "author": AUTHOR,
        }


    def _mark(self, carrier_id: str, result: dict[str, Any]) -> dict[str, Any]:
        marked = dict(result)
        marked["carrier_id"] = carrier_id
        marked["verify_path"] = "spine.accept_frame_bytes"
        marked["verified_before_forward"] = True
        marked["decryption_complete"] = False
        marked["live"] = False
        return marked


def _bridge_refusal(code: str, reason: str) -> dict[str, Any]:
    return {
        "ok": False,
        "code": code,
        "reason": reason,
        "forwarded": False,
        "verified_before_forward": False,
        "decryption_complete": False,
        "live": False,
        "author": AUTHOR,
        "verify_path": "spine.accept_frame_bytes",
    }


__all__ = ["ACK_PATH_CODES", "Bridge", "CARRIER_HELD", "CARRIER_NOT_READY", "NOT_READY", "RECEIVE_ONLY"]

ACK_PATH_CODES = (CARRIER_NOT_READY, RECEIVE_ONLY, CARRIER_HELD)
