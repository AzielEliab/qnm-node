"""Signed, scoped Lumen ingress — AZN-VAULT-LAYER-1.0 (aznet #21), lumen #40.

Lumen to AZnet is egress of an ``AZN-SPINE-FRAME-1.0`` frame. This module
is the qnm-node side of that check. It matches the public vault-layer
contract only. It holds no Lumen source, no Lumen key, and no secret.

A Lumen frame is accepted only when all of these hold:

- the direction is Lumen to AZnet and the Mirage door is not reversed
- the strict parser accepts the bytes
- the frame carries an Ed25519 signature (lumen #40 labels an egress
  with no signing seed ``hash-linked, unsigned``; that is refused here)
- the spine checker accepts the frame
- ``public_key`` equals the caller-supplied pin
- the scope tier and boolean ``confirm`` pass AZN-SCOPE-CONFIRM-1.0

The pin is supplied by the caller. It is never read from the frame and
it is not a file in this repo.

Accepting a frame here is a check. It does not open the vault, it does
not decrypt, and it is not delivery. Status stays ``NOT-READY``.
``live`` and ``decryption_complete`` stay false.
"""

from __future__ import annotations

import copy
from typing import Any

from qnsd.spine.codec import AUTHOR, canonical_bytes, sha256_hex
from qnsd.spine.frame import accept_frame, unsigned, verify_frame
from qnsd.spine.snapshot import snapshot_frame
from qnsd.spine.strict import parse_ingested

SPEC = "AZN-VAULT-LAYER-1.0"
STATUS = "NOT-READY"
DIRECTIONS = ("lumen-to-aznet", "lumen_to_aznet")
UNSIGNED_LINKAGE = "hash-linked, unsigned"
FRAGGATE_LUMEN_OPS = frozenset({"lumen", "lumen_hook"})
CHAIN_KINDS = frozenset({"Lumen", "lumen"})
CHAIN_RECORD_KIND = "lumen_ingress"
GATE_KEYS = ("pin", "scope", "confirm", "cost_incurring", "expected_tip", "payload", "four_field")

MAX_LUMEN_BYTES = 64 * 1024


def _refuse(code: str, reason: str = "") -> dict[str, Any]:
    return {
        "ok": False,
        "refused": True,
        "code": code,
        "reason": reason or code,
        "stored": False,
        "status": STATUS,
        "live": False,
        "decryption_complete": False,
        "author": AUTHOR,
    }


def _pass(**extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": True,
        "refused": False,
        "status": STATUS,
        "vault": STATUS,
        "live": False,
        "decryption_complete": False,
        "author": AUTHOR,
        "spec": SPEC,
    }
    out.update(extra)
    out["status"] = STATUS
    out["live"] = False
    out["decryption_complete"] = False
    return out


def _spine_refusal(checked: dict[str, Any]) -> dict[str, Any]:
    reason = str(checked.get("reason") or "frame refused")
    code = str(checked.get("code") or reason)
    return _refuse(code, reason)


def _text(raw: bytes | str) -> str | None:
    if isinstance(raw, (bytes, bytearray)):
        if b"\x00" in raw:
            return None
        try:
            return bytes(raw).decode("utf-8")
        except UnicodeError:
            return None
    if isinstance(raw, str):
        if "\x00" in raw:
            return None
        return raw
    return None


def parse_lumen_input(raw: Any) -> tuple[Any, dict[str, Any] | None]:
    """Strict-parse bytes or snapshot an object. Returns ``(value, refusal)``."""
    if isinstance(raw, (bytes, bytearray, str)):
        size = len(raw.encode("utf-8", errors="replace")) if isinstance(raw, str) else len(raw)
        if size > MAX_LUMEN_BYTES:
            return None, _refuse("LUMEN-INGRESS-TOO-LARGE", "ingress too large")
        text = _text(raw)
        if text is None:
            if (isinstance(raw, (bytes, bytearray)) and b"\x00" in raw) or (isinstance(raw, str) and "\x00" in raw):
                return None, _refuse("NUL", "embedded nul refused")
            return None, _refuse("MALFORMED_JSON", "frame json refused")
        value, code, reason = parse_ingested(text)
        if code:
            return None, _refuse(code, reason)
    else:
        value = raw
    if type(value) is not dict:
        return None, _refuse("MALFORMED_JSON", "frame must be an object")
    snap = snapshot_frame(value)
    if not snap["ok"]:
        return None, _refuse("MALFORMED_JSON", str(snap["reason"]))
    return snap["frame"], None


def _flag_claimed(env: dict[str, Any], key: str) -> bool:
    """A flag is claimed unless it is absent, ``None``, or boolean ``False``."""
    if key not in env:
        return False
    value = env.get(key)
    return not (value is None or value is False)


def is_lumen_envelope(value: Any) -> bool:
    """True when a parsed object presents itself as Lumen egress."""
    # 2026-12-17: a ``spine`` key counts only when it holds a frame object
    # (``body`` or ``frame``). Detection stays broad on purpose: an object
    # that names a Lumen egress is checked, and the check refuses it if it
    # is not a valid signed frame.

    if type(value) is not dict:
        return False
    egress = value.get("egress")
    if isinstance(egress, str) and "lumen" in egress.lower():
        return True
    spine = value.get("spine")
    if type(spine) is dict and (type(spine.get("body")) is dict or type(spine.get("frame")) is dict):
        return True
    if "egress" in value and type(spine) is dict:
        return True
    direction = value.get("direction")
    return isinstance(direction, str) and direction in DIRECTIONS


def looks_like_lumen_ingress(raw: bytes | str) -> bool:
    """Cheap probe used by the APG raw sweep. Never raises."""
    try:
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        if "lumen" not in text.lower():
            return False
        value, refusal = parse_lumen_input(raw)
        return refusal is None and is_lumen_envelope(value)
    except Exception:
        return False


def _frame_from_envelope(env: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    """Return ``(frame, refusal, direction)`` for a Lumen egress envelope."""
    if _flag_claimed(env, "door_reversal") or _flag_claimed(env, "mirage_reversal"):
        return None, _refuse("AZN-VAULT-DOOR-REVERSAL", "Mirage door reversed"), None
    if env.get("mirage_edge") is not None:
        return None, _refuse("AZN-VAULT-DOOR-REVERSAL", "egress marked as a door reversal"), None
    direction = env.get("egress", env.get("direction"))
    if "direction" in env and env.get("direction") not in DIRECTIONS:
        return None, _refuse("AZN-VAULT-DOOR-REVERSAL", "direction is not Lumen to AZnet"), None
    if not isinstance(direction, str) or direction not in DIRECTIONS:
        return None, _refuse("AZN-VAULT-DOOR-REVERSAL", "direction is not Lumen to AZnet"), None
    if "status" in env and env.get("status") != STATUS:
        return None, _refuse("AZN-VAULT-STATUS", "status is not NOT-READY"), None
    if _flag_claimed(env, "lumen_encryption") or _flag_claimed(env, "lumen_encrypted"):
        return None, _refuse("AZN-VAULT-LUMEN-ENCRYPT-CLAIM", "claim that Lumen encrypted the bytes"), None
    spine = env.get("spine")
    if type(spine) is not dict:
        return None, _refuse("MALFORMED_JSON", "spine envelope missing"), direction
    if spine.get("signed") is not True or "sig" not in spine or spine.get("linkage") == UNSIGNED_LINKAGE:
        return None, _refuse("LUMEN-UNSIGNED", UNSIGNED_LINKAGE), direction
    if not isinstance(spine.get("sig"), str) or spine.get("sig") == "":
        return None, _refuse("LUMEN-UNSIGNED", UNSIGNED_LINKAGE), direction
    body = spine.get("body")
    if type(body) is dict and "sig" not in body:
        frame = dict(body)
        frame["sig"] = spine.get("sig")
    elif type(body) is dict:
        return None, _refuse("LUMEN-TAMPERED", "spine body carries its own sig"), direction
    elif type(spine.get("frame")) is dict:
        frame = dict(spine["frame"])
        if frame.get("sig") != spine.get("sig"):
            return None, _refuse("LUMEN-TAMPERED", "spine sig does not match the frame sig"), direction
    else:
        return None, _refuse("MALFORMED_JSON", "spine body missing"), direction
    try:
        canon = canonical_bytes(unsigned(frame)).decode("utf-8")
    except Exception:
        return None, _refuse("MALFORMED_JSON", "canonical bytes do not round-trip"), direction
    if "canonical_utf8" in spine and spine.get("canonical_utf8") != canon:
        return None, _refuse("LUMEN-TAMPERED", "canonical_utf8 does not match the frame"), direction
    if "frame_hash" in spine and spine.get("frame_hash") != sha256_hex(canon.encode("utf-8")):
        return None, _refuse("LUMEN-TAMPERED", "frame_hash does not match the frame"), direction
    return frame, None, direction


def _gate(scope: Any, confirm: Any, cost_incurring: Any) -> dict[str, Any] | None:
    if cost_incurring is not False:
        return _refuse("COST-HELD", "COST-HELD")
    if scope not in ("low_risk_write", "high_risk"):
        return _refuse("TOOL-OUT-OF-SCOPE", "TOOL-OUT-OF-SCOPE")
    if confirm is not True:
        return _refuse("CONFIRM-REQUIRED", "CONFIRM-REQUIRED")
    return None


def verify_lumen_ingress(
    raw: Any,
    *,
    pin: Any = None,
    direction: Any = None,
    scope: Any = None,
    confirm: Any = None,
    cost_incurring: Any = False,
    chain: dict[str, Any] | None = None,
    expected_tip: Any = None,
    payload: Any = None,
    four_field: Any = None,
    door_reversal: Any = False,
) -> dict[str, Any]:
    """Check one Lumen egress frame. Returns a result dict and never raises.

    ``raw`` is the egress envelope (bytes, text, or object), or a bare
    ``AZN-SPINE-FRAME-1.0`` frame. A bare frame needs ``direction``.
    When ``chain`` is passed, acceptance stores through the same spine
    accept path, including replay and ``expected_tip`` checks.
    """
    try:
        return _verify(
            raw,
            pin=pin,
            direction=direction,
            scope=scope,
            confirm=confirm,
            cost_incurring=cost_incurring,
            chain=chain,
            expected_tip=expected_tip,
            payload=payload,
            four_field=four_field,
            door_reversal=door_reversal,
        )
    except Exception:
        return _refuse("INTERNAL", "internal error")


def _verify(
    raw: Any,
    *,
    pin: Any,
    direction: Any,
    scope: Any,
    confirm: Any,
    cost_incurring: Any,
    chain: dict[str, Any] | None,
    expected_tip: Any,
    payload: Any,
    four_field: Any,
    door_reversal: Any,
) -> dict[str, Any]:
    if door_reversal is True or direction == "door-reverse":
        return _refuse("AZN-VAULT-DOOR-REVERSAL", "Mirage door reversed")
    value, refusal = parse_lumen_input(raw)
    if refusal is not None:
        return refusal
    assert isinstance(value, dict)
    if is_lumen_envelope(value):
        frame, refusal, env_direction = _frame_from_envelope(value)
        if refusal is not None:
            return refusal
        if direction is not None and direction not in DIRECTIONS:
            return _refuse("AZN-VAULT-DOOR-REVERSAL", "direction is not Lumen to AZnet")
        direction = env_direction
    else:
        frame = value
        if not isinstance(direction, str) or direction not in DIRECTIONS:
            return _refuse("AZN-VAULT-DOOR-REVERSAL", "direction is not Lumen to AZnet")
        if "sig" not in frame:
            return _refuse("LUMEN-UNSIGNED", UNSIGNED_LINKAGE)
    if not isinstance(pin, str) or pin == "":
        return _refuse("AZN-VAULT-LUMEN-KEY-UNPINNED", "Lumen egress has no pin")
    assert isinstance(frame, dict)
    options: dict[str, Any] = {}
    if payload is not None:
        options["payload"] = payload
    if four_field is not None:
        options["four_field"] = four_field
    checked = verify_frame(frame, options)
    if not checked.get("ok"):
        return _spine_refusal(checked)
    if frame.get("public_key") != pin:
        return _refuse("AZN-VAULT-LUMEN-KEY-MISMATCH", "frame key is not the pin")
    gate = _gate(scope, confirm, cost_incurring)
    if gate is not None:
        return gate
    digest = str(checked.get("frame_hash"))
    stored = False
    if chain is not None:
        if not isinstance(chain, dict):
            return _refuse("CHAIN-INCONSISTENT", "chain inconsistent")
        accept_options = dict(options)
        accept_options.update(
            {
                "scope": scope,
                "confirm": confirm,
                "cost_incurring": cost_incurring is True,
                "expected_tip": expected_tip,
            }
        )
        before = copy.deepcopy(chain)
        accepted = accept_frame(chain, frame, accept_options)
        if not accepted.get("ok"):
            chain.clear()
            chain.update(before)
            return _spine_refusal(accepted)
        stored = True
        digest = str(accepted.get("frame_hash") or digest)
    return _pass(
        frame_hash=digest,
        stored=stored,
        direction="lumen-to-aznet",
        door="not-reversed",
        kind=frame.get("kind"),
        seq=frame.get("seq"),
        public_key=frame.get("public_key"),
        scope=scope,
    )


def gate_from(options: dict[str, Any] | None) -> dict[str, Any]:
    """Pick the caller gate fields out of an options mapping."""
    src = options or {}
    out = {key: src[key] for key in GATE_KEYS if key in src}
    if "direction" in src:
        out["direction"] = src["direction"]
    return out


def check_with_gate(raw: Any, gate: dict[str, Any] | None, *, chain: dict[str, Any] | None = None) -> dict[str, Any]:
    return verify_lumen_ingress(raw, chain=chain, **gate_from(gate))


def fraggate_lumen_ingress(
    slug: str,
    op: str,
    payload: Any,
    gate: dict[str, Any] | None = None,
    *,
    chain: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Local FragGate-shaped door for the stub ops ``lumen`` and ``lumen_hook``.

    Those two names used to be stub refusals. They now run the signed,
    scoped Lumen frame check. Any other op stays a stub refusal
    (``FG-STUB``, ``NOT-READY``). The hosted FragGate Worker is not
    changed by this module.
    """
    if str(op) not in FRAGGATE_LUMEN_OPS:
        return {
            "ok": False,
            "refused": True,
            "code": "FG-STUB",
            "door_code": "FG-STUB",
            "slug": slug,
            "op": op,
            "status": STATUS,
            "live": False,
            "decryption_complete": False,
            "author": AUTHOR,
        }
    body = payload
    if type(payload) is dict and "envelope" in payload and len(payload) == 1:
        body = payload["envelope"]
    result = check_with_gate(body, gate, chain=chain)
    result["slug"] = slug
    result["op"] = op
    return result


def chain_record(result: dict[str, Any]) -> dict[str, Any]:
    """Body stored on the local chain for an accepted Lumen frame."""
    return {
        "frame_hash": result.get("frame_hash"),
        "kind": result.get("kind"),
        "seq": result.get("seq"),
        "public_key": result.get("public_key"),
        "direction": "lumen-to-aznet",
        "status": STATUS,
        "live": False,
        "decryption_complete": False,
    }


__all__ = [
    "CHAIN_KINDS",
    "CHAIN_RECORD_KIND",
    "FRAGGATE_LUMEN_OPS",
    "STATUS",
    "chain_record",
    "check_with_gate",
    "fraggate_lumen_ingress",
    "is_lumen_envelope",
    "looks_like_lumen_ingress",
    "verify_lumen_ingress",
]
