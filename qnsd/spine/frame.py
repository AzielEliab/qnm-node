"""Emit, verify, and accept AZN-SPINE-FRAME-1.0 frames.

``expected_tip`` is required on accept. A missing tip or a tip that is
not the chain tip is a refusal, and the tip is left as it was.
"""

from __future__ import annotations

import copy
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from qnsd.spine.codec import (
    ACK_LEVELS,
    AUTHOR,
    GENESIS,
    HANDLE,
    HEX64,
    WIRE,
    b64url_decode,
    canonical_bytes,
    handle_from_raw,
    key_from_seed,
    sha256_hex,
    sign_body,
    verify_signature,
)
from qnsd.spine.snapshot import snapshot_frame
from qnsd.spine.strict import parse_ingested

FLAGS = {
    "enforce_expected_tip": True,
    "enforce_expected_tip_match": True,
    "enforce_ack_signer": True,
    "enforce_ack_packet": True,
    "enforce_fields": True,
    "enforce_signature": True,
    "enforce_handle": True,
    "enforce_prev": True,
    "enforce_payload": True,
    "enforce_party": True,
    "enforce_nul": True,
    "enforce_clean_error": True,
}

PACKET_FIELDS = frozenset(
    {"dst_handle", "kind", "payload_hash", "prev_hash", "public_key", "seq", "src_handle", "v"}
)
ACK_FIELDS = PACKET_FIELDS | {"ack_level", "packet_id"}
RECEIPT_FIELDS = frozenset(
    {"handle", "kind", "payload_hash", "prev_hash", "public_key", "receipt_hash", "seq", "v"}
)
BANNED = ("payload", "keys", "user_content", "plaintext", "ciphertext")
SCOPES = ("read_only", "low_risk_write", "high_risk")


def refused(reason: str, code: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "reason": reason,
        "decryption_complete": False,
        "live": False,
        "author": AUTHOR,
    }
    if code:
        out["code"] = code
    return out


def _ok(**extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": True,
        "reason": "",
        "decryption_complete": False,
        "live": False,
        "author": AUTHOR,
    }
    out.update(extra)
    out["decryption_complete"] = False
    out["live"] = False
    return out


def empty_chain() -> dict[str, Any]:
    return {
        "records": {"packets": {}, "acks": {}, "receipts": {}},
        "tips": {"packets": {}, "acks": {}, "receipts": {}},
    }


def unsigned(frame: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in frame.items() if key != "sig"}


def frame_hash(frame: dict[str, Any]) -> str:
    return sha256_hex(canonical_bytes(unsigned(frame)))


def payload_hash(payload: bytes) -> str:
    return sha256_hex(payload)


def _tip_hash(tip: dict[str, Any] | None) -> str:
    if not tip:
        return GENESIS
    return str(tip.get("hash") or GENESIS)


def _signer(frame: dict[str, Any]) -> str:
    if frame.get("kind") == "receipt":
        return str(frame.get("handle") or "")
    return str(frame.get("src_handle") or "")


def _fields_for(kind: str) -> frozenset[str]:
    if kind == "ack":
        return ACK_FIELDS
    if kind == "receipt":
        return RECEIPT_FIELDS
    return PACKET_FIELDS


def four_field_hash(four: Any) -> str | None:
    if not isinstance(four, dict):
        return None
    try:
        return sha256_hex(canonical_bytes(four))
    except Exception:
        return None


def verify_frame(frame: Any, options: dict[str, Any] | None = None) -> dict[str, Any]:
    options = options or {}
    try:
        snap = snapshot_frame(frame)
    except Exception:
        return refused("internal error", "INTERNAL")
    if not snap["ok"]:
        return refused(str(snap["reason"]))
    return _verify_body(snap["frame"], options)


def _verify_body(frame: dict[str, Any], options: dict[str, Any]) -> dict[str, Any]:
    if frame.get("v") != WIRE:
        return refused("unknown wire")
    if frame.get("kind") not in ("packet", "ack", "receipt"):
        return refused("unknown frame kind")
    for banned in BANNED:
        if banned in frame:
            return refused("hashes only")
    body = unsigned(frame)
    if FLAGS["enforce_fields"] and set(body) != _fields_for(str(frame.get("kind"))):
        return refused("frame fields refused")
    if not isinstance(frame.get("sig"), str):
        return refused("frame fields refused")
    seq = frame.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        return refused("sequence must start at 1")
    if not HEX64.match(str(frame.get("prev_hash") or "")) or not HEX64.match(str(frame.get("payload_hash") or "")):
        return refused("hash must be 64 lowercase hex")
    if frame["kind"] == "receipt" and not HEX64.match(str(frame.get("receipt_hash") or "")):
        return refused("receipt_hash must be 64 lowercase hex")
    if frame["kind"] == "ack":
        if not HEX64.match(str(frame.get("packet_id") or "")):
            return refused("packet_id must be 64 lowercase hex")
        if frame.get("ack_level") not in ACK_LEVELS:
            return refused("ack level refused")
    raw = b64url_decode(str(frame.get("public_key") or ""))
    if raw is None or len(raw) != 32:
        return refused("public key must be 32 bytes")
    derived = handle_from_raw(raw)
    if FLAGS["enforce_handle"] and (derived is None or derived != _signer(frame) or not HANDLE.match(str(derived or ""))):
        return refused("handle does not match the public key")
    if frame["kind"] != "receipt" and frame.get("src_handle") == frame.get("dst_handle"):
        return refused("source and destination are the same handle")
    if frame["kind"] == "receipt":
        recomputed = four_field_hash(options.get("four_field"))
        if recomputed is None:
            return refused("four-field object is required")
        if recomputed != frame.get("receipt_hash"):
            return refused("receipt_hash does not match the four-field hash")
    try:
        message = canonical_bytes(body)
        again = parse_ingested(message.decode("utf-8"))
        if again[1] or canonical_bytes(again[0]) != message:
            return refused("canonical bytes do not round-trip")
    except Exception:
        return refused("canonical bytes do not round-trip")
    if FLAGS["enforce_signature"] and not verify_signature(str(frame["public_key"]), body, str(frame["sig"])):
        return refused("signature does not verify")
    if FLAGS["enforce_payload"] and "payload" in options:
        digest = sha256_hex(options["payload"])
        if digest != frame.get("payload_hash"):
            return refused("payload does not match payload_hash")
    return _ok(frame_hash=sha256_hex(message), frame=frame)


def _require_expected(options: dict[str, Any], actual: str) -> dict[str, Any] | None:
    if not FLAGS["enforce_expected_tip"]:
        return None
    if "expected_tip" not in options:
        return refused("expected_tip is required")
    tip = options.get("expected_tip")
    if not isinstance(tip, str) or not HEX64.match(tip):
        return refused("expected_tip must be 64 lowercase hex")
    if FLAGS["enforce_expected_tip_match"] and tip != actual:
        return refused("expected_tip does not match")
    return None


def _gate(options: dict[str, Any]) -> dict[str, Any] | None:
    if options.get("cost_incurring") is True:
        return refused("COST-HELD")
    scope = options.get("scope")
    if scope not in SCOPES or scope == "read_only":
        return refused("TOOL-OUT-OF-SCOPE")
    if options.get("confirm") is not True:
        return refused("CONFIRM-REQUIRED")
    return None


def _party(frame: dict[str, Any], options: dict[str, Any]) -> dict[str, Any] | None:
    if not FLAGS["enforce_party"]:
        return None
    local = options.get("local_handle")
    peer = options.get("peer_handle")
    if frame.get("kind") == "receipt":
        if local and frame.get("handle") != local:
            return refused("destination is not this node")
        return None
    if local and frame.get("dst_handle") != local:
        return refused("destination is not this node")
    if peer and frame.get("src_handle") != peer:
        return refused("peer is not the pinned sender")
    return None


def _link(tip: dict[str, Any] | None, seq: int, prev: str) -> dict[str, Any] | None:
    if not FLAGS["enforce_prev"]:
        return None
    if not tip:
        if seq != 1 or prev != GENESIS:
            return refused("prev_hash does not match the previous frame")
        return None
    if seq == tip.get("seq"):
        return refused("sequence replay")
    if seq != int(tip["seq"]) + 1 or prev != tip.get("hash"):
        return refused("prev_hash does not match the previous frame")
    return None


def accept_frame(chain: dict[str, Any], frame: Any, options: dict[str, Any] | None = None) -> dict[str, Any]:
    options = dict(options or {})
    before = copy.deepcopy(chain)
    try:
        result = _accept_body(chain, frame, options)
    except TimeoutError:
        chain.clear()
        chain.update(before)
        if FLAGS["enforce_clean_error"]:
            return refused("timed out", "TIMEOUT")
        raise
    except OverflowError:
        chain.clear()
        chain.update(before)
        if FLAGS["enforce_clean_error"]:
            return refused("overflow refused", "OVERFLOW")
        raise
    except TypeError:
        chain.clear()
        chain.update(before)
        if FLAGS["enforce_clean_error"]:
            return refused("type refused", "TYPE")
        raise
    except Exception:
        chain.clear()
        chain.update(before)
        return refused("internal error", "INTERNAL")
    if not result["ok"]:
        chain.clear()
        chain.update(before)
    return result


def _accept_body(chain: dict[str, Any], frame: Any, options: dict[str, Any]) -> dict[str, Any]:
    snap = snapshot_frame(frame)
    if not snap["ok"]:
        return refused(str(snap["reason"]))
    gate = _gate(options)
    if gate:
        return gate
    checked = _verify_body(snap["frame"], options)
    if not checked["ok"]:
        return checked
    frame = snap["frame"]
    party = _party(frame, options)
    if party:
        return party
    handle = _signer(frame)
    digest = str(checked["frame_hash"])
    if frame["kind"] == "packet":
        tip = chain["tips"]["packets"].get(handle)
        expected = _require_expected(options, _tip_hash(tip))
        if expected:
            return expected
        link = _link(tip, int(frame["seq"]), str(frame["prev_hash"]))
        if link:
            return link
        chain["records"]["packets"][digest] = {
            "src_handle": frame["src_handle"],
            "dst_handle": frame["dst_handle"],
            "payload_hash": frame["payload_hash"],
            "seq": frame["seq"],
            "prev_hash": frame["prev_hash"],
            "frame_hash": digest,
        }
        chain["tips"]["packets"][handle] = {"seq": frame["seq"], "hash": digest}
    elif frame["kind"] == "receipt":
        tip = chain["tips"]["receipts"].get(handle)
        expected = _require_expected(options, _tip_hash(tip))
        if expected:
            return expected
        link = _link(tip, int(frame["seq"]), str(frame["prev_hash"]))
        if link:
            return link
        chain["records"]["receipts"][handle] = {
            "seq": frame["seq"],
            "prev_hash": frame["prev_hash"],
            "receipt_hash": frame["receipt_hash"],
            "frame_hash": digest,
        }
        chain["tips"]["receipts"][handle] = {"seq": frame["seq"], "hash": digest}
    else:
        packet = chain["records"]["packets"].get(frame["packet_id"])
        if FLAGS["enforce_ack_packet"]:
            if not packet or packet.get("frame_hash") != frame["packet_id"]:
                return refused("packet is not in the chain")
        else:
            packet = packet or {
                "dst_handle": handle,
                "src_handle": frame["dst_handle"],
                "payload_hash": frame["payload_hash"],
                "frame_hash": frame["packet_id"],
            }
        if FLAGS["enforce_ack_signer"] and handle != packet["dst_handle"]:
            return refused("ack signer is not the destination")
        if frame["dst_handle"] != packet["src_handle"]:
            return refused("ack destination is not the packet source")
        if frame["payload_hash"] != packet["payload_hash"]:
            return refused("payload does not match payload_hash")
        key = f"{frame['packet_id']}\n{handle}"
        tip = chain["tips"]["acks"].get(key)
        seen = list(chain["records"]["acks"].get(key, {}).get("levels") or [])
        expected = _require_expected(options, _tip_hash(tip))
        if expected:
            return expected
        if tip and frame["seq"] == tip.get("seq"):
            return refused("sequence replay")
        if len(seen) >= len(ACK_LEVELS) or ACK_LEVELS[len(seen)] != frame["ack_level"]:
            return refused("ack level out of order")
        prev = GENESIS if not seen else tip["hash"]
        if frame["seq"] != len(seen) + 1 or frame["prev_hash"] != prev:
            return refused("prev_hash does not match the previous frame")
        chain["records"]["acks"][key] = {"levels": [*seen, frame["ack_level"]]}
        chain["tips"]["acks"][key] = {"seq": frame["seq"], "hash": digest}
    return _ok(frame_hash=digest)


def accept_frame_bytes(chain: dict[str, Any], text: str | bytes, options: dict[str, Any] | None = None) -> dict[str, Any]:
    if isinstance(text, (bytes, bytearray)) and FLAGS["enforce_nul"] and b"\x00" in text:
        return refused("embedded nul refused", "NUL")
    if isinstance(text, str) and FLAGS["enforce_nul"] and "\x00" in text:
        return refused("embedded nul refused", "NUL")
    if isinstance(text, bytes):
        try:
            raw = text.decode("utf-8")
        except UnicodeError:
            return refused("frame json refused", "MALFORMED_JSON")
    elif isinstance(text, str):
        raw = text
    else:
        return refused("frame json refused", "MALFORMED_JSON")
    value, code, reason = parse_ingested(raw)
    if code:
        return refused(reason, code)
    if type(value) is not dict:
        return refused("frame must be an object", "MALFORMED_JSON")
    return accept_frame(chain, value, options)


def emit_packet(
    private: Ed25519PrivateKey,
    *,
    src_handle: str,
    dst_handle: str,
    public_key: str,
    seq: int,
    prev_hash: str,
    payload: bytes,
) -> dict[str, Any]:
    body = {
        "v": WIRE,
        "kind": "packet",
        "src_handle": src_handle,
        "dst_handle": dst_handle,
        "seq": seq,
        "prev_hash": prev_hash,
        "payload_hash": payload_hash(payload),
        "public_key": public_key,
    }
    return sign_body(private, body)


def emit_ack(
    private: Ed25519PrivateKey,
    *,
    src_handle: str,
    dst_handle: str,
    public_key: str,
    seq: int,
    prev_hash: str,
    payload_hash_hex: str,
    packet_id: str,
    ack_level: str,
) -> dict[str, Any]:
    body = {
        "v": WIRE,
        "kind": "ack",
        "src_handle": src_handle,
        "dst_handle": dst_handle,
        "seq": seq,
        "prev_hash": prev_hash,
        "payload_hash": payload_hash_hex,
        "packet_id": packet_id,
        "ack_level": ack_level,
        "public_key": public_key,
    }
    return sign_body(private, body)


def accept_options(*, expected_tip: str | None = None, include_tip: bool = True, payload: bytes | None = None) -> dict[str, Any]:
    options: dict[str, Any] = {
        "scope": "low_risk_write",
        "confirm": True,
        "cost_incurring": False,
    }
    if include_tip:
        options["expected_tip"] = GENESIS if expected_tip is None else expected_tip
    if payload is not None:
        options["payload"] = payload
    return options


__all__ = [
    "accept_frame",
    "accept_frame_bytes",
    "accept_options",
    "emit_ack",
    "emit_packet",
    "empty_chain",
    "frame_hash",
    "key_from_seed",
    "verify_frame",
]
