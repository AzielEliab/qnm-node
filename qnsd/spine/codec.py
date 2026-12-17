"""Canonical bytes, hashes, and Ed25519 for AZN-SPINE-FRAME-1.0.

A value is signed only when this module attaches a real Ed25519
signature. The hash link is tamper-evident. It is not a claim that
the bytes cannot be copied.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from qnm.fedmesh.wire import CROCKFORD, HANDLE_BODY_LEN

WIRE = "AZN-SPINE-FRAME-1.0"
AUTHOR = "Aziel Eliab"
GENESIS = "0" * 64
ACK_LEVELS = ("received", "verified", "stored")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HANDLE = re.compile(r"^#[0-9A-HJKMNP-TV-Z]{11}$")
SAFE_INT = 9007199254740991


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes | None:
    if not isinstance(text, str) or not text or "=" in text:
        return None
    if any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in text):
        return None
    pad = "=" * ((4 - len(text) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(text + pad)
    except Exception:
        return None
    if b64url(raw) != text:
        return None
    return raw


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def handle_from_raw(raw: bytes) -> str | None:
    if len(raw) != 32:
        return None
    digest = hashlib.sha256(raw).digest()
    acc = 0
    bits = 0
    out: list[str] = []
    for byte in digest:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5 and len(out) < HANDLE_BODY_LEN:
            bits -= 5
            out.append(CROCKFORD[(acc >> bits) & 31])
    if len(out) != HANDLE_BODY_LEN:
        return None
    return "#" + "".join(out)


def key_from_seed(seed: bytes) -> tuple[Ed25519PrivateKey, bytes, str, str]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    private = Ed25519PrivateKey.from_private_bytes(seed)
    raw = private.public_key().public_bytes_raw()
    handle = handle_from_raw(raw)
    if handle is None:
        raise ValueError("handle derivation was short")
    return private, raw, b64url(raw), handle


def sign_body(private: Ed25519PrivateKey, body: dict[str, Any]) -> dict[str, Any]:
    signed = dict(body)
    signed["sig"] = b64url(private.sign(canonical_bytes(body)))
    return signed


def verify_signature(public_b64: str, body: dict[str, Any], signature: str) -> bool:
    raw = b64url_decode(public_b64)
    sig = b64url_decode(signature)
    if raw is None or sig is None or len(raw) != 32 or len(sig) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(sig, canonical_bytes(body))
    except Exception:
        return False
    return True
