"""Sender and receiver above a carrier.

The carrier is given raw frame bytes and nothing else. Signature,
``prev_hash``, ``expected_tip``, the strict parser, and the snapshot
run here.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from qnsd.spine.carrier import REHEARSAL_SCOPE, Carrier, open_carrier
from qnsd.spine.codec import (
    AUTHOR,
    GENESIS,
    WIRE,
    canonical_bytes,
    key_from_seed,
    sha256_hex,
    sign_body,
)
from qnsd.spine.frame import accept_frame_bytes, empty_chain, frame_hash
from qnsd.spine.refusal import RefusalLog


class Endpoint:
    def __init__(self, root: Path, carrier: Carrier, *, seed: bytes | None = None) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.carrier = carrier
        self.private, self.raw_key, self.public_key, self.handle = _load_or_create(self.root, seed)
        self.chain = empty_chain()
        self.refusals = RefusalLog(self.root / "spine" / "refusals.jsonl", self.private, self.public_key)
        self.receipt_path = self.root / "spine" / "receipts.jsonl"
        self.receipt_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.receipt_path.is_file():
            self.receipt_path.write_text("", encoding="utf-8")
        self.prev = GENESIS
        self.live = False
        self.decryption_complete = False

    def public_card(self) -> dict[str, Any]:
        return {
            "v": WIRE,
            "handle": self.handle,
            "public_key": self.public_key,
            "author": AUTHOR,
            "live": False,
            "decryption_complete": False,
        }

    def send_frame(self, frame: dict[str, Any]) -> None:
        self.carrier.send(canonical_bytes(frame))

    def send_raw(self, payload: bytes) -> None:
        self.carrier.send(payload)

    def recv_raw(self) -> bytes:
        return self.carrier.recv()

    def ingest(
        self,
        raw: bytes,
        options: dict[str, Any] | None = None,
        *,
        peer_handle: str | None = None,
        inbound: bool = True,
    ) -> dict[str, Any]:
        options = dict(options or {})
        if inbound:
            options["local_handle"] = self.handle
            pinned = peer_handle or getattr(self, "peer_handle", None)
            if pinned:
                options["peer_handle"] = pinned
        result = accept_frame_bytes(self.chain, raw, options)
        result["carrier_id"] = self.carrier.id
        result["verify_path"] = "spine.accept_frame_bytes"
        result["readiness"] = self.carrier.readiness()
        result["decryption_complete"] = False
        result["live"] = False
        if not result["ok"]:
            sealed = self.refusals.seal(
                reason=str(result.get("reason") or ""),
                code=str(result.get("code") or ""),
                claimed_hash=str(result.get("frame_hash") or GENESIS),
                claimed_signer=str(result.get("signer") or ""),
            )
            result["refusal"] = {
                "record_hash": sealed.get("record_hash") or "",
                "prev_hash": sealed.get("prev_hash") or "",
                "code": sealed.get("code") or "",
                "reason": sealed.get("reason") or "",
                "stored": sealed.get("stored", True),
            }
        return result

    def seal_step(self, step: str, result: dict[str, Any]) -> dict[str, Any]:
        body = {
            "v": WIRE,
            "kind": "step-receipt",
            "step": step,
            "ok": bool(result.get("ok")),
            "reason": str(result.get("reason") or ""),
            "code": str(result.get("code") or ""),
            "frame_hash": str(result.get("frame_hash") or ""),
            "prev_hash": self.prev,
            "readiness": str(result.get("readiness") or self.carrier.readiness()),
            "carrier_id": self.carrier.id,
            "public_key": self.public_key,
            "decryption_complete": False,
            "live": False,
            "author": AUTHOR,
        }
        signed = sign_body(self.private, body)
        signed["record_hash"] = sha256_hex(canonical_bytes(body))
        signed["decryption_complete"] = False
        signed["live"] = False
        with self.receipt_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(signed, sort_keys=True, separators=(",", ":")) + "\n")
        self.prev = signed["record_hash"]
        return signed


def _write_seed(path: Path, seed: bytes) -> None:
    import os

    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, seed)
    finally:
        os.close(fd)


def _load_or_create(root: Path, seed: bytes | None) -> tuple[Any, bytes, str, str]:
    path = root / "keys" / "ed25519.seed"
    if seed is None and path.is_file():
        seed = path.read_bytes()
    if seed is None:
        seed = __import__("os").urandom(32)
        _write_seed(path, seed)
    elif not path.is_file():
        _write_seed(path, seed)
    private, raw, public, handle = key_from_seed(seed)
    card = {
        "v": WIRE,
        "handle": handle,
        "public_key": public,
        "author": AUTHOR,
        "live": False,
        "decryption_complete": False,
    }
    (root / "keys" / "public.json").write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    return private, raw, public, handle


def open_endpoint(root: Path, carrier_id: str = "d2d_lan", *, scope: str = REHEARSAL_SCOPE, host: str = "127.0.0.1") -> Endpoint:
    return Endpoint(root, open_carrier(carrier_id, scope=scope, host=host))


def frame_id(frame: dict[str, Any]) -> str:
    return frame_hash(frame)
