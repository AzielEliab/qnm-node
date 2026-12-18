"""LED/flash OOK, camera receive, and an animated symbol sequence.

The sequence is the AZN chunk layout, one symbol at a time, at most
2953 bytes. That is the capacity named for a QR symbol in the carrier
contract. This module does not claim an ISO/IEC 18004 painter. A camera
library is imported only when status is asked. Missing or present, the
row stays NOT-READY. There is no two-host proof.

Author: Aziel Eliab
License: Apache-2.0
"""

from __future__ import annotations

import hashlib
import zlib
from typing import Any

from qnsd.spine.carrier import NOT_READY, CarrierError
from qnsd.spine.codec import AUTHOR
from qnsd.spine.handoff import QR_SYMBOL_MAX, chunk_frame, unpack_chunk

OOK_MAGIC = b"AZNO"
FRAME_MAX = 65536
PHOTON_MODES = frozenset({"ook", "qr"})
MIN_CHUNK = 75
SYMBOL_RATE_MAX = 1_000_000


def _frame_bytes(frame: Any) -> bytes:
    """Refuse a non-byte value before ``bytes(n)`` can allocate ``n`` zeros."""
    if not isinstance(frame, (bytes, bytearray)):
        raise CarrierError("CARRIER-BYTES", "carrier moves bytes only")
    raw = bytes(frame)
    if not raw:
        raise CarrierError("CARRIER-MTU", "empty frame refused")
    if len(raw) > FRAME_MAX:
        raise CarrierError("CARRIER-MTU", "frame exceeds 65536 bytes")
    return raw


def _require_int(value: Any, *, low: int, high: int, reason: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value < low or value > high:
        raise CarrierError("PHOTON-PARAM", reason)


def _card(**extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "ok": False,
        "code": "",
        "reason": "",
        "live": False,
        "readiness": NOT_READY,
        "delivered": False,
        "mock": False,
        "handed": False,
        "complete": False,
        "decryption_complete": False,
        "author": AUTHOR,
    }
    row.update(extra)
    row["live"] = False
    row["readiness"] = NOT_READY
    row["delivered"] = False
    row["mock"] = False
    row["decryption_complete"] = False
    row["author"] = AUTHOR
    return row


def camera_status() -> dict[str, Any]:
    """Lazy camera import. The row stays NOT-READY either way."""
    found = False
    try:
        import cv2  # noqa: F401
    except Exception:
        found = False
    else:
        found = True
    return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY", camera_import=found)


def ook_samples(frame: bytes) -> list[int]:
    raw = _frame_bytes(frame)
    body = OOK_MAGIC + len(raw).to_bytes(4, "big") + raw + (zlib.crc32(raw) & 0xFFFFFFFF).to_bytes(4, "big")
    samples: list[int] = []
    for byte in body:
        for shift in range(7, -1, -1):
            samples.append((byte >> shift) & 1)
    return samples


def ook_frame(samples: list[int]) -> bytes:
    if len(samples) < 16 or len(samples) % 8:
        raise CarrierError("PHOTON-OOK", "samples are not a whole frame")
    raw = bytearray()
    for index in range(0, len(samples), 8):
        value = 0
        for bit in samples[index : index + 8]:
            if isinstance(bit, bool) or not isinstance(bit, int) or bit not in (0, 1):
                raise CarrierError("PHOTON-OOK", "ook sample refused")
            value = (value << 1) | bit
        raw.append(value)
    data = bytes(raw)
    if not data.startswith(OOK_MAGIC) or len(data) < 12:
        raise CarrierError("PHOTON-OOK", "ook preamble refused")
    length = int.from_bytes(data[4:8], "big")
    if length > FRAME_MAX or len(data) != 12 + length:
        raise CarrierError("PHOTON-OOK", "ook length refused")
    payload = data[8 : 8 + length]
    crc = int.from_bytes(data[8 + length :], "big")
    if crc != (zlib.crc32(payload) & 0xFFFFFFFF):
        raise CarrierError("PHOTON-OOK", "ook check refused")
    return payload


def animated_symbols(frame: bytes) -> list[bytes]:
    symbols = chunk_frame(_frame_bytes(frame), QR_SYMBOL_MAX)
    if any(len(blob) > QR_SYMBOL_MAX for blob in symbols):
        raise CarrierError("CARRIER-MTU", "qr symbol oversize")
    return symbols


def reassemble_symbols(symbols: list[bytes]) -> dict[str, Any]:
    """Join a symbol sequence. A joined frame is not delivery."""
    if not isinstance(symbols, (list, tuple)):
        return _card(code="CARRIER-BYTES", reason="carrier moves bytes only")
    boxes: dict[bytes, dict[str, Any]] = {}
    for blob in symbols:
        if not isinstance(blob, (bytes, bytearray)):
            return _card(code="CARRIER-BYTES", reason="carrier moves bytes only")
        if len(blob) > QR_SYMBOL_MAX:
            return _card(code="CARRIER-MTU", reason="qr symbol oversize")
        try:
            chunk = unpack_chunk(blob)
        except CarrierError as exc:
            return _card(code=exc.code, reason=exc.detail)
        key = bytes(chunk["wire_hash"])
        box = boxes.setdefault(key, {"total": chunk["total"], "slices": {}, "hashes": {}})
        if box["total"] != chunk["total"]:
            return _card(code="CHUNK-CONFLICT", reason="chunk frame hash refused")
        index = int(chunk["index"])
        previous = box["hashes"].get(index)
        if previous is not None and previous != chunk["chunk_hash"]:
            return _card(code="CHUNK-CONFLICT", reason="chunk index reused with a different hash")
        box["hashes"][index] = chunk["chunk_hash"]
        box["slices"][index] = bytes(chunk["slice"])
    if len(boxes) != 1:
        return _card(code="CHUNK-HEADER", reason="qr sequence is incomplete")
    key, box = next(iter(boxes.items()))
    if any(index not in box["slices"] for index in range(int(box["total"]))):
        return _card(ok=True, complete=False)
    wire = b"".join(box["slices"][index] for index in range(int(box["total"])))
    if hashlib.sha256(wire).digest() != key:
        return _card(code="CHUNK-HASH", reason="frame hash refused")
    return _card(ok=True, complete=True, frame=wire)


class FakeLed:
    """Injected lamp. Not a flashlight on a desk."""

    def __init__(self) -> None:
        self.samples: list[int] = []

    def play(self, samples: list[int]) -> None:
        self.samples = list(samples)


class FakeCamera:
    """Injected sensor. Not a camera."""

    def __init__(self, samples: list[int] | None = None, symbols: list[bytes] | None = None) -> None:
        self.samples = list(samples or [])
        self.symbols = list(symbols or [])

    def read_ook(self) -> list[int]:
        return list(self.samples)

    def read_symbols(self) -> list[bytes]:
        return list(self.symbols)


class PhotonDriver:
    def __init__(self, *, led: Any = None, camera: Any = None) -> None:
        self.led = led
        self.camera = camera

    def transmit_ook(self, frame: bytes) -> dict[str, Any]:
        try:
            samples = ook_samples(frame)
        except CarrierError as exc:
            return _card(code=exc.code, reason=exc.detail)
        if self.led is None:
            return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY")
        try:
            self.led.play(samples)
        except (OSError, AttributeError) as exc:
            raise CarrierError("CARRIER-OS", "photon write refused") from exc
        return _card(ok=True, handed=True, samples=len(samples))

    def receive_ook(self) -> dict[str, Any]:
        if self.camera is None:
            return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY")
        try:
            samples = self.camera.read_ook()
        except (OSError, AttributeError) as exc:
            raise CarrierError("CARRIER-OS", "photon read refused") from exc
        try:
            frame = ook_frame(samples)
        except CarrierError as exc:
            return _card(code=exc.code, reason=exc.detail)
        return _card(ok=True, handed=True, frame=frame)

    def transmit_qr(self, frame: bytes) -> dict[str, Any]:
        try:
            symbols = animated_symbols(frame)
        except CarrierError as exc:
            return _card(code=exc.code, reason=exc.detail)
        if self.camera is not None:
            self.camera.symbols = list(symbols)
        if self.led is None and self.camera is None:
            return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY", symbols=symbols, count=len(symbols))
        return _card(ok=True, handed=self.led is not None or self.camera is not None, symbols=symbols, count=len(symbols))

    def receive_qr(self) -> dict[str, Any]:
        if self.camera is None:
            return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY")
        try:
            symbols = self.camera.read_symbols()
        except (OSError, AttributeError) as exc:
            raise CarrierError("CARRIER-OS", "photon read refused") from exc
        card = reassemble_symbols(symbols)
        card["readiness"] = NOT_READY
        card["delivered"] = False
        card["live"] = False
        return card


__all__ = [
    "FakeCamera",
    "FakeLed",
    "OOK_MAGIC",
    "PhotonDriver",
    "animated_symbols",
    "camera_status",
    "ook_frame",
    "ook_samples",
    "reassemble_symbols",
]
