"""BLE GATT and RFCOMM framing for ``d2d_bluetooth``.

BlueZ is imported only when a caller asks whether the module is
present. A missing import is NOT-READY. A present import is still
NOT-READY: there is no two-host proof. The chunk header is 74 bytes,
so an MTU exchange below 75 is refused. The default 20-byte ATT
payload cannot carry that header.

Author: Aziel Eliab
License: Apache-2.0
"""

from __future__ import annotations

from typing import Any

from qnsd.spine.carrier import NOT_READY, CarrierError, serial_frame, serial_unframe
from qnsd.spine.codec import AUTHOR
from qnsd.spine.handoff import CHUNK_HEADER_LEN, MIN_CHUNK_MTU, chunk_frame

BLE_DEFAULT_PAYLOAD = 20
# Bluetooth LE ATT_MTU tops out at 517. This hop uses that as the write cap.
BLE_WRITE_MAX = 517


def _frame_bytes(frame: Any) -> bytes:
    """Refuse a non-byte value before ``bytes(n)`` can allocate ``n`` zeros."""
    if not isinstance(frame, (bytes, bytearray)):
        raise CarrierError("CARRIER-BYTES", "carrier moves bytes only")
    raw = bytes(frame)
    if not raw:
        raise CarrierError("CARRIER-MTU", "empty frame refused")
    return raw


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


def require_exchanged_mtu(exchanged: int | None) -> int:
    """Refuse until the negotiated write size can hold the 74-byte header.

    The write size is not a bool. It is at least 75 and at most 517.
    """
    if exchanged is None or exchanged == BLE_DEFAULT_PAYLOAD:
        raise CarrierError("BLE-MTU", "no mtu exchange; 20-byte default cannot carry a 74-byte header")
    if isinstance(exchanged, bool) or not isinstance(exchanged, int):
        raise CarrierError("BLE-MTU", "mtu exchange refused")
    if exchanged < MIN_CHUNK_MTU:
        raise CarrierError("BLE-MTU", "mtu exchange below 75")
    if exchanged > BLE_WRITE_MAX:
        raise CarrierError("BLE-MTU", "mtu exchange above 517")
    return exchanged


def gatt_chunks(frame: bytes, exchanged_mtu: int | None) -> list[bytes]:
    raw = _frame_bytes(frame)
    mtu = require_exchanged_mtu(exchanged_mtu)
    chunks = chunk_frame(raw, mtu)
    if any(len(blob) > mtu for blob in chunks):
        raise CarrierError("BLE-MTU", "chunk exceeds exchanged mtu")
    return chunks


def rfcomm_bytes(frame: bytes) -> bytes:
    """RFCOMM is a byte stream. It uses length, frame, then hash."""
    return serial_frame(_frame_bytes(frame))


def bluez_status() -> dict[str, Any]:
    """Lazy BlueZ import. Missing or present, the row stays NOT-READY."""
    found = False
    try:
        import dbus  # noqa: F401
    except Exception:
        found = False
    else:
        found = True
    return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY", bluez_import=found, header_len=CHUNK_HEADER_LEN)


class MemoryBlueZ:
    """Injected GATT and RFCOMM writes. Not a radio."""

    def __init__(self) -> None:
        self.gatt: list[bytes] = []
        self.rfcomm: list[bytes] = []

    def write_gatt(self, blob: bytes) -> None:
        self.gatt.append(bytes(blob))

    def write_rfcomm(self, blob: bytes) -> None:
        self.rfcomm.append(bytes(blob))


class BluetoothDriver:
    def __init__(self, backend: Any = None) -> None:
        self.backend = backend

    def transmit_gatt(self, frame: bytes, *, exchanged_mtu: int | None) -> dict[str, Any]:
        try:
            chunks = gatt_chunks(frame, exchanged_mtu)
        except CarrierError as exc:
            return _card(code=exc.code, reason=exc.detail)
        if self.backend is None:
            return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY")
        try:
            for blob in chunks:
                self.backend.write_gatt(blob)
        except (OSError, AttributeError, TypeError, ValueError, RuntimeError) as exc:
            raise CarrierError("CARRIER-OS", "bluetooth write refused") from exc
        return _card(ok=True, handed=True, chunks=len(chunks), mtu=exchanged_mtu)

    def transmit_rfcomm(self, frame: bytes) -> dict[str, Any]:
        try:
            blob = rfcomm_bytes(frame)
        except CarrierError as exc:
            return _card(code=exc.code, reason=exc.detail)
        if self.backend is None:
            return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY")
        try:
            self.backend.write_rfcomm(blob)
        except (OSError, AttributeError, TypeError, ValueError, RuntimeError) as exc:
            raise CarrierError("CARRIER-OS", "bluetooth write refused") from exc
        opened = serial_unframe(blob)
        if opened != _frame_bytes(frame):
            return _card(code="CARRIER-FRAMING", reason="rfcomm frame refused")
        return _card(ok=True, handed=True, chunks=1)


__all__ = [
    "BLE_DEFAULT_PAYLOAD",
    "BluetoothDriver",
    "MemoryBlueZ",
    "bluez_status",
    "gatt_chunks",
    "require_exchanged_mtu",
    "rfcomm_bytes",
]
