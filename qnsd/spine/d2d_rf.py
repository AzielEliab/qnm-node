"""SDR and LoRa policy for ``d2d_rf``.

Transmit is allowed only in the 902–928 MHz Part 15 window (915 MHz
LoRa) and the 2.4 GHz ISM window. Amateur bands and every other
frequency are refused. No license is recorded here. Receive may tune
any non-negative frequency. ``xm_sdars`` and ``satellite_relay`` stay
HELD and refuse both directions even if the caller flips their flags.

An SDR library is imported only when status is asked. Absence is
NOT-READY. Presence is still NOT-READY. There is no two-host proof.

Author: Aziel Eliab
License: Apache-2.0
"""

from __future__ import annotations

from typing import Any

from qnsd.spine.carrier import CARRIER_HELD, NOT_READY, RECEIVE_ONLY, CarrierError
from qnsd.spine.codec import AUTHOR

# Inclusive Hertz windows. 433 MHz and 868 MHz are not in this list.
TX_WINDOWS = (
    ("ism-915-lora", 902_000_000, 928_000_000),
    ("ism-2400", 2_400_000_000, 2_483_500_000),
)
HELD_ROWS = frozenset({"xm_sdars", "satellite_relay", "xm", "satellite"})
RECEIVE_ONLY_ROWS = frozenset({"am", "fm", "sat_rx"})
TX_ROWS = frozenset({"d2d_rf", "rf"})
RF_MODES = frozenset({"sdr", "lora"})
RF_REGIONS = frozenset({"ism"})
FRAME_MAX = 65536
HZ_MAX = 300_000_000_000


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
        "permitted": False,
        "transmit": False,
        "enabled": False,
        "spend": False,
        "sku": False,
        "decryption_complete": False,
        "author": AUTHOR,
    }
    row.update(extra)
    row["live"] = False
    row["readiness"] = NOT_READY
    row["delivered"] = False
    row["mock"] = False
    row["transmit"] = False
    row["spend"] = False
    row["sku"] = False
    row["decryption_complete"] = False
    row["author"] = AUTHOR
    if row.get("code") == CARRIER_HELD:
        row["enabled"] = False
        row["permitted"] = False
    return row


def tx_window(hz: int) -> str:
    if isinstance(hz, bool) or not isinstance(hz, int):
        return ""
    for name, low, high in TX_WINDOWS:
        if low <= hz <= high:
            return name
    return ""


def sdr_status() -> dict[str, Any]:
    """Lazy SDR import. The row stays NOT-READY either way."""
    found: list[str] = []
    for name in ("SoapySDR", "gnuradio"):
        try:
            __import__(name)
        except Exception:
            continue
        found.append(name)
    return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY", modules=found)


def decide(row: str, hz: int, *, want_tx: bool, **_ignored: Any) -> dict[str, Any]:
    """Ignore runtime flag flips. HELD rows do not send or receive."""
    if not isinstance(want_tx, bool):
        return _card(code="RF-PARAM", reason="direction refused")
    if row in HELD_ROWS:
        return _card(code=CARRIER_HELD, reason="paid path stays HELD", held=True)
    if isinstance(hz, bool) or not isinstance(hz, int) or hz < 0 or hz > HZ_MAX:
        return _card(code="RF-RX-REFUSED", reason="frequency refused")
    if want_tx:
        if row in RECEIVE_ONLY_ROWS:
            return _card(code=RECEIVE_ONLY, reason="receive-only carrier refuses send")
        window = tx_window(hz) if row in TX_ROWS else ""
        if not window:
            return _card(code="RF-TX-REFUSED", reason="transmit refused; no license confirmed")
        return _card(ok=True, permitted=True, window=window, enabled=True)
    return _card(ok=True, permitted=True, window=tx_window(hz), enabled=True)


class MemoryRadio:
    """Injected baseband. Not an SDR."""

    def __init__(self) -> None:
        self.tx: list[tuple[int, bytes]] = []
        self.rx: list[tuple[int, bytes]] = []

    def transmit(self, hz: int, payload: bytes) -> None:
        raw = _frame_bytes(payload)
        self.tx.append((int(hz), raw))

    def capture(self, hz: int) -> list[bytes]:
        return [blob for freq, blob in self.rx if freq == hz]


class RfDriver:
    def __init__(self, backend: Any = None) -> None:
        self.backend = backend

    def send(self, row: str, hz: int, payload: bytes, **flags: Any) -> dict[str, Any]:
        try:
            raw = _frame_bytes(payload)
        except CarrierError as exc:
            return _card(code=exc.code, reason=exc.detail)
        card = decide(row, hz, want_tx=True, **flags)
        if not card["ok"]:
            return card
        if self.backend is None:
            return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY", permitted=True, window=card.get("window", ""))
        try:
            self.backend.transmit(hz, raw)
        except (OSError, AttributeError, TypeError, ValueError, RuntimeError) as exc:
            raise CarrierError("CARRIER-OS", "rf write refused") from exc
        return _card(ok=True, permitted=True, handed=True, window=card.get("window", ""))

    def receive(self, row: str, hz: int, **flags: Any) -> dict[str, Any]:
        card = decide(row, hz, want_tx=False, **flags)
        if not card["ok"]:
            return card
        if self.backend is None:
            return _card(code="QNM-RADIO-ABSENT", reason="NOT-READY", permitted=True)
        try:
            frames = list(self.backend.capture(hz))
        except (OSError, AttributeError, TypeError, ValueError, RuntimeError) as exc:
            raise CarrierError("CARRIER-OS", "rf read refused") from exc
        return _card(ok=True, permitted=True, handed=True, frames=frames)


__all__ = [
    "HELD_ROWS",
    "TX_WINDOWS",
    "MemoryRadio",
    "RfDriver",
    "decide",
    "sdr_status",
    "tx_window",
]
