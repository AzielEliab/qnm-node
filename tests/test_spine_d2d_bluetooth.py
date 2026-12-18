"""BLE GATT and RFCOMM stay NOT-READY. MTU below 75 is refused."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

import qnm  # noqa: F401

from qnsd.spine.carrier import NOT_READY, CarrierError, open_carrier, serial_unframe
from qnsd.spine.d2d_bluetooth import (
    BLE_DEFAULT_PAYLOAD,
    BLE_WRITE_MAX,
    BluetoothDriver,
    MemoryBlueZ,
    bluez_status,
    gatt_chunks,
    require_exchanged_mtu,
    rfcomm_bytes,
)
from qnsd.spine.handoff import CHUNK_HEADER_LEN, unpack_chunk


def test_bluez_import_is_lazy_and_status_stays_not_ready() -> None:
    source = Path(__file__).resolve().parents[1].joinpath("qnsd/spine/d2d_bluetooth.py").read_text(encoding="utf-8")
    assert "\nimport dbus" not in source
    assert "import dbus" in source
    card = bluez_status()
    assert card["readiness"] == NOT_READY
    assert card["live"] is False
    assert card["delivered"] is False
    assert card["mock"] is False
    assert card["code"] == "QNM-RADIO-ABSENT"
    assert card["header_len"] == 74
    assert isinstance(card["bluez_import"], bool)


def test_mtu_below_75_is_refused_and_75_chunks() -> None:
    assert CHUNK_HEADER_LEN == 74
    for exchanged in (None, BLE_DEFAULT_PAYLOAD, 74, 0, -1):
        with pytest.raises(CarrierError) as caught:
            require_exchanged_mtu(exchanged)
        assert caught.value.code == "BLE-MTU"
    assert require_exchanged_mtu(75) == 75
    frame = b"ble-frame-bytes"
    chunks = gatt_chunks(frame, 75)
    assert chunks
    assert all(len(blob) <= 75 for blob in chunks)
    joined = b"".join(unpack_chunk(blob)["slice"] for blob in chunks)
    assert joined == frame
    backend = MemoryBlueZ()
    card = BluetoothDriver(backend).transmit_gatt(frame, exchanged_mtu=75)
    assert card["ok"] is True
    assert card["handed"] is True
    assert card["readiness"] == NOT_READY
    assert card["live"] is False
    assert card["delivered"] is False
    assert card["mock"] is False
    assert backend.gatt == chunks
    missing = BluetoothDriver(None).transmit_gatt(frame, exchanged_mtu=75)
    assert missing["code"] == "QNM-RADIO-ABSENT"
    assert missing["readiness"] == NOT_READY
    assert missing["live"] is False


def test_rfcomm_uses_length_frame_hash_and_send_stays_not_ready() -> None:
    frame = b"rfcomm-bytes"
    backend = MemoryBlueZ()
    card = BluetoothDriver(backend).transmit_rfcomm(frame)
    assert card["readiness"] == NOT_READY
    assert card["delivered"] is False
    assert card["live"] is False
    blob = backend.rfcomm[0]
    assert blob[:4] == len(frame).to_bytes(4, "big")
    assert blob[4 : 4 + len(frame)] == frame
    assert blob[4 + len(frame) :] == hashlib.sha256(frame).digest()
    assert serial_unframe(blob) == frame
    carrier = open_carrier("d2d_bluetooth", probe=lambda: True)
    carrier.implemented = True
    carrier.enabled = True
    carrier.transmit = True
    assert carrier.readiness() == NOT_READY
    assert carrier.honesty()["live"] is False
    with pytest.raises(CarrierError) as caught:
        carrier.send(frame)
    assert caught.value.code == "CARRIER-NOT-READY"
    planned = carrier.plan_bluetooth(frame, exchanged_mtu=75, backend=backend)
    assert planned["readiness"] == NOT_READY
    assert planned["delivered"] is False
    assert planned["live"] is False
    refused = carrier.plan_bluetooth(frame, exchanged_mtu=20, backend=backend)
    assert refused["code"] == "BLE-MTU"
    assert refused["delivered"] is False
    other = open_carrier("d2d_rf", probe=lambda: True)
    with pytest.raises(CarrierError) as caught:
        other.plan_bluetooth(frame, exchanged_mtu=75, backend=backend)
    assert caught.value.code == "CARRIER-NOT-READY"


def test_non_bytes_frames_are_refused_before_allocation() -> None:
    samples = (None, "str", {}, 1.5, 5, True, False, [1, 2], object())
    for value in samples:
        with pytest.raises(CarrierError) as caught:
            gatt_chunks(value, 75)  # type: ignore[arg-type]
        assert caught.value.code == "CARRIER-BYTES"
        with pytest.raises(CarrierError) as caught:
            rfcomm_bytes(value)  # type: ignore[arg-type]
        assert caught.value.code == "CARRIER-BYTES"
    with pytest.raises(CarrierError) as caught:
        gatt_chunks(b"", 75)
    assert caught.value.code == "CARRIER-MTU"
    with pytest.raises(CarrierError) as caught:
        rfcomm_bytes(b"")
    assert caught.value.code == "CARRIER-MTU"
    over = b"x" * 65537
    with pytest.raises(CarrierError) as caught:
        gatt_chunks(over, 75)
    assert caught.value.code == "CARRIER-MTU"
    with pytest.raises(CarrierError) as caught:
        rfcomm_bytes(over)
    assert caught.value.code == "CARRIER-FRAMING"


def test_exchanged_mtu_bounds_and_unknown_mode_and_backend_errors() -> None:
    assert BLE_WRITE_MAX == 517
    assert require_exchanged_mtu(75) == 75
    assert require_exchanged_mtu(517) == 517
    for exchanged in (None, BLE_DEFAULT_PAYLOAD, True, False, 1.5, "75", {}, [], 5, 74, 0, -1, 518, 65535, 65536):
        with pytest.raises(CarrierError) as caught:
            require_exchanged_mtu(exchanged)  # type: ignore[arg-type]
        assert caught.value.code == "BLE-MTU"
        with pytest.raises(CarrierError) as caught:
            gatt_chunks(b"frame", exchanged)  # type: ignore[arg-type]
        assert caught.value.code == "BLE-MTU"
    carrier = open_carrier("d2d_bluetooth", probe=lambda: True)
    backend = MemoryBlueZ()
    for mode in ("wifi", "gatt", "", "RFCOMM"):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_bluetooth(b"frame", exchanged_mtu=75, backend=backend, mode=mode)
        assert caught.value.code == "CARRIER-MODE"
    assert backend.gatt == []
    assert backend.rfcomm == []

    class _Boom:
        def write_gatt(self, _blob: bytes) -> None:
            raise OSError("gatt down")

        def write_rfcomm(self, _blob: bytes) -> None:
            raise AttributeError("rfcomm missing")

    with pytest.raises(CarrierError) as caught:
        BluetoothDriver(_Boom()).transmit_gatt(b"frame", exchanged_mtu=75)
    assert caught.value.code == "CARRIER-OS"
    assert isinstance(caught.value.__cause__, OSError)
    with pytest.raises(CarrierError) as caught:
        BluetoothDriver(_Boom()).transmit_rfcomm(b"frame")
    assert caught.value.code == "CARRIER-OS"
    assert isinstance(caught.value.__cause__, AttributeError)
    card = bluez_status()
    assert card["readiness"] == NOT_READY
    assert card["live"] is False
    assert card["delivered"] is False
    assert carrier.readiness() == NOT_READY
    assert carrier.honesty()["live"] is False
