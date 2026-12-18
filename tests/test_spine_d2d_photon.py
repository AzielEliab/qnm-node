"""OOK and animated symbols stay NOT-READY. A joined frame is not delivery."""

from __future__ import annotations

from pathlib import Path

import pytest

import qnm  # noqa: F401

from qnsd.spine.carrier import NOT_READY, CarrierError, open_carrier
from qnsd.spine.d2d_photon import (
    FakeCamera,
    FakeLed,
    PhotonDriver,
    animated_symbols,
    camera_status,
    ook_samples,
    reassemble_symbols,
)
from qnsd.spine.handoff import QR_SYMBOL_MAX


def test_camera_import_is_lazy_and_not_ready() -> None:
    source = Path(__file__).resolve().parents[1].joinpath("qnsd/spine/d2d_photon.py").read_text(encoding="utf-8")
    assert "\nimport cv2" not in source
    assert "import cv2" in source
    card = camera_status()
    assert card["readiness"] == NOT_READY
    assert card["live"] is False
    assert card["delivered"] is False
    assert card["mock"] is False
    assert card["code"] == "QNM-RADIO-ABSENT"
    assert isinstance(card["camera_import"], bool)


def test_ook_roundtrip_does_not_claim_delivery() -> None:
    led = FakeLed()
    driver = PhotonDriver(led=led)
    sent = driver.transmit_ook(b"flash-bytes")
    assert sent["ok"] is True
    assert sent["handed"] is True
    assert sent["readiness"] == NOT_READY
    assert sent["live"] is False
    assert sent["delivered"] is False
    assert sent["mock"] is False
    camera = FakeCamera(samples=led.samples)
    heard = PhotonDriver(camera=camera).receive_ook()
    assert heard["ok"] is True
    assert heard["frame"] == b"flash-bytes"
    assert heard["delivered"] is False
    assert heard["live"] is False
    assert heard["readiness"] == NOT_READY
    broken = list(led.samples)
    broken[20] ^= 1
    refused = PhotonDriver(camera=FakeCamera(samples=broken)).receive_ook()
    assert refused["ok"] is False
    assert refused["delivered"] is False
    assert refused["live"] is False
    absent = PhotonDriver().transmit_ook(b"flash-bytes")
    assert absent["code"] == "QNM-RADIO-ABSENT"
    assert absent["readiness"] == NOT_READY


def test_animated_symbols_reassemble_without_delivery() -> None:
    payload = b"q" * 4000
    symbols = animated_symbols(payload)
    assert len(symbols) > 1
    assert all(len(blob) <= QR_SYMBOL_MAX for blob in symbols)
    assert QR_SYMBOL_MAX == 2953
    reversed_symbols = list(reversed(symbols))
    joined = reassemble_symbols(reversed_symbols)
    assert joined["ok"] is True
    assert joined["complete"] is True
    assert joined["frame"] == payload
    assert joined["delivered"] is False
    assert joined["live"] is False
    assert joined["readiness"] == NOT_READY
    partial = reassemble_symbols(symbols[:1])
    assert partial["complete"] is False
    assert partial["delivered"] is False
    camera = FakeCamera()
    sent = PhotonDriver(camera=camera).transmit_qr(payload)
    assert sent["readiness"] == NOT_READY
    assert sent["delivered"] is False
    assert sent["live"] is False
    heard = PhotonDriver(camera=camera).receive_qr()
    assert heard["frame"] == payload
    assert heard["delivered"] is False
    assert heard["readiness"] == NOT_READY


def test_photon_send_stays_not_ready_when_flags_flip() -> None:
    carrier = open_carrier("d2d_photon", probe=lambda: True)
    carrier.implemented = True
    carrier.enabled = True
    carrier.transmit = True
    assert carrier.readiness() == NOT_READY
    assert carrier.honesty()["live"] is False
    assert carrier.honesty()["mock"] is False
    assert "ook" in carrier.honesty()["modes"]
    with pytest.raises(CarrierError) as caught:
        carrier.send(b"frame")
    assert caught.value.code == "CARRIER-NOT-READY"
    with pytest.raises(CarrierError) as caught:
        carrier.recv()
    assert caught.value.code == "CARRIER-NOT-READY"
    led = FakeLed()
    planned = carrier.plan_photon(b"frame", mode="ook", led=led)
    assert planned["ok"] is True
    assert planned["readiness"] == NOT_READY
    assert planned["delivered"] is False
    assert planned["live"] is False
    assert led.samples
    other = open_carrier("d2d_rf", probe=lambda: True)
    with pytest.raises(CarrierError) as caught:
        other.plan_photon(b"frame", led=led)
    assert caught.value.code == "CARRIER-NOT-READY"


def test_photon_refuses_bad_frames_modes_numbers_and_backend_errors() -> None:
    from qnsd.spine.carrier import CARRIER_HELD

    for value in (None, "str", {}, 1.5, 5, True, False, [1, 2], object()):
        with pytest.raises(CarrierError) as caught:
            ook_samples(value)  # type: ignore[arg-type]
        assert caught.value.code == "CARRIER-BYTES"
        with pytest.raises(CarrierError) as caught:
            animated_symbols(value)  # type: ignore[arg-type]
        assert caught.value.code == "CARRIER-BYTES"
    for empty in (b"", bytearray()):
        with pytest.raises(CarrierError) as caught:
            ook_samples(empty)
        assert caught.value.code == "CARRIER-MTU"
        with pytest.raises(CarrierError) as caught:
            animated_symbols(empty)
        assert caught.value.code == "CARRIER-MTU"
    over = b"x" * 65537
    with pytest.raises(CarrierError) as caught:
        ook_samples(over)
    assert caught.value.code == "CARRIER-MTU"
    with pytest.raises(CarrierError) as caught:
        animated_symbols(over)
    assert caught.value.code == "CARRIER-MTU"

    carrier = open_carrier("d2d_photon", probe=lambda: True)
    led = FakeLed()
    for mode in ("flash", "wifi", "", [], {}, None, 1):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_photon(b"frame", mode=mode, led=led)  # type: ignore[arg-type]
        assert caught.value.code == "CARRIER-MODE"
    assert led.samples == []
    for symbol_rate in (True, False, 0, -1, 1.5, float("nan"), float("inf"), "1", 1_000_001):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_photon(b"frame", led=led, symbol_rate=symbol_rate)  # type: ignore[arg-type]
        assert caught.value.code == "PHOTON-PARAM"
    for duty in (True, False, 0, 101, 1.5):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_photon(b"frame", led=led, duty=duty)  # type: ignore[arg-type]
        assert caught.value.code == "PHOTON-PARAM"
    for brightness in (True, -1, 256, 1.5):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_photon(b"frame", led=led, brightness=brightness)  # type: ignore[arg-type]
        assert caught.value.code == "PHOTON-PARAM"
    for chunk_size in (True, False, 74, 2954, 1.5):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_photon(b"frame", mode="qr", led=led, chunk_size=chunk_size)  # type: ignore[arg-type]
        assert caught.value.code == "PHOTON-PARAM"
    assert led.samples == []
    assert carrier.readiness() == NOT_READY
    assert carrier.honesty()["live"] is False

    class _BoomLed:
        def play(self, _samples: list[int]) -> None:
            raise OSError("lamp down")

    class _BoomCamera:
        def read_ook(self) -> list[int]:
            raise AttributeError("sensor missing")

        def read_symbols(self) -> list[bytes]:
            raise OSError("sensor down")

    with pytest.raises(CarrierError) as caught:
        PhotonDriver(led=_BoomLed()).transmit_ook(b"frame")
    assert caught.value.code == "CARRIER-OS"
    assert isinstance(caught.value.__cause__, OSError)
    with pytest.raises(CarrierError) as caught:
        PhotonDriver(camera=_BoomCamera()).receive_ook()
    assert caught.value.code == "CARRIER-OS"
    assert isinstance(caught.value.__cause__, AttributeError)
    with pytest.raises(CarrierError) as caught:
        PhotonDriver(camera=_BoomCamera()).receive_qr()
    assert caught.value.code == "CARRIER-OS"
    assert isinstance(caught.value.__cause__, OSError)

    held = open_carrier("xm_sdars")
    held.held = False
    held.enabled = True
    held.transmit = True
    with pytest.raises(CarrierError) as caught:
        held.plan_photon(b"frame", led=led)
    assert caught.value.code == CARRIER_HELD
    relay = open_carrier("satellite_relay")
    relay.held = False
    relay.enabled = True
    relay.transmit = True
    with pytest.raises(CarrierError) as caught:
        relay.plan_photon(b"frame", led=led)
    assert caught.value.code == CARRIER_HELD
    assert held.honesty()["held"] is True
    assert relay.honesty()["live"] is False
    assert relay.readiness() == NOT_READY
