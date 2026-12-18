"""RF transmit stays on two ISM windows. HELD rows stay refused."""

from __future__ import annotations

from pathlib import Path

import pytest

import qnm  # noqa: F401

from qnsd.spine.carrier import CARRIER_HELD, NOT_READY, RECEIVE_ONLY, CarrierError, open_carrier
from qnsd.spine.d2d_rf import MemoryRadio, RfDriver, decide, sdr_status, tx_window


def test_sdr_import_is_lazy_and_not_ready() -> None:
    source = Path(__file__).resolve().parents[1].joinpath("qnsd/spine/d2d_rf.py").read_text(encoding="utf-8")
    assert "\nimport SoapySDR" not in source
    assert "\nimport gnuradio" not in source
    card = sdr_status()
    assert card["readiness"] == NOT_READY
    assert card["live"] is False
    assert card["delivered"] is False
    assert card["transmit"] is False
    assert card["code"] == "QNM-RADIO-ABSENT"
    assert card["modules"] == []


def test_transmit_only_on_915_lora_and_2_4_ghz() -> None:
    radio = MemoryRadio()
    driver = RfDriver(radio)
    allowed = (902_000_000, 915_000_000, 928_000_000, 2_400_000_000, 2_437_000_000, 2_483_500_000)
    for hz in allowed:
        card = driver.send("d2d_rf", hz, b"frame", held=False, enabled=True, transmit=True)
        assert card["ok"] is True
        assert card["permitted"] is True
        assert card["handed"] is True
        assert card["readiness"] == NOT_READY
        assert card["live"] is False
        assert card["delivered"] is False
        assert card["transmit"] is False
        assert card["mock"] is False
        assert tx_window(hz)
    assert [hz for hz, _blob in radio.tx] == list(allowed)
    radio.tx.clear()
    refused = (
        901_999_999,
        928_000_001,
        433_000_000,
        868_100_000,
        144_390_000,
        14_074_000,
        432_100_000,
        2_330_000_000,
        5_800_000_000,
        100_000_000,
        530_000,
    )
    for hz in refused:
        card = driver.send("d2d_rf", hz, b"nope")
        assert card["ok"] is False
        assert card["code"] == "RF-TX-REFUSED"
        assert card["permitted"] is False
        assert card["delivered"] is False
        assert card["live"] is False
        assert card["readiness"] == NOT_READY
    assert radio.tx == []
    for row in ("am", "fm", "sat_rx"):
        card = driver.send(row, 915_000_000, b"nope")
        assert card["code"] == RECEIVE_ONLY
        assert card["delivered"] is False
    assert radio.tx == []


def test_receive_is_allowed_off_the_transmit_windows() -> None:
    radio = MemoryRadio()
    radio.rx.append((144_390_000, b"heard"))
    card = RfDriver(radio).receive("d2d_rf", 144_390_000)
    assert card["ok"] is True
    assert card["frames"] == [b"heard"]
    assert card["readiness"] == NOT_READY
    assert card["live"] is False
    assert card["delivered"] is False
    assert card["transmit"] is False
    for row, hz in (("am", 1_000_000), ("fm", 100_000_000), ("sat_rx", 1_575_420_000)):
        heard = decide(row, hz, want_tx=False, enabled=True, transmit=True)
        assert heard["ok"] is True
        assert heard["permitted"] is True
        assert heard["live"] is False
        assert heard["readiness"] == NOT_READY
        assert heard["delivered"] is False


def test_held_rows_refuse_send_and_receive_when_flags_flip() -> None:
    radio = MemoryRadio()
    radio.rx.append((915_000_000, b"paid"))
    for row_id in ("xm_sdars", "satellite_relay"):
        driver = RfDriver(radio)
        for want_tx in (True, False):
            card = decide(row_id, 915_000_000, want_tx=want_tx, held=False, enabled=True, transmit=True)
            assert card["code"] == CARRIER_HELD
            assert card["enabled"] is False
            assert card["live"] is False
            assert card["transmit"] is False
            assert card["delivered"] is False
            assert card["spend"] is False
            assert card["sku"] is False
            assert card["readiness"] == NOT_READY
        sent = driver.send(row_id, 915_000_000, b"x", held=False, enabled=True, transmit=True)
        heard = driver.receive(row_id, 915_000_000, held=False, enabled=True, transmit=True)
        assert sent["code"] == heard["code"] == CARRIER_HELD
        assert radio.tx == []
        carrier = open_carrier(row_id)
        carrier.held = False
        carrier.enabled = True
        carrier.transmit = True
        carrier.receive_only = False
        planned = carrier.plan_rf(b"x", hz=915_000_000, want_tx=True, backend=radio)
        inbound = carrier.plan_rf(b"x", hz=915_000_000, want_tx=False, backend=radio)
        assert planned["code"] == inbound["code"] == CARRIER_HELD
        assert planned["live"] is False and inbound["delivered"] is False
        assert carrier.honesty()["held"] is True
        assert carrier.honesty()["live"] is False
        assert carrier.readiness() == NOT_READY
        with pytest.raises(CarrierError) as caught:
            carrier.send(b"x")
        assert caught.value.code == CARRIER_HELD
        with pytest.raises(CarrierError) as caught:
            carrier.recv()
        assert caught.value.code == CARRIER_HELD
    assert radio.tx == []


def test_d2d_rf_send_stays_not_ready() -> None:
    carrier = open_carrier("d2d_rf", probe=lambda: True)
    carrier.implemented = True
    carrier.enabled = True
    carrier.transmit = True
    assert carrier.readiness() == NOT_READY
    assert carrier.honesty()["live"] is False
    assert "lora" in carrier.honesty()["modes"]
    assert "sdr" in carrier.honesty()["modes"]
    with pytest.raises(CarrierError) as caught:
        carrier.send(b"frame")
    assert caught.value.code == "CARRIER-NOT-READY"
    radio = MemoryRadio()
    planned = carrier.plan_rf(b"frame", hz=915_000_000, backend=radio)
    assert planned["ok"] is True
    assert planned["readiness"] == NOT_READY
    assert planned["delivered"] is False
    assert planned["live"] is False
    assert radio.tx == [(915_000_000, b"frame")]


def test_non_bytes_frequencies_modes_and_backend_errors_are_refused() -> None:
    radio = MemoryRadio()
    driver = RfDriver(radio)
    for value in (None, "str", {}, 1.5, 5, True, False, [1, 2], object()):
        card = driver.send("d2d_rf", 915_000_000, value)  # type: ignore[arg-type]
        assert card["code"] == "CARRIER-BYTES"
        assert card["delivered"] is False
        assert card["live"] is False
        assert card["readiness"] == NOT_READY
    assert radio.tx == []
    for empty in (b"", bytearray()):
        card = driver.send("d2d_rf", 915_000_000, empty)
        assert card["code"] == "CARRIER-MTU"
        assert card["delivered"] is False
    over = driver.send("d2d_rf", 915_000_000, b"x" * 65537)
    assert over["code"] == "CARRIER-MTU"
    assert radio.tx == []
    for hz in (True, False, 1.5, float("nan"), float("inf"), float("-inf"), "915", None, {}, -1, 300_000_000_001):
        card = driver.send("d2d_rf", hz, b"frame")  # type: ignore[arg-type]
        assert card["code"] == "RF-RX-REFUSED"
        assert card["permitted"] is False
        assert card["delivered"] is False
    assert radio.tx == []
    direction = decide("d2d_rf", 915_000_000, want_tx=1)  # type: ignore[arg-type]
    assert direction["code"] == "RF-PARAM"
    assert direction["delivered"] is False
    carrier = open_carrier("d2d_rf", probe=lambda: True)
    for mode in ("wifi", "cellular", "", "ham"):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_rf(b"frame", hz=915_000_000, backend=radio, mode=mode)
        assert caught.value.code == "CARRIER-MODE"
    for region in ("ham", "eu-433", "", "part90"):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_rf(b"frame", hz=915_000_000, backend=radio, region=region)
        assert caught.value.code == "CARRIER-MODE"
    for duty in (True, False, 0, 101, 1.5, "10"):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_rf(b"frame", hz=915_000_000, backend=radio, duty=duty)  # type: ignore[arg-type]
        assert caught.value.code == "RF-PARAM"
    for power in (True, -1, 31, 1.5):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_rf(b"frame", hz=915_000_000, backend=radio, power_dbm=power)  # type: ignore[arg-type]
        assert caught.value.code == "RF-PARAM"
    assert radio.tx == []

    class _Boom:
        def transmit(self, _hz: int, _payload: bytes) -> None:
            raise OSError("rf down")

        def capture(self, _hz: int) -> list[bytes]:
            raise AttributeError("rf missing")

    with pytest.raises(CarrierError) as caught:
        RfDriver(_Boom()).send("d2d_rf", 915_000_000, b"frame")
    assert caught.value.code == "CARRIER-OS"
    assert isinstance(caught.value.__cause__, OSError)
    with pytest.raises(CarrierError) as caught:
        RfDriver(_Boom()).receive("d2d_rf", 144_390_000)
    assert caught.value.code == "CARRIER-OS"
    assert isinstance(caught.value.__cause__, AttributeError)
    assert carrier.readiness() == NOT_READY
    assert carrier.honesty()["live"] is False
    held = open_carrier("satellite_relay")
    held.held = False
    held.enabled = True
    held.transmit = True
    refused = held.plan_rf(b"frame", hz=915_000_000, backend=radio)
    assert refused["code"] == CARRIER_HELD
    assert refused["readiness"] == NOT_READY
    assert refused["live"] is False
    assert radio.tx == []


def test_plan_rf_rejects_non_bool_direction_and_unhashable_names() -> None:
    radio = MemoryRadio()
    radio.rx.append((144_390_000, b"heard"))
    carrier = open_carrier("d2d_rf", probe=lambda: True)
    for direction in (1, 0, "tx", "False", None, [1], [], 1.0):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_rf(b"frame", hz=915_000_000, want_tx=direction, backend=radio)  # type: ignore[arg-type]
        assert caught.value.code == "RF-PARAM"
    assert radio.tx == []
    for mode in ([], {}, 1, None):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_rf(b"frame", hz=915_000_000, backend=radio, mode=mode)  # type: ignore[arg-type]
        assert caught.value.code == "CARRIER-MODE"
    for region in ([], {}, 1, None):
        with pytest.raises(CarrierError) as caught:
            carrier.plan_rf(b"frame", hz=915_000_000, backend=radio, region=region)  # type: ignore[arg-type]
        assert caught.value.code == "CARRIER-MODE"
    assert radio.tx == []
    heard = carrier.plan_rf(b"frame", hz=144_390_000, want_tx=False, backend=radio)
    assert heard["ok"] is True
    assert heard["frames"] == [b"heard"]
    assert heard["readiness"] == NOT_READY
    assert heard["live"] is False
    assert heard["delivered"] is False
    assert radio.tx == []
    other = open_carrier("d2d_wifi", probe=lambda: True)
    blocked = other.plan_rf(b"frame", hz=915_000_000, want_tx=True, backend=radio)
    assert blocked["code"] == "RF-TX-REFUSED"
    assert blocked["permitted"] is False
    assert blocked["delivered"] is False
    assert blocked["readiness"] == NOT_READY
    assert radio.tx == []
