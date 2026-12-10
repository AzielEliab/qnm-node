"""Carrier registry, L0 targets, bridge, and honesty gates."""

from __future__ import annotations

import qnm  # noqa: F401

from qnsd.spine.bridge import Bridge
from qnsd.spine.carrier import (
    CARRIER_HELD,
    CARRIER_NOT_READY,
    READY,
    RECEIVE_ONLY,
    REHEARSAL_SCOPE,
    CarrierError,
    chunk_bytes,
    file_drop_ids,
    join_chunks,
    negotiate_bearer,
    open_carrier,
    registry_ids,
    serial_frame,
    serial_unframe,
)
from qnsd.spine.codec import GENESIS, canonical_bytes, key_from_seed
from qnsd.spine.frame import accept_options, emit_packet
from qnsd.spine.l0 import resolve_l0_candidates, resolve_l0_target


def test_only_lan_tcp_is_ready_and_only_in_rehearsal() -> None:
    ready = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    assert ready.readiness() == READY
    assert ready.honesty()["live"] is False
    unproven = open_carrier("d2d_lan", scope="two-host", host="192.168.1.20")
    assert unproven.readiness() != READY
    for carrier_id in registry_ids():
        if carrier_id == "d2d_lan":
            continue
        row = open_carrier(carrier_id, scope=REHEARSAL_SCOPE, probe=lambda: False)
        assert row.readiness() == "NOT-READY"
        assert row.honesty()["live"] is False
        assert row.honesty()["mock"] is False


def test_not_ready_and_receive_only_and_held() -> None:
    for carrier_id in ("d2d_wifi", "wifi-direct", "d2d_bluetooth", "ble", "d2d_nfc", "d2d_serial", "qr", "usb_file_drop", "sd_card"):
        carrier = open_carrier(carrier_id, probe=lambda: False)
        with __import__("pytest").raises(CarrierError) as caught:
            carrier.send(b"{}")
        assert caught.value.code == CARRIER_NOT_READY
    am = open_carrier("am", probe=lambda: False)
    with __import__("pytest").raises(CarrierError) as caught:
        am.send(b"{}")
    assert caught.value.code == RECEIVE_ONLY
    held = open_carrier("satellite_relay").honesty()
    xm = open_carrier("xm_sdars").honesty()
    for row in (held, xm):
        assert row["held"] is True
        assert row["enabled"] is False
        assert row["live"] is False
        assert row["transmit"] is False
        assert row["spend"] is False
        assert row["sku"] is False
    with __import__("pytest").raises(CarrierError) as caught:
        open_carrier("satellite_relay").send(b"{}")
    assert caught.value.code == CARRIER_HELD


def test_hardware_arms_and_absence_refuses() -> None:
    absent = open_carrier("d2d_nfc", probe=lambda: False).honesty()
    assert absent["state"] == "REFUSE"
    assert absent["code"] == "QNM-RADIO-ABSENT"
    assert absent["armed"] is False
    assert absent["live"] is False
    armed = open_carrier("d2d_serial", probe=lambda: True).honesty()
    assert armed["state"] == "ARMED"
    assert armed["armed"] is True
    assert armed["live"] is False
    assert armed["readiness"] == "NOT-READY"
    sd = open_carrier("sd_card", probe=lambda: True).honesty()
    usb = open_carrier("usb_file_drop", probe=lambda: True).honesty()
    assert sd["framing"] == usb["framing"] == "file-drop"
    assert set(file_drop_ids()) == {"usb_file_drop", "sd_card"}


def test_l0_refuses_hub_and_icann() -> None:
    for host in ("hub.aziel", "aziel-runtime.vibelock.workers.dev", "example.com", "example.org"):
        refused = resolve_l0_target(host, sidenet_available=True)
        assert refused["ok"] is False
        assert refused["host"] == ""
        assert refused["cap7_resolves_to_hub"] is False
        assert "hub-sites-fraggate" not in refused["path"]
    picked = resolve_l0_candidates(
        [
            {"host": "10.1.0.8", "role": "sidenet"},
            {"host": "example.com", "role": "hub"},
        ],
        sidenet_available=True,
    )
    assert picked["host"] == "10.1.0.8"
    assert picked["path"] == "aznet-sidenet"
    down = resolve_l0_candidates(
        [
            {"host": "10.1.0.8", "role": "sidenet"},
            {"host": "aziel-runtime.vibelock.workers.dev", "role": "hub"},
        ],
        sidenet_available=False,
    )
    assert down["ok"] is False
    assert down["host"] == ""


def test_bearer_refuse_stays_on_icann_and_cap7() -> None:
    for name in ("icann", "cap7-egress"):
        row = negotiate_bearer(name)
        assert row["code"] == "AZP-BEARER-REFUSE"
        assert row["live"] is False
        assert row["public_icann"] is False
        assert row["cap7_public_egress"] is False


def test_serial_framing_and_shared_chunking() -> None:
    payload = b"frame-bytes"
    assert serial_unframe(serial_frame(payload)) == payload
    for mtu in (180, 256):
        assert join_chunks(chunk_bytes(payload, mtu)) == payload


def test_every_carrier_uses_the_same_verify_path() -> None:
    sender = key_from_seed(b"\x11" * 32)
    receiver = key_from_seed(b"\x12" * 32)
    packet = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=b"bridge",
    )
    raw = canonical_bytes(packet)
    bad = b'{"a":1,"a":2}'
    carriers = {carrier_id: open_carrier(carrier_id, scope=REHEARSAL_SCOPE, probe=lambda: False) for carrier_id in registry_ids()}
    from qnsd.spine.frame import empty_chain

    bridge = Bridge(carriers, empty_chain())
    reasons = set()
    paths = set()
    for carrier_id in registry_ids():
        result = bridge.ingest(bad, carrier_id, accept_options(expected_tip=GENESIS))
        reasons.add(result["reason"])
        paths.add(result["verify_path"])
        assert result["code"] == "DUPLICATE_JSON_KEY"
        assert result["forwarded"] if False else result["ok"] is False
    assert reasons == {"duplicate json key"}
    assert paths == {"spine.accept_frame_bytes"}
    class Sink:
        def __init__(self) -> None:
            self.chunks: list[bytes] = []

        def sendall(self, data: bytes) -> None:
            self.chunks.append(data)

    sink = Sink()
    carriers["d2d_lan"]._sock = sink  # type: ignore[assignment]
    forwarded = bridge.relay(raw, src="d2d_wifi", dst="d2d_nfc", options=accept_options(expected_tip=GENESIS, payload=b"bridge"))
    assert forwarded["verified_before_forward"] is True
    assert forwarded["ok"] is False
    assert forwarded["code"] == CARRIER_NOT_READY
    assert forwarded["frame_hash"]
    again = bridge.relay(raw, src="d2d_wifi", dst="d2d_lan", options=accept_options(expected_tip=forwarded["frame_hash"], payload=b"bridge"))
    assert again["deduped"] is True
    assert again["forwarded"] is False
    assert sink.chunks == []
    from qnsd.spine.frame import emit_ack

    ack = emit_ack(
        receiver[0],
        src_handle=receiver[3],
        dst_handle=sender[3],
        public_key=receiver[2],
        seq=1,
        prev_hash=GENESIS,
        payload_hash_hex=packet["payload_hash"],
        packet_id=forwarded["frame_hash"],
        ack_level="received",
    )
    returned = bridge.return_ack(
        canonical_bytes(ack),
        ingress="am",
        transmit="d2d_lan",
        options=accept_options(expected_tip=GENESIS),
    )
    assert returned["forwarded"] is True
    assert returned["verify_path"] == "spine.accept_frame_bytes"
    assert sink.chunks
    blocked_bridge = Bridge(carriers, empty_chain())
    blocked_bridge.relay(raw, src="d2d_wifi", dst="d2d_nfc", options=accept_options(expected_tip=GENESIS, payload=b"bridge"))
    blocked = blocked_bridge.return_ack(
        canonical_bytes(ack),
        ingress="fm",
        transmit="am",
        options=accept_options(expected_tip=GENESIS),
    )
    assert blocked["forwarded"] is False
    assert blocked["code"] == RECEIVE_ONLY
