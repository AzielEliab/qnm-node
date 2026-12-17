"""Carrier registry, L0 targets, bridge, and honesty gates."""

from __future__ import annotations

from pathlib import Path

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
    probe_serial,
    registry_ids,
    serial_frame,
    serial_unframe,
)
from qnsd.spine.codec import GENESIS, canonical_bytes, key_from_seed
from qnsd.spine.frame import accept_options, emit_packet
from qnsd.spine.l0 import resolve_l0_candidates, resolve_l0_target


def test_only_lan_tcp_is_ready_and_only_in_rehearsal() -> None:
    idle = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    assert idle.readiness() != READY
    assert "127.0.0.1" not in __import__("json").dumps(idle.honesty())
    assert "host" not in idle.honesty()
    other = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    other.bind("127.0.0.1", 0)
    port = other._server.getsockname()[1]

    def _accept() -> None:
        other.accept(timeout=2)

    thread = __import__("threading").Thread(target=_accept)
    thread.start()
    idle.connect("127.0.0.1", port)
    thread.join(2)
    assert idle.readiness() == READY
    assert idle.honesty()["live"] is False
    idle.close()
    other.close()
    lan_addr = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="192.168.1.5")
    assert lan_addr.readiness() != READY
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
        assert caught.value.code == "QNM-RADIO-ABSENT"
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


def test_other_carriers_stay_not_ready_when_flags_flip() -> None:
    for carrier_id in ("d2d_wifi", "d2d_bluetooth", "d2d_rf", "d2d_photon", "d2d_nfc", "d2d_serial"):
        row = open_carrier(carrier_id, scope=REHEARSAL_SCOPE, probe=lambda: True)
        row.implemented = True
        row.enabled = True
        row.transmit = True
        card = row.honesty()
        assert card["readiness"] == "NOT-READY"
        assert card["live"] is False
        assert card["mock"] is False
        assert card["state"] == "ARMED"
        with __import__("pytest").raises(CarrierError) as caught:
            row.send(b"{}")
        assert caught.value.code == CARRIER_NOT_READY
        with __import__("pytest").raises(CarrierError) as caught:
            row.recv()
        assert caught.value.code == CARRIER_NOT_READY


def test_held_rows_refuse_send_and_recv_when_flags_flip() -> None:
    """Catalog HELD stays refused if the instance flags are flipped."""
    for carrier_id in ("satellite_relay", "xm_sdars"):
        row = open_carrier(carrier_id)
        row.held = False
        row.enabled = True
        row.transmit = True
        row.receive_only = False
        card = row.honesty()
        assert card["held"] is True
        assert card["enabled"] is False
        assert card["live"] is False
        assert card["transmit"] is False
        assert card["spend"] is False
        assert card["sku"] is False
        assert card["readiness"] == "NOT-READY"
        assert card["mock"] is False
        with __import__("pytest").raises(CarrierError) as caught:
            row.send(b"{}")
        assert caught.value.code == CARRIER_HELD
        with __import__("pytest").raises(CarrierError) as caught:
            row.recv()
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
    assert set(file_drop_ids()) == {"usb_file_drop", "usb_drop", "sd_card"}


def test_l0_refuses_numeric_aliases_and_cap7_names() -> None:
    for host in ("134744072", "0x8080808", "8.8.8.8", "010.010.010.010"):
        refused = resolve_l0_target(host)
        assert refused["ok"] is False
        assert refused["host"] == ""
    az = resolve_l0_target("garden.az")
    assert az["ok"] is False
    assert az["host"] == ""
    assert az["code"] == "CAP7-NO-OS-DNS"
    assert az["public_index"] == "garden.aziel"
    assert az["cap7_is_icann"] is False
    assert az["os_dns"] is False
    cap7 = resolve_l0_target("garden.aziel")
    assert cap7["ok"] is False
    assert cap7["code"] == "CAP7-NO-OS-DNS"
    assert cap7["public_index"] == "garden.aziel"
    assert cap7["host"] == ""
    source = Path(__file__).resolve().parents[1].joinpath("qnsd/spine/l0.py").read_text(encoding="utf-8")
    assert "getaddrinfo" not in source
    assert "gethostbyname" not in source
    assert resolve_l0_target("10.1.0.8")["host"] == "10.1.0.8"


def test_accept_times_out_and_serial_ignores_phantom_uart(tmp_path: Path) -> None:
    carrier = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    carrier.bind("127.0.0.1", 0)
    try:
        carrier.accept(timeout=0.05)
    except CarrierError as exc:
        assert exc.code == "CARRIER-TIMEOUT"
    else:
        raise AssertionError("accept waited without a peer")
    finally:
        carrier.close()
    dev = tmp_path / "dev"
    sysfs = tmp_path / "sys"
    phantom = sysfs / "class" / "tty" / "ttyS0" / "device"
    phantom.mkdir(parents=True)
    dev.mkdir()
    (dev / "ttyS0").write_text("", encoding="utf-8")
    (phantom / "port").write_text("0\n", encoding="utf-8")
    assert probe_serial(dev, sysfs) is False
    (dev / "ttyUSB0").write_text("", encoding="utf-8")
    assert probe_serial(dev, sysfs) is True


def test_dot_az_is_cap7_and_never_calls_system_dns(monkeypatch) -> None:
    import socket

    def _dns(*_args, **_kwargs):
        raise AssertionError("system dns")

    monkeypatch.setattr(socket, "getaddrinfo", _dns)
    monkeypatch.setattr(socket, "gethostbyname", _dns)
    monkeypatch.setattr("qnsd.spine.l0.socket.getaddrinfo", _dns)
    monkeypatch.setattr("qnsd.spine.l0.socket.gethostbyname", _dns)
    monkeypatch.setattr("qnsd.spine.carrier.socket.getaddrinfo", _dns)
    monkeypatch.setattr("qnsd.spine.carrier.socket.gethostbyname", _dns)
    for name in ("garden.az", "Garden.AZ", "az", "notes.aziel"):
        refused = resolve_l0_target(name)
        assert refused["code"] == "CAP7-NO-OS-DNS"
        assert refused["host"] == ""
        assert refused["os_dns"] is False
        assert refused["cap7_is_icann"] is False
        assert not str(refused["public_index"]).endswith(".az")
    assert resolve_l0_target("garden.az")["public_index"] == "garden.aziel"
    assert resolve_l0_target("notes.aziel")["public_index"] == "notes.aziel"
    carrier = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    try:
        carrier.connect("garden.az", 9)
    except CarrierError as exc:
        assert exc.code == "CAP7-NO-OS-DNS"
    else:
        raise AssertionError("a .az name reached the socket")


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
    import hashlib

    payload = b"frame-bytes"
    framed = serial_frame(payload)
    assert framed[:4] == len(payload).to_bytes(4, "big")
    assert framed[4 : 4 + len(payload)] == payload
    assert framed[4 + len(payload) :] == hashlib.sha256(payload).digest()
    assert serial_unframe(framed) == payload
    legacy = len(payload).to_bytes(4, "big") + hashlib.sha256(payload).digest() + payload
    try:
        serial_unframe(legacy)
    except CarrierError as exc:
        assert exc.code == "CARRIER-FRAMING"
    else:
        raise AssertionError("length-hash-frame was accepted")
    try:
        serial_frame(b"x" * 65537)
    except CarrierError as exc:
        assert exc.code == "CARRIER-FRAMING"
    else:
        raise AssertionError("oversize serial frame was accepted")
    over = b"y" * 65537
    over_digest = hashlib.sha256(over).digest()
    over_blob = len(over).to_bytes(4, "big") + over + over_digest
    try:
        serial_unframe(over_blob)
    except CarrierError as exc:
        assert exc.code == "CARRIER-FRAMING"
        assert "oversize" in exc.detail
    else:
        raise AssertionError("serial length above 65536 was accepted")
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
    assert forwarded["code"] == "QNM-RADIO-ABSENT"
    assert forwarded["frame_hash"]
    assert bridge.chain["tips"]["packets"] == {}
    assert forwarded["frame_hash"] not in bridge.seen
    retried = bridge.relay(raw, src="d2d_wifi", dst="d2d_lan", options=accept_options(expected_tip=GENESIS, payload=b"bridge"))
    assert retried["forwarded"] is True
    assert retried["deduped"] is False
    assert sink.chunks
    before = len(sink.chunks)
    again = bridge.relay(raw, src="d2d_wifi", dst="d2d_lan", options=accept_options(expected_tip=retried["frame_hash"], payload=b"bridge"))
    assert again["deduped"] is True
    assert again["forwarded"] is False
    assert len(sink.chunks) == before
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
    from qnsd.spine.frame import accept_frame_bytes

    blocked_bridge = Bridge(carriers, empty_chain())
    assert accept_frame_bytes(blocked_bridge.chain, raw, accept_options(expected_tip=GENESIS, payload=b"bridge"))["ok"] is True
    blocked = blocked_bridge.return_ack(
        canonical_bytes(ack),
        ingress="fm",
        transmit="am",
        options=accept_options(expected_tip=GENESIS),
    )
    assert blocked["forwarded"] is False
    assert blocked["code"] == RECEIVE_ONLY
    assert "acks" not in blocked_bridge.chain["tips"] or blocked_bridge.chain["tips"]["acks"] == {}


def test_bridge_does_not_forward_an_unverified_frame() -> None:
    sender = key_from_seed(b"\x31" * 32)
    receiver = key_from_seed(b"\x32" * 32)
    frame = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=b"unverified",
    )
    frame["sig"] = ("A" if frame["sig"][:1] != "A" else "B") + frame["sig"][1:]
    from qnsd.spine.frame import empty_chain

    class Sink:
        def __init__(self) -> None:
            self.chunks: list[bytes] = []

        def sendall(self, data: bytes) -> None:
            self.chunks.append(data)

    lan = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    lan._sock = Sink()  # type: ignore[assignment]
    bridge = Bridge({"d2d_wifi": open_carrier("d2d_wifi", probe=lambda: False), "d2d_lan": lan}, empty_chain())
    result = bridge.relay(
        canonical_bytes(frame),
        src="d2d_wifi",
        dst="d2d_lan",
        options=accept_options(expected_tip=GENESIS, payload=b"unverified"),
    )
    assert result["ok"] is False
    assert result["reason"] == "signature does not verify"
    assert result.get("forwarded") is False
    assert lan._sock.chunks == []
    assert bridge.chain["tips"]["packets"] == {}
    assert bridge.seen == set()


def test_seen_and_refusal_log_are_bounded(tmp_path: Path) -> None:
    from qnsd.spine.codec import key_from_seed as make_key
    from qnsd.spine.frame import empty_chain
    from qnsd.spine.refusal import RefusalLog

    private, _raw, public, _handle = make_key(b"\x41" * 32)
    log = RefusalLog(tmp_path / "refusals.jsonl", private, public, max_records=2)
    first = log.seal(reason="one", code="A", claimed_hash=GENESIS, claimed_signer="")
    second = log.seal(reason="two", code="B", claimed_hash=GENESIS, claimed_signer="")
    third = log.seal(reason="three", code="C", claimed_hash=GENESIS, claimed_signer="")
    assert first.get("stored") is True
    assert second.get("stored") is True
    assert third["stored"] is False
    assert third["code"] == "REFUSAL-LOG-FULL"
    assert sum(1 for line in (tmp_path / "refusals.jsonl").read_text(encoding="utf-8").splitlines() if line) == 2
    bridge = Bridge({}, empty_chain(), seen_max=1)
    bridge.seen.add("ab" * 32)
    full = bridge._commit_after_send(b"{}", "missing", {"ok": True, "frame_hash": "cd" * 32, "carrier_id": "d2d_lan"}, None)
    assert full["code"] == "BRIDGE-SEEN-FULL"
    assert len(bridge.seen) == 1
    checked = log.verify_all()
    assert checked["ok"] is True
    assert checked["count"] == 2
    lines = (tmp_path / "refusals.jsonl").read_text(encoding="utf-8").splitlines()
    row = __import__("json").loads(lines[0])
    row["sig"] = ("A" if not str(row["sig"]).startswith("A") else "B") + str(row["sig"])[1:]
    lines[0] = __import__("json").dumps(row, sort_keys=True, separators=(",", ":"))
    (tmp_path / "refusals.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    tampered = log.verify_all()
    assert tampered["ok"] is False
    assert tampered["reason"] == "refusal signature does not verify"


def test_sidenet_allowlist_trailing_dot_and_nul() -> None:
    for host in ("2002::1", "2001:0::1", "::ffff:0.0.0.0", "::ffff:10.1.0.8", "::ffff:8.8.8.8"):
        refused = resolve_l0_target(host)
        assert refused["ok"] is False
        assert refused["host"] == ""
    dotted = resolve_l0_target("garden.az.")
    assert dotted["code"] == "CAP7-NO-OS-DNS"
    assert dotted["public_index"] == "garden.aziel"
    nul = resolve_l0_target("127.0.0.1\x00")
    assert nul["code"] == "NUL"
    assert nul["ok"] is False


def test_bind_names_never_reach_the_socket(monkeypatch) -> None:
    import socket

    binds: list[object] = []

    class Fake:
        def __init__(self, *_args, **_kwargs) -> None:
            pass

        def bind(self, address) -> None:
            binds.append(address)

        def connect(self, address) -> None:
            binds.append(("connect", address))

        def close(self) -> None:
            pass

        def setsockopt(self, *_args) -> None:
            pass

        def settimeout(self, *_args) -> None:
            pass

        def getsockname(self):
            return ("127.0.0.1", 0)

        def getpeername(self):
            return ("127.0.0.1", 1)

    monkeypatch.setattr(socket, "socket", lambda *_args, **_kwargs: Fake())
    monkeypatch.setattr("qnsd.spine.carrier.socket.socket", lambda *_args, **_kwargs: Fake())

    def _no_dns(*_args, **_kwargs):
        raise AssertionError("system dns")

    monkeypatch.setattr(socket, "gethostbyname", _no_dns)
    monkeypatch.setattr("qnsd.spine.carrier.socket.gethostbyname", _no_dns)
    carrier = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    for host, code in (("foo.az", "CAP7-NO-OS-DNS"), ("dns.google", "L0-TARGET-REFUSED"), ("8.8.8.8", "L0-TARGET-REFUSED")):
        binds.clear()
        carrier.host = host
        try:
            carrier.connect("127.0.0.1", 9)
        except CarrierError as exc:
            assert exc.code == code
        else:
            raise AssertionError(host)
        assert all(host not in str(item) for item in binds)


def test_ipv6_literal_does_not_call_libc_and_ports_are_coded() -> None:
    import socket

    calls: list[tuple] = []
    real = socket.getaddrinfo

    def _numeric(host, port, family=0, socktype=0, proto=0, flags=0):
        calls.append((host, flags))
        if not flags & socket.AI_NUMERICHOST:
            raise AssertionError("libc lookup")
        if ":" in str(host) or any(ch.isalpha() for ch in str(host)):
            raise AssertionError(host)
        return real(host, port, family, socktype, proto, flags)

    carrier = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    try:
        carrier.connect("fe80::1", 9)
    except CarrierError as exc:
        assert exc.code == "AF-INET-LITERAL"
    else:
        raise AssertionError("ipv6 reached the socket")
    assert calls == []
    try:
        carrier.bind("127.0.0.1", 99999)
    except CarrierError as exc:
        assert exc.code == "CARRIER-OVERFLOW"
    else:
        raise AssertionError("overflow escaped")
    try:
        carrier.bind("127.0.0.1", "nope")  # type: ignore[arg-type]
    except CarrierError as exc:
        assert exc.code == "CARRIER-TYPE"
    else:
        raise AssertionError("type error escaped")
    _numeric("127.0.0.1", 0, socket.AF_INET, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST)


def test_restart_refuses_a_replayed_frame(tmp_path: Path) -> None:
    from qnsd.spine.session import Endpoint

    sender = key_from_seed(b"\x51" * 32)
    node = Endpoint(tmp_path, open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1"))
    payload = b"replay"
    frame = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=node.handle,
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=payload,
    )
    raw = canonical_bytes(frame)
    options = {**accept_options(expected_tip=GENESIS, payload=payload), "peer_handle": sender[3]}
    first = node.ingest(raw, options)
    assert first["ok"] is True
    restarted = Endpoint(tmp_path, open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1"))
    again = restarted.ingest(raw, options)
    assert again["ok"] is False
    at_tip = restarted.ingest(raw, {**accept_options(expected_tip=first["frame_hash"], payload=payload), "peer_handle": sender[3]})
    assert at_tip["ok"] is False
    assert at_tip["reason"] == "sequence replay"
    nxt = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=node.handle,
        public_key=sender[2],
        seq=2,
        prev_hash=first["frame_hash"],
        payload=payload,
    )
    followed = restarted.ingest(
        canonical_bytes(nxt),
        {**accept_options(expected_tip=first["frame_hash"], payload=payload), "peer_handle": sender[3]},
    )
    assert followed["ok"] is True


def test_absent_hardware_is_a_refusal_and_full_seen_is_coded() -> None:
    from qnsd.spine.frame import empty_chain

    try:
        open_carrier("d2d_nfc", probe=lambda: False).recv()
    except CarrierError as exc:
        assert exc.code == "QNM-RADIO-ABSENT"
    else:
        raise AssertionError("absent recv was accepted")
    sender = key_from_seed(b"\x61" * 32)
    receiver = key_from_seed(b"\x62" * 32)
    frame = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=b"cap",
    )
    bridge = Bridge(
        {"d2d_lan": open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")},
        empty_chain(),
        seen_max=0,
    )
    capped = bridge.relay(
        canonical_bytes(frame),
        src="d2d_lan",
        dst="d2d_lan",
        options=accept_options(expected_tip=GENESIS, payload=b"cap"),
    )
    assert capped["ok"] is False
    assert capped["code"] == "BRIDGE-SEEN-FULL"


def test_bind_and_connect_make_no_socket_call_for_public_targets(monkeypatch) -> None:
    import qnsd.spine.carrier as carrier_mod

    calls = {"socket": 0, "bind": [], "connect": []}

    class Fake:
        def __init__(self, *_args, **_kwargs) -> None:
            calls["socket"] += 1

        def bind(self, address) -> None:
            calls["bind"].append(address)

        def connect(self, address) -> None:
            calls["connect"].append(address)

        def close(self) -> None:
            pass

        def setsockopt(self, *_args) -> None:
            pass

        def settimeout(self, *_args) -> None:
            pass

        def listen(self, *_args) -> None:
            pass

    monkeypatch.setattr(carrier_mod.socket, "socket", lambda *_a, **_k: Fake())
    carrier = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    for host in ("8.8.8.8", "dns.google"):
        calls["socket"] = 0
        calls["bind"].clear()
        calls["connect"].clear()
        try:
            carrier.bind(host, 9)
        except CarrierError as exc:
            assert exc.code == "L0-TARGET-REFUSED"
        else:
            raise AssertionError(host)
        assert calls == {"socket": 0, "bind": [], "connect": []}
        try:
            carrier.connect(host, 9)
        except CarrierError as exc:
            assert exc.code == "L0-TARGET-REFUSED"
        else:
            raise AssertionError(host)
        assert calls == {"socket": 0, "bind": [], "connect": []}


class _NamedSock:
    def __init__(self, local: str, peer: str) -> None:
        self.local = local
        self.peer = peer

    def getsockname(self):
        return (self.local, 1)

    def getpeername(self):
        return (self.peer, 2)


def test_ready_requires_loopback_on_both_ends() -> None:
    carrier = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    carrier._sock = _NamedSock("192.168.1.5", "127.0.0.1")  # type: ignore[assignment]
    assert carrier.readiness() != READY
    carrier._sock = _NamedSock("127.0.0.1", "192.168.1.5")  # type: ignore[assignment]
    assert carrier.readiness() != READY
    carrier._sock = _NamedSock("127.0.0.1", "127.0.0.1")  # type: ignore[assignment]
    assert carrier.readiness() == READY


def test_chain_file_mode_and_deletion_allows_replay(tmp_path: Path) -> None:
    import os
    import stat

    from qnsd.spine.session import Endpoint

    sender = key_from_seed(b"\x71" * 32)
    node = Endpoint(tmp_path, open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1"))
    payload = b"chain-mode"
    frame = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=node.handle,
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=payload,
    )
    raw = canonical_bytes(frame)
    options = {**accept_options(expected_tip=GENESIS, payload=payload), "peer_handle": sender[3]}
    assert node.ingest(raw, options)["ok"] is True
    mode = stat.S_IMODE(os.stat(node.chain_path).st_mode)
    assert mode == 0o600
    node.chain_path.unlink()
    restarted = Endpoint(tmp_path, open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1"))
    assert restarted.ingest(raw, options)["ok"] is True


def test_second_cli_send_uses_the_next_stored_seq(tmp_path: Path) -> None:
    import json
    import socket
    import threading

    from qnsd.spine.__main__ import main
    from qnsd.spine.session import Endpoint, next_packet_seq

    assert next_packet_seq({"tips": {"packets": {}}}, "h", 7) == 7
    receiver = Endpoint(tmp_path / "recv", open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1"))
    card = tmp_path / "recv.json"
    card.write_text(json.dumps(receiver.public_card()), encoding="utf-8")
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(2)
    port = server.getsockname()[1]
    frames: list[dict] = []

    def _serve() -> None:
        for _ in range(2):
            conn, _addr = server.accept()
            try:
                header = b""
                while len(header) < 4:
                    header += conn.recv(4 - len(header))
                length = int.from_bytes(header, "big")
                body = b""
                while len(body) < length:
                    body += conn.recv(length - len(body))
                frames.append(json.loads(body))
            finally:
                conn.close()
        server.close()

    thread = threading.Thread(target=_serve)
    thread.start()
    sender = tmp_path / "send"
    first = main(
        [
            "--data-dir",
            str(sender),
            "send",
            "--bind",
            "127.0.0.1",
            "--address",
            f"127.0.0.1:{port}",
            "--card",
            str(card),
            "--text",
            "one",
            "--expected-tip",
            GENESIS,
        ]
    )
    assert first == 0
    public = json.loads((sender / "keys" / "public.json").read_text(encoding="utf-8"))
    chain = json.loads((sender / "spine" / "chain.json").read_text(encoding="utf-8"))
    tip = chain["tips"]["packets"][public["handle"]]
    assert tip["seq"] == 1
    second = main(
        [
            "--data-dir",
            str(sender),
            "send",
            "--bind",
            "127.0.0.1",
            "--address",
            f"127.0.0.1:{port}",
            "--card",
            str(card),
            "--text",
            "two",
            "--expected-tip",
            tip["hash"],
        ]
    )
    thread.join(3)
    assert second == 0
    assert [row["seq"] for row in frames] == [1, 2]
    assert frames[1]["prev_hash"] == tip["hash"]


def test_listen_refuses_a_sender_that_is_not_the_peer_card(tmp_path: Path) -> None:
    import io
    import json
    import socket
    import threading
    from contextlib import redirect_stdout

    from qnsd.spine.__main__ import main
    from qnsd.spine.session import Endpoint

    root = tmp_path
    receiver = Endpoint(root / "recv", open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1"))
    stranger = Endpoint(root / "stranger", open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1"))
    sender = key_from_seed(b"\x91" * 32)
    card = root / "stranger.json"
    card.write_text(json.dumps(stranger.public_card()), encoding="utf-8")
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    held: dict[str, object] = {}

    def _listen() -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            held["rc"] = main(
                [
                    "--data-dir",
                    str(root / "recv"),
                    "listen",
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "--peer-card",
                    str(card),
                    "--expected-tip",
                    GENESIS,
                    "--accept-timeout",
                    "3",
                ]
            )
        held["out"] = buf.getvalue()

    thread = threading.Thread(target=_listen)
    thread.start()
    client = None
    try:
        for _ in range(100):
            try:
                client = socket.create_connection(("127.0.0.1", port), 0.2)
                break
            except OSError:
                __import__("time").sleep(0.02)
        assert client is not None
        frame = emit_packet(
            sender[0],
            src_handle=sender[3],
            dst_handle=receiver.handle,
            public_key=sender[2],
            seq=1,
            prev_hash=GENESIS,
            payload=b"stranger",
        )
        blob = canonical_bytes(frame)
        client.sendall(len(blob).to_bytes(4, "big") + blob)
    finally:
        if client is not None:
            client.close()
        thread.join(4)
    assert held.get("rc") == 1
    assert "peer is not the pinned sender" in str(held.get("out"))


def test_cli_send_bind_is_refused_before_a_socket(tmp_path: Path, monkeypatch) -> None:
    import socket

    from qnsd.spine.__main__ import main

    created: list[object] = []
    real = socket.socket

    def _socket(*args, **kwargs):
        created.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr("qnsd.spine.carrier.socket.socket", _socket)
    rc = main(
        [
            "--data-dir",
            str(tmp_path),
            "send",
            "--bind",
            "foo.az",
            "--address",
            "127.0.0.1:9",
            "--card",
            str(tmp_path / "missing.json"),
            "--text",
            "x",
            "--expected-tip",
            GENESIS,
        ]
    )
    assert rc == 2
    assert created == []
    rc = main(
        [
            "--data-dir",
            str(tmp_path),
            "listen",
            "--bind",
            "127.0.0.1",
            "--port",
            "9",
            "--expected-tip",
            GENESIS,
        ]
    )
    assert rc == 2
    assert created == []
