"""UDP multicast discovery beside LAN-TCP. Names never reach system DNS."""

from __future__ import annotations

import socket

import pytest

import qnm  # noqa: F401

from qnsd.spine.carrier import NOT_READY, REHEARSAL_SCOPE, CarrierError, open_carrier
from qnsd.spine.codec import GENESIS
from qnsd.spine.d2d_lan import (
    BEACON_MAGIC,
    DISCOVERY_GROUP,
    DISCOVERY_PORT,
    announce,
    beacon,
    discovery_destination,
    parse_beacon,
)


class _Sock:
    def __init__(self) -> None:
        self.sent: list[tuple[bytes, tuple[str, int]]] = []

    def sendto(self, data: bytes, address: tuple[str, int]) -> None:
        self.sent.append((bytes(data), address))


def test_discovery_stays_not_ready_and_uses_numeric_multicast(monkeypatch) -> None:
    seen: list[tuple[object, int]] = []
    real = socket.getaddrinfo

    def _wrap(host, port, family=0, type=0, proto=0, flags=0):
        seen.append((host, flags))
        if not flags & socket.AI_NUMERICHOST:
            raise AssertionError("discovery lookup was not numeric")
        return real(host, port, family, type, proto, flags)

    monkeypatch.setattr("qnsd.spine.d2d_lan.socket.getaddrinfo", _wrap)
    monkeypatch.setattr("qnsd.spine.d2d_lan.socket.gethostbyname", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("system dns")))
    sock = _Sock()
    card = announce(GENESIS, bind_host="127.0.0.1", group=DISCOVERY_GROUP, port=DISCOVERY_PORT, sock=sock)
    assert card["ok"] is True
    assert card["live"] is False
    assert card["readiness"] == NOT_READY
    assert card["delivered"] is False
    assert card["second_device"] is False
    assert card["mock"] is False
    assert card["handed"] is True
    assert seen == [(DISCOVERY_GROUP, socket.AI_NUMERICHOST)]
    assert sock.sent[0][1] == (DISCOVERY_GROUP, DISCOVERY_PORT)
    parsed = parse_beacon(sock.sent[0][0])
    assert parsed["ok"] is True
    assert parsed["tip_hash"] == GENESIS
    assert parsed["live"] is False
    assert parsed["readiness"] == NOT_READY


def test_names_and_public_targets_never_reach_the_resolver(monkeypatch) -> None:
    def _boom(*_args, **_kwargs):
        raise AssertionError("system dns")

    monkeypatch.setattr("qnsd.spine.d2d_lan.socket.getaddrinfo", _boom)
    monkeypatch.setattr("qnsd.spine.d2d_lan.socket.gethostbyname", _boom)
    sock = _Sock()
    for group in ("garden.az", "Garden.AZ.", "notes.aziel", "example.com", "8.8.8.8", "1.1.1.1", "224.0.0.251"):
        with pytest.raises(CarrierError) as caught:
            announce(GENESIS, group=group, sock=sock)
        assert caught.value.code in ("CAP7-NO-OS-DNS", "L0-TARGET-REFUSED")
        assert sock.sent == []
    with pytest.raises(CarrierError) as caught:
        announce(GENESIS, bind_host="garden.az", sock=sock)
    assert caught.value.code == "CAP7-NO-OS-DNS"
    assert sock.sent == []


def test_carrier_discover_does_not_promote_readiness() -> None:
    carrier = open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1")
    before = carrier.readiness()
    sock = _Sock()
    card = carrier.discover(GENESIS, sock=sock)
    assert before != "READY"
    assert carrier.readiness() == before
    assert card["readiness"] == NOT_READY
    assert card["live"] is False
    assert card["delivered"] is False
    assert carrier.honesty()["live"] is False
    assert "udp-multicast" in carrier.honesty()["modes"]
    other = open_carrier("d2d_bluetooth", probe=lambda: True)
    with pytest.raises(CarrierError) as caught:
        other.discover(GENESIS, sock=sock)
    assert caught.value.code == "CARRIER-NOT-READY"
    assert other.readiness() == NOT_READY
    assert other.honesty()["live"] is False


def test_parse_beacon_refuses_non_bytes_and_bad_frames() -> None:
    good = beacon(GENESIS)
    assert parse_beacon(good)["ok"] is True
    assert parse_beacon(memoryview(good))["tip_hash"] == GENESIS
    assert parse_beacon(bytearray(good))["ok"] is True
    for value in (None, "str", object(), {"a": 1}, 10**8, True, False):
        card = parse_beacon(value)  # type: ignore[arg-type]
        assert card["ok"] is False
        assert card["code"] == "DISCOVERY-BEACON"
        assert card["live"] is False
        assert card["delivered"] is False
        assert card["readiness"] == NOT_READY
    short = good[:10]
    long = good + b"\x00"
    bad_magic = b"XXXX" + good[4:]
    version_zero = good[:4] + bytes((0,)) + good[5:]
    version_two = good[:4] + bytes((2,)) + good[5:]
    for blob in (short, long, bad_magic, version_zero, version_two, b"", b"AZND"):
        card = parse_beacon(blob)
        assert card["ok"] is False
        assert card["code"] == "DISCOVERY-BEACON"
        assert card["delivered"] is False


def test_beacon_and_port_and_bind_guards_refuse() -> None:
    for tip in (None, b"ab" * 32, 1, "ab", "g" * 64, "A" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n"):
        with pytest.raises(CarrierError) as caught:
            beacon(tip)  # type: ignore[arg-type]
        assert caught.value.code == "DISCOVERY-TIP"
    for port in (65536, 70000, True, False, 0, -1, 8891):
        with pytest.raises(CarrierError) as caught:
            discovery_destination(DISCOVERY_GROUP, port)  # type: ignore[arg-type]
        if port == 8891:
            assert caught.value.code == "CARRIER-PORT"
        else:
            assert caught.value.code == "CARRIER-OVERFLOW"
    sock = _Sock()
    for host in ("", "   ", "\n", "\t"):
        with pytest.raises(CarrierError) as caught:
            announce(GENESIS, bind_host=host, sock=sock)
        assert caught.value.code == "L0-TARGET-REFUSED"
        assert sock.sent == []


def test_sendto_errors_are_carrier_errors() -> None:
    class _OS:
        def sendto(self, *_args: object, **_kwargs: object) -> None:
            raise OSError("discovery socket down")

    class _Attr:
        def sendto(self, *_args: object, **_kwargs: object) -> None:
            raise AttributeError("sendto missing")

    for sock in (_OS(), _Attr()):
        with pytest.raises(CarrierError) as caught:
            announce(GENESIS, sock=sock)
        assert caught.value.code == "CARRIER-OS"
        assert caught.value.__cause__ is not None
