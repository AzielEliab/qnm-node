"""Mutation of the refusal guards. A surviving mutant fails this file."""

from __future__ import annotations

from types import MappingProxyType

import qnm  # noqa: F401

from qnsd.spine.carrier import FLAGS as CARRIER_FLAGS
from qnsd.spine.carrier import CarrierError, open_carrier
from qnsd.spine.codec import GENESIS, canonical_bytes, key_from_seed
from qnsd.spine.frame import FLAGS as FRAME_FLAGS
from qnsd.spine.frame import accept_frame, accept_frame_bytes, accept_options, emit_ack, emit_packet, empty_chain
from qnsd.spine.bridge import FLAGS as BRIDGE_FLAGS
from qnsd.spine.l0 import FLAGS as L0_FLAGS
from qnsd.spine.l0 import resolve_l0_target
from qnsd.spine.refusal import FLAGS as REFUSAL_FLAGS
from qnsd.spine.session import FLAGS as SESSION_FLAGS
from qnsd.spine.snapshot import FLAGS as SNAP_FLAGS
from qnsd.spine.snapshot import snapshot_frame
from qnsd.spine.strict import FLAGS as STRICT_FLAGS


def _packet():
    sender = key_from_seed(b"\x21" * 32)
    receiver = key_from_seed(b"\x22" * 32)
    frame = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=b"mutant",
    )
    return sender, receiver, frame


def _assert_missing_tip() -> None:
    _sender, _receiver, frame = _packet()
    result = accept_frame_bytes(empty_chain(), canonical_bytes(frame), accept_options(include_tip=False))
    assert result["reason"] == "expected_tip is required"


def _assert_stale_tip() -> None:
    _sender, _receiver, frame = _packet()
    result = accept_frame_bytes(empty_chain(), canonical_bytes(frame), accept_options(expected_tip="ab" * 32))
    assert result["reason"] == "expected_tip does not match"


def _assert_bad_hash() -> None:
    sender, receiver, frame = _packet()
    chain = empty_chain()
    stored = accept_frame_bytes(chain, canonical_bytes(frame), accept_options(expected_tip=GENESIS, payload=b"mutant"))
    bad = emit_ack(
        receiver[0],
        src_handle=receiver[3],
        dst_handle=sender[3],
        public_key=receiver[2],
        seq=1,
        prev_hash=GENESIS,
        payload_hash_hex=frame["payload_hash"],
        packet_id="cd" * 32,
        ack_level="received",
    )
    result = accept_frame_bytes(chain, canonical_bytes(bad), accept_options(expected_tip=GENESIS))
    assert result["reason"] == "packet is not in the chain"
    assert stored["ok"] is True


def _assert_bad_signer() -> None:
    sender, _receiver, frame = _packet()
    other = key_from_seed(b"\x23" * 32)
    chain = empty_chain()
    stored = accept_frame_bytes(chain, canonical_bytes(frame), accept_options(expected_tip=GENESIS, payload=b"mutant"))
    bad = emit_ack(
        other[0],
        src_handle=other[3],
        dst_handle=sender[3],
        public_key=other[2],
        seq=1,
        prev_hash=GENESIS,
        payload_hash_hex=frame["payload_hash"],
        packet_id=stored["frame_hash"],
        ack_level="received",
    )
    result = accept_frame_bytes(chain, canonical_bytes(bad), accept_options(expected_tip=GENESIS))
    assert result["reason"] == "ack signer is not the destination"


def _assert_duplicate() -> None:
    result = accept_frame_bytes(empty_chain(), '{"a":1,"a":2}', accept_options(expected_tip=GENESIS))
    assert result.get("code") == "DUPLICATE_JSON_KEY"


def _assert_number() -> None:
    result = accept_frame_bytes(empty_chain(), '{"seq":1.0}', accept_options(expected_tip=GENESIS))
    assert result.get("code") == "NONCANONICAL_NUMBER"


def _assert_trailing() -> None:
    result = accept_frame_bytes(empty_chain(), '{"a":1} true', accept_options(expected_tip=GENESIS))
    assert result.get("code") == "MALFORMED_JSON"


def _assert_control() -> None:
    result = accept_frame_bytes(empty_chain(), '{"a":"\x01"}', accept_options(expected_tip=GENESIS))
    assert result.get("code") == "MALFORMED_JSON"


def _assert_depth() -> None:
    raw = '{"a":' * 33 + "1" + "}" * 33
    result = accept_frame_bytes(empty_chain(), raw, accept_options(expected_tip=GENESIS))
    assert result.get("code") == "JSON_DEPTH"


def _assert_tojson() -> None:
    _sender, _receiver, frame = _packet()
    tainted = dict(frame)
    tainted["toJSON"] = lambda: None
    result = accept_frame(empty_chain(), tainted, accept_options(expected_tip=GENESIS))
    assert result["reason"] == "toJSON refused"


def _assert_extra() -> None:
    _sender, _receiver, frame = _packet()
    tainted = dict(frame)
    tainted["extra"] = 1
    result = accept_frame(empty_chain(), tainted, accept_options(expected_tip=GENESIS))
    assert result["reason"] == "frame fields refused"


def _assert_symbol() -> None:
    result = snapshot_frame({object(): 1})
    assert result.get("reason") == "symbol key refused"


def _assert_proxy() -> None:
    class Proxy(dict):
        pass

    result = snapshot_frame(Proxy())
    assert result["reason"] == "proxy refused"
    mapping = snapshot_frame(MappingProxyType({}))
    assert mapping["reason"] == "proxy refused"


def _assert_hub() -> None:
    result = resolve_l0_target("hub")
    assert result.get("ok") is False
    assert result.get("reason") == "hub hostname refused as an l0 target"


def _assert_icann() -> None:
    result = resolve_l0_target("example.com")
    assert result.get("ok") is False
    assert result.get("reason") == "icann name refused as an l0 target"


def _assert_not_ready() -> None:
    try:
        open_carrier("d2d_nfc", probe=lambda: True).send(b"{}")
    except CarrierError as exc:
        assert exc.code == "CARRIER-NOT-READY"
        return
    raise AssertionError("send was accepted")


def _assert_receive_only() -> None:
    try:
        open_carrier("fm", probe=lambda: False).send(b"{}")
    except CarrierError as exc:
        assert exc.code == "RECEIVE-ONLY"
        return
    raise AssertionError("send was accepted")


def _assert_signature() -> None:
    _sender, _receiver, frame = _packet()
    frame = dict(frame)
    frame["sig"] = ("A" if frame["sig"][:1] != "A" else "B") + frame["sig"][1:]
    result = accept_frame_bytes(empty_chain(), canonical_bytes(frame), accept_options(expected_tip=GENESIS, payload=b"mutant"))
    assert result.get("reason") == "signature does not verify"


def _assert_handle() -> None:
    sender, receiver, _frame = _packet()
    other = key_from_seed(b"\x24" * 32)
    mismatched = emit_packet(
        sender[0],
        src_handle=other[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=b"mutant",
    )
    result = accept_frame_bytes(empty_chain(), canonical_bytes(mismatched), accept_options(expected_tip=GENESIS, payload=b"mutant"))
    assert result.get("reason") == "handle does not match the public key"


def _assert_prev() -> None:
    sender, receiver, _frame = _packet()
    wrong = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash="ab" * 32,
        payload=b"mutant",
    )
    result = accept_frame_bytes(empty_chain(), canonical_bytes(wrong), accept_options(expected_tip=GENESIS, payload=b"mutant"))
    assert result.get("reason") == "prev_hash does not match the previous frame"


def _assert_payload() -> None:
    _sender, _receiver, frame = _packet()
    result = accept_frame_bytes(empty_chain(), canonical_bytes(frame), accept_options(expected_tip=GENESIS, payload=b"other-bytes"))
    assert result.get("reason") == "payload does not match payload_hash"


def _assert_unverified_forward() -> None:
    from qnsd.spine.bridge import FLAGS as BRIDGE_FLAGS
    from qnsd.spine.bridge import Bridge

    sender, receiver, frame = _packet()
    frame = dict(frame)
    frame["sig"] = ("A" if frame["sig"][:1] != "A" else "B") + frame["sig"][1:]

    class Sink:
        def __init__(self) -> None:
            self.n = 0

        def sendall(self, data: bytes) -> None:
            self.n += 1

    lan = open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1")
    lan._sock = Sink()  # type: ignore[assignment]
    bridge = Bridge({"d2d_wifi": open_carrier("d2d_wifi", probe=lambda: False), "d2d_lan": lan}, empty_chain())
    result = bridge.relay(canonical_bytes(frame), src="d2d_wifi", dst="d2d_lan", options=accept_options(expected_tip=GENESIS, payload=b"mutant"))
    assert result.get("ok") is False
    assert lan._sock.n == 0
    assert BRIDGE_FLAGS["enforce_verify_before_forward"] is True


def _assert_s01() -> None:
    import tempfile
    from pathlib import Path

    from qnsd.spine.session import Endpoint

    sender, receiver, frame = _packet()
    with tempfile.TemporaryDirectory() as tmp:
        node = Endpoint(Path(tmp), open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1"))
        stranger = emit_packet(
            sender[0],
            src_handle=sender[3],
            dst_handle=receiver[3],
            public_key=sender[2],
            seq=1,
            prev_hash=GENESIS,
            payload=b"mutant",
        )
        result = node.ingest(canonical_bytes(stranger), accept_options(expected_tip=GENESIS, payload=b"mutant"))
    assert result["reason"] == "destination is not this node"
    assert node.handle != receiver[3]


def _assert_s02() -> None:
    import tempfile
    from pathlib import Path

    from qnsd.spine.session import Endpoint

    sender, _receiver, frame = _packet()
    other = key_from_seed(b"\x24" * 32)
    with tempfile.TemporaryDirectory() as tmp:
        node = Endpoint(Path(tmp), open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1"))
        aimed = emit_packet(
            sender[0],
            src_handle=sender[3],
            dst_handle=node.handle,
            public_key=sender[2],
            seq=1,
            prev_hash=GENESIS,
            payload=b"mutant",
        )
        result = node.ingest(
            canonical_bytes(aimed),
            accept_options(expected_tip=GENESIS, payload=b"mutant"),
            peer_handle=other[3],
        )
    assert result["reason"] == "peer is not the pinned sender"


def _assert_s05() -> None:
    import io
    import socket
    import tempfile
    import threading
    from contextlib import redirect_stdout
    from pathlib import Path

    from qnsd.spine.__main__ import main
    from qnsd.spine.session import Endpoint

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        receiver = Endpoint(root / "recv", open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1"))
        stranger = Endpoint(root / "stranger", open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1"))
        sender = key_from_seed(b"\x25" * 32)
        card = root / "stranger.json"
        card.write_text(__import__("json").dumps(stranger.public_card()), encoding="utf-8")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        held: dict[str, int] = {}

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
            for _ in range(50):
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
                payload=b"mutant",
            )
            blob = canonical_bytes(frame)
            client.sendall(len(blob).to_bytes(4, "big") + blob)
        finally:
            if client is not None:
                client.close()
            thread.join(4)
    assert held.get("rc") == 1
    assert "peer is not the pinned sender" in held.get("out", "")


def _assert_c05() -> None:
    import socket

    binds: list[object] = []

    class Fake:
        def bind(self, address) -> None:
            binds.append(address)

        def connect(self, address) -> None:
            binds.append(address)

        def close(self) -> None:
            pass

        def setsockopt(self, *_args) -> None:
            pass

        def settimeout(self, *_args) -> None:
            pass

    import qnsd.spine.carrier as carrier_mod

    real_socket = carrier_mod.socket.socket
    carrier_mod.socket.socket = lambda *_a, **_k: Fake()  # type: ignore[assignment]
    try:
        carrier = open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1")
        for host in ("foo.az", "dns.google", "8.8.8.8"):
            binds.clear()
            carrier.host = host
            try:
                carrier.connect("127.0.0.1", 9)
            except CarrierError as exc:
                if host.endswith(".az"):
                    assert exc.code == "CAP7-NO-OS-DNS"
            except Exception as exc:
                raise AssertionError(host) from exc
            else:
                raise AssertionError(host)
            assert all(host not in str(item) for item in binds)
    finally:
        carrier_mod.socket.socket = real_socket


def _assert_l05() -> None:
    for host in ("2002::1", "2001:0::1", "::ffff:0.0.0.0"):
        refused = resolve_l0_target(host)
        assert refused["ok"] is False
        assert refused["host"] == ""


def _assert_l07() -> None:
    refused = resolve_l0_target("garden.az.")
    assert refused["code"] == "CAP7-NO-OS-DNS"
    assert refused["public_index"] == "garden.aziel"


def _assert_l10() -> None:
    refused = resolve_l0_target("foo.az\x00")
    assert refused["code"] == "NUL"
    assert refused["ok"] is False


def _assert_c07() -> None:
    import socket

    calls: list[int] = []
    real = socket.getaddrinfo

    def _wrapped(host, port, family=0, socktype=0, proto=0, flags=0):
        calls.append(flags)
        if not flags & socket.AI_NUMERICHOST:
            raise AssertionError("libc lookup")
        return real(host, port, family, socktype, proto, flags)

    socket.getaddrinfo = _wrapped  # type: ignore[assignment]
    try:
        left = open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1")
        right = open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1")
        right.bind("127.0.0.1", 0)
        port = right._server.getsockname()[1]

        def _accept() -> None:
            right.accept(timeout=2)

        thread = __import__("threading").Thread(target=_accept)
        thread.start()
        left.connect("127.0.0.1", port)
        thread.join(2)
        left.close()
        right.close()
    finally:
        socket.getaddrinfo = real
    assert calls
    assert all(flags & socket.AI_NUMERICHOST for flags in calls)


def _assert_c08() -> None:
    carrier = open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1")
    assert carrier.readiness() != "READY"
    blob = __import__("json").dumps(carrier.honesty())
    assert "127.0.0.1" not in blob


def _assert_f03() -> None:
    result = accept_frame_bytes(empty_chain(), b"\x00{" , accept_options(expected_tip=GENESIS))
    assert result["code"] == "NUL"
    carrier = open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1")
    try:
        carrier.bind("127.0.0.1", 99999)
    except CarrierError as exc:
        assert exc.code == "CARRIER-OVERFLOW"
        return
    raise AssertionError("overflow escaped")


def _assert_r01() -> None:
    import tempfile
    from pathlib import Path

    from qnsd.spine.refusal import RefusalLog

    private, _raw, public, _handle = key_from_seed(b"\x71" * 32)
    with tempfile.TemporaryDirectory() as tmp:
        log = RefusalLog(Path(tmp) / "refusals.jsonl", private, public)
        sealed = log.seal(reason="no", code="NO", claimed_hash=GENESIS, claimed_signer="")
        assert sealed.get("stored") is True
        checked = log.verify_all()
    assert checked["ok"] is True
    assert checked["count"] == 1


def _assert_r02() -> None:
    import json
    import tempfile
    from pathlib import Path

    from qnsd.spine.refusal import RefusalLog

    private, _raw, public, _handle = key_from_seed(b"\x72" * 32)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "refusals.jsonl"
        log = RefusalLog(path, private, public)
        log.seal(reason="no", code="NO", claimed_hash=GENESIS, claimed_signer="")
        lines = path.read_text(encoding="utf-8").splitlines()
        row = json.loads(lines[0])
        row["sig"] = ("A" if not str(row["sig"]).startswith("A") else "B") + str(row["sig"])[1:]
        lines[0] = json.dumps(row, sort_keys=True, separators=(",", ":"))
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        checked = log.verify_all()
    assert checked["ok"] is False
    assert checked["reason"] == "refusal signature does not verify"


def _assert_replay() -> None:
    import tempfile
    from pathlib import Path

    from qnsd.spine.session import Endpoint

    sender, _receiver, _frame = _packet()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        node = Endpoint(root, open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1"))
        aimed = emit_packet(
            sender[0],
            src_handle=sender[3],
            dst_handle=node.handle,
            public_key=sender[2],
            seq=1,
            prev_hash=GENESIS,
            payload=b"mutant",
        )
        raw = canonical_bytes(aimed)
        options = accept_options(expected_tip=GENESIS, payload=b"mutant")
        first = node.ingest(raw, options, peer_handle=sender[3])
        assert first["ok"] is True
        restarted = Endpoint(root, open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1"))
        again = restarted.ingest(raw, options, peer_handle=sender[3])
    assert again["ok"] is False


def _assert_explicit_tip() -> None:
    import io
    import tempfile
    from contextlib import redirect_stdout
    from pathlib import Path

    from qnsd.spine.__main__ import main

    with tempfile.TemporaryDirectory() as tmp:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--data-dir", str(Path(tmp)), "listen", "--bind", "127.0.0.1", "--port", "9"])
    assert rc == 2
    assert "EXPECTED-TIP-REQUIRED" in buf.getvalue()


def _assert_held() -> None:
    row = open_carrier("satellite_relay").honesty()
    assert row["enabled"] is False and row["live"] is False and row["transmit"] is False
    assert row["spend"] is False and row["sku"] is False
    try:
        open_carrier("satellite_relay").send(b"{}")
    except CarrierError as exc:
        assert exc.code == "CARRIER-HELD"
        return
    raise AssertionError("held carrier accepted a send")


CASES = {
    "missing-tip": (_assert_missing_tip, FRAME_FLAGS, "enforce_expected_tip"),
    "stale-tip": (_assert_stale_tip, FRAME_FLAGS, "enforce_expected_tip_match"),
    "ack-hash": (_assert_bad_hash, FRAME_FLAGS, "enforce_ack_packet"),
    "ack-signer": (_assert_bad_signer, FRAME_FLAGS, "enforce_ack_signer"),
    "duplicate-key": (_assert_duplicate, STRICT_FLAGS, "use_strict_parser"),
    "noncanonical-number": (_assert_number, STRICT_FLAGS, "use_strict_parser"),
    "trailing-json": (_assert_trailing, STRICT_FLAGS, "allow_trailing"),
    "control-char": (_assert_control, STRICT_FLAGS, "allow_controls"),
    "depth": (_assert_depth, STRICT_FLAGS, "ignore_depth"),
    "tojson": (_assert_tojson, SNAP_FLAGS, "enforce_tojson"),
    "extra-key": (_assert_extra, FRAME_FLAGS, "enforce_fields"),
    "symbol": (_assert_symbol, SNAP_FLAGS, "enforce_symbol"),
    "proxy": (_assert_proxy, SNAP_FLAGS, "enforce_proxy"),
    "l0-hub": (_assert_hub, L0_FLAGS, "enforce_hub"),
    "l0-icann": (_assert_icann, L0_FLAGS, "enforce_icann"),
    "not-ready": (_assert_not_ready, CARRIER_FLAGS, "enforce_not_ready"),
    "receive-only": (_assert_receive_only, CARRIER_FLAGS, "enforce_receive_only"),
    "held": (_assert_held, CARRIER_FLAGS, "enforce_held"),
    "signature": (_assert_signature, FRAME_FLAGS, "enforce_signature"),
    "handle-binding": (_assert_handle, FRAME_FLAGS, "enforce_handle"),
    "prev-hash": (_assert_prev, FRAME_FLAGS, "enforce_prev"),
    "payload-hash": (_assert_payload, FRAME_FLAGS, "enforce_payload"),
    "unverified-forward": (_assert_unverified_forward, BRIDGE_FLAGS, "enforce_verify_before_forward"),
    "S01": (_assert_s01, SESSION_FLAGS, "enforce_local_handle"),
    "S02": (_assert_s02, SESSION_FLAGS, "enforce_peer_handle"),
    "S05": (_assert_s05, SESSION_FLAGS, "enforce_peer_card"),
    "C05": (_assert_c05, CARRIER_FLAGS, "enforce_bind_l0"),
    "L05": (_assert_l05, L0_FLAGS, "enforce_sidenet_allowlist"),
    "L07": (_assert_l07, L0_FLAGS, "enforce_trailing_dot"),
    "L10": (_assert_l10, L0_FLAGS, "enforce_nul"),
    "C07": (_assert_c07, CARRIER_FLAGS, "enforce_numeric_host"),
    "C08": (_assert_c08, CARRIER_FLAGS, "enforce_socket_ready"),
    "F03": (_assert_f03, FRAME_FLAGS, "enforce_nul"),
    "R01": (_assert_r01, REFUSAL_FLAGS, "enforce_stored_in_hash"),
    "R02": (_assert_r02, REFUSAL_FLAGS, "enforce_refusal_sig"),
    "replay": (_assert_replay, SESSION_FLAGS, "enforce_persist_chain"),
    "explicit-tip": (_assert_explicit_tip, SESSION_FLAGS, "enforce_explicit_tip"),
}


def _flip(flags: dict, name: str, value):
    previous = flags[name]
    flags[name] = value
    return previous


def test_mutation_kills_every_refusal_guard(capsys) -> None:
    killed: list[str] = []
    survived: list[str] = []
    for name, (check, flags, flag) in CASES.items():
        check()
        if flag == "use_strict_parser":
            mutant = False
        elif flag in {"allow_trailing", "allow_controls", "ignore_depth"}:
            mutant = True
        else:
            mutant = False
        previous = _flip(flags, flag, mutant)
        try:
            try:
                check()
            except AssertionError:
                killed.append(name)
            else:
                survived.append(name)
        finally:
            flags[flag] = previous
    import sys

    report = "MUTATION killed=" + ",".join(killed) + "\nMUTATION survived=" + ",".join(survived) + "\n"
    sys.stderr.write(report)
    print(report)
    captured = capsys.readouterr()
    assert "MUTATION survived=" in captured.out
    assert survived == []
    assert len(killed) == len(CASES)
