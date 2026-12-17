"""Same-host rehearsal. Two ports, one machine.

This is not a two-host proof and it does not set ``live``.
"""

from __future__ import annotations

import json
import tempfile
import threading
import time
from pathlib import Path
from types import MappingProxyType
from typing import Any, TextIO

from qnsd.spine.carrier import (
    CARRIER_HELD,
    CARRIER_NOT_READY,
    RECEIVE_ONLY,
    REHEARSAL_SCOPE,
    CarrierError,
    chunk_bytes,
    join_chunks,
    open_carrier,
)
from qnsd.spine.codec import GENESIS, canonical_bytes
from qnsd.spine.frame import accept_options, emit_ack, emit_packet, empty_chain, frame_hash, key_from_seed
from qnsd.spine.l0 import resolve_l0_candidates, resolve_l0_target
from qnsd.spine.session import Endpoint


def run_rehearsal(out: TextIO | None = None) -> list[dict[str, Any]]:
    receipts: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="qns-spine-") as tmp:
        root = Path(tmp)
        sender = Endpoint(root / "sender", open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1"))
        receiver = Endpoint(root / "receiver", open_carrier("d2d_lan", scope=REHEARSAL_SCOPE, host="127.0.0.1"))
        receiver.carrier.bind("127.0.0.1", 0)
        port = receiver.carrier._server.getsockname()[1] if receiver.carrier._server else 0
        started = threading.Event()
        connected = threading.Event()

        def _accept() -> None:
            started.set()
            receiver.carrier.accept()
            connected.set()

        thread = threading.Thread(target=_accept, daemon=True)
        thread.start()
        started.wait(2)
        last_error: Exception | None = None
        for _ in range(50):
            try:
                sender.carrier.connect("127.0.0.1", port)
                last_error = None
                break
            except OSError as exc:
                last_error = exc
                time.sleep(0.02)
        if last_error is not None:
            raise last_error
        if not connected.wait(2):
            raise TimeoutError("receiver did not accept the rehearsal socket")
        sender_port = sender.carrier._sock.getsockname()[1] if sender.carrier._sock else 0

        def emit(step: str, result: dict[str, Any]) -> dict[str, Any]:
            result.setdefault("readiness", sender.carrier.readiness())
            result.setdefault("ports", {"sender": sender_port, "receiver": port})
            receipt = sender.seal_step(step, result)
            receipts.append(receipt)
            if out is not None:
                out.write(json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n")
                out.flush()
            return receipt

        emit(
            "l0-sidenet",
            resolve_l0_candidates(
                [
                    {"host": "192.168.1.20", "role": "sidenet"},
                    {"host": "aziel-runtime.vibelock.workers.dev", "role": "hub"},
                ],
                sidenet_available=True,
            ),
        )
        emit("l0-hub", resolve_l0_target("hub.aziel", sidenet_available=True))
        emit("l0-icann", resolve_l0_target("example.com", sidenet_available=True))
        emit("l0-workers", resolve_l0_target("aziel-runtime.vibelock.workers.dev", sidenet_available=False))

        payload = b"rehearsal-packet"
        packet = emit_packet(
            sender.private,
            src_handle=sender.handle,
            dst_handle=receiver.handle,
            public_key=sender.public_key,
            seq=1,
            prev_hash=GENESIS,
            payload=payload,
        )
        sender.ingest(
            canonical_bytes(packet),
            accept_options(expected_tip=GENESIS, payload=payload),
            inbound=False,
        )
        sender.send_frame(packet)
        raw = receiver.recv_raw()
        accepted = receiver.ingest(
            raw,
            accept_options(expected_tip=GENESIS, payload=payload),
            peer_handle=sender.handle,
        )
        digest = str(accepted.get("frame_hash") or "")
        ack = emit_ack(
            receiver.private,
            src_handle=receiver.handle,
            dst_handle=sender.handle,
            public_key=receiver.public_key,
            seq=1,
            prev_hash=GENESIS,
            payload_hash_hex=packet["payload_hash"],
            packet_id=digest,
            ack_level="received",
        )
        receiver.send_frame(ack)
        ack_raw = sender.recv_raw()
        ack_ok = sender.ingest(ack_raw, accept_options(expected_tip=GENESIS), peer_handle=receiver.handle)
        emit("packet", accepted)
        emit("ack-bound", ack_ok)

        other = key_from_seed(b"\x03" * 32)
        bad_hash = emit_ack(
            receiver.private,
            src_handle=receiver.handle,
            dst_handle=sender.handle,
            public_key=receiver.public_key,
            seq=1,
            prev_hash=GENESIS,
            payload_hash_hex=packet["payload_hash"],
            packet_id="ab" * 32,
            ack_level="received",
        )
        sender.send_frame(bad_hash)
        refused_hash = receiver.ingest(receiver.recv_raw(), accept_options(expected_tip=GENESIS))
        emit("ack-hash", refused_hash)

        bad_signer = emit_ack(
            other[0],
            src_handle=other[3],
            dst_handle=sender.handle,
            public_key=other[2],
            seq=1,
            prev_hash=GENESIS,
            payload_hash_hex=packet["payload_hash"],
            packet_id=digest,
            ack_level="received",
        )
        sender.send_frame(bad_signer)
        refused_signer = receiver.ingest(receiver.recv_raw(), accept_options(expected_tip=GENESIS))
        emit("ack-signer", refused_signer)

        second = emit_packet(
            sender.private,
            src_handle=sender.handle,
            dst_handle=receiver.handle,
            public_key=sender.public_key,
            seq=2,
            prev_hash=digest,
            payload=b"rehearsal-next",
        )
        sender.send_frame(second)
        missing = receiver.ingest(receiver.recv_raw(), accept_options(include_tip=False))
        emit("missing-tip", missing)
        sender.send_frame(second)
        stale = receiver.ingest(receiver.recv_raw(), accept_options(expected_tip=GENESIS))
        emit("stale-tip", stale)

        for step, blob in _malformed():
            sender.send_raw(blob)
            parsed = receiver.ingest(receiver.recv_raw(), accept_options(expected_tip=GENESIS))
            emit(step, parsed)

        base = dict(packet)
        base["toJSON"] = lambda: None
        emit("tojson", receiver.ingest_object(base))
        extra = dict(packet)
        extra["extra"] = 1
        emit("extra-key", receiver.ingest_object(extra))
        symbol = dict(packet)
        symbol[object()] = 1
        emit("symbol", receiver.ingest_object(symbol))

        class Proxy(dict):
            def __getitem__(self, key: str) -> Any:
                raise AssertionError("proxy trap")

        trapped = Proxy(packet)
        emit("proxy", receiver.ingest_object(trapped))
        emit("proxy-revoked", receiver.ingest_object(MappingProxyType(dict(packet))))

        nfc = open_carrier("d2d_nfc", scope=REHEARSAL_SCOPE, probe=lambda: False)
        try:
            nfc.send(b"{}")
            nfc_result = {"ok": True, "reason": "", "code": ""}
        except CarrierError as exc:
            nfc_result = {"ok": False, "reason": exc.detail, "code": exc.code}
        emit("nfc-not-ready", nfc_result)

        serial = open_carrier("d2d_serial", scope=REHEARSAL_SCOPE, probe=lambda: True)
        try:
            serial.send(canonical_bytes(packet))
            serial_result = {"ok": True, "reason": "", "code": ""}
        except CarrierError as exc:
            serial_result = {"ok": False, "reason": exc.detail, "code": exc.code}
        emit("serial-not-ready", serial_result)

        am = open_carrier("am", scope=REHEARSAL_SCOPE, probe=lambda: False)
        try:
            am.send(b"{}")
            am_result = {"ok": True, "reason": "", "code": ""}
        except CarrierError as exc:
            am_result = {"ok": False, "reason": exc.detail, "code": exc.code}
        emit("am-receive-only", am_result)

        relay = open_carrier("satellite_relay", scope=REHEARSAL_SCOPE)
        held = relay.honesty()
        try:
            relay.send(b"{}")
            held_send = ""
        except CarrierError as exc:
            held_send = exc.code
        emit(
            "satellite-held",
            {
                "ok": held["held"] is True and held["enabled"] is False and held["live"] is False and held["transmit"] is False and held_send == CARRIER_HELD,
                "reason": "" if held_send == CARRIER_HELD else held_send,
                "code": held_send,
                "readiness": held["readiness"],
            },
        )
        chunks = chunk_bytes(canonical_bytes(packet), nfc.mtu)
        emit(
            "nfc-chunking",
            {
                "ok": join_chunks(chunks) == canonical_bytes(packet) and len(chunks) > 1,
                "reason": "",
                "code": "",
                "readiness": nfc.readiness(),
            },
        )
        sender.carrier.close()
        receiver.carrier.close()
    return receipts


def _malformed() -> list[tuple[str, bytes]]:
    return [
        ("duplicate-key", b'{"a":1,"a":2}'),
        ("noncanonical-number", b'{"a":1.0}'),
        ("unsafe-integer", b'{"a":9007199254740993}'),
        ("trailing-json", b'{"a":1}{"b":2}'),
        ("control-char", b'{"a":"\x01"}'),
        ("depth-33", _deep(33)),
    ]


def _deep(depth: int) -> bytes:
    return ('{"a":' * depth + "1" + "}" * depth).encode("ascii")


def _attach_ingest_object(endpoint: Endpoint) -> None:
    def ingest_object(frame: Any) -> dict[str, Any]:
        from qnsd.spine.frame import accept_frame

        result = accept_frame(empty_chain(), frame, accept_options(expected_tip=GENESIS))
        result["readiness"] = endpoint.carrier.readiness()
        result["verify_path"] = "spine.accept_frame_bytes"
        if not result["ok"]:
            endpoint.refusals.seal(
                reason=str(result.get("reason") or ""),
                code=str(result.get("code") or ""),
                claimed_hash=GENESIS,
                claimed_signer="",
            )
        return result

    endpoint.ingest_object = ingest_object  # type: ignore[attr-defined]


# The rehearsal calls ingest_object. Attach it on the class.
def _install() -> None:
    def ingest_object(self: Endpoint, frame: Any) -> dict[str, Any]:
        from qnsd.spine.frame import accept_frame

        result = accept_frame(empty_chain(), frame, accept_options(expected_tip=GENESIS))
        result["readiness"] = self.carrier.readiness()
        result["verify_path"] = "spine.accept_frame_bytes"
        result["decryption_complete"] = False
        result["live"] = False
        if not result["ok"]:
            self.refusals.seal(
                reason=str(result.get("reason") or ""),
                code=str(result.get("code") or ""),
                claimed_hash=str(result.get("frame_hash") or GENESIS),
                claimed_signer="",
            )
        return result

    Endpoint.ingest_object = ingest_object  # type: ignore[attr-defined]


_install()
_attach_ingest_object  # keep the helper importable for tests


def main() -> int:
    import sys

    rows = run_rehearsal(sys.stdout)
    expected = {
        "l0-sidenet": True,
        "l0-hub": False,
        "l0-icann": False,
        "l0-workers": False,
        "packet": True,
        "ack-bound": True,
        "ack-hash": False,
        "ack-signer": False,
        "missing-tip": False,
        "stale-tip": False,
        "duplicate-key": False,
        "noncanonical-number": False,
        "unsafe-integer": False,
        "trailing-json": False,
        "control-char": False,
        "depth-33": False,
        "tojson": False,
        "extra-key": False,
        "symbol": False,
        "proxy": False,
        "proxy-revoked": False,
        "nfc-not-ready": False,
        "serial-not-ready": False,
        "am-receive-only": False,
        "satellite-held": True,
        "nfc-chunking": True,
    }
    by_step = {row["step"]: row for row in rows}
    if set(by_step) != set(expected):
        return 1
    prev = "0" * 64
    for row in rows:
        if row.get("prev_hash") != prev or row.get("live") is not False or row.get("decryption_complete") is not False:
            return 1
        if bool(row.get("ok")) is not expected[row["step"]]:
            return 1
        prev = str(row["record_hash"])
    codes = {row["step"]: row.get("code") for row in rows}
    if codes["duplicate-key"] != "DUPLICATE_JSON_KEY":
        return 1
    if codes["noncanonical-number"] != "NONCANONICAL_NUMBER":
        return 1
    if codes["unsafe-integer"] != "UNSAFE_INTEGER":
        return 1
    if codes["trailing-json"] != "MALFORMED_JSON" or codes["control-char"] != "MALFORMED_JSON":
        return 1
    if codes["depth-33"] != "JSON_DEPTH":
        return 1
    if codes["nfc-not-ready"] != "QNM-RADIO-ABSENT" or codes["serial-not-ready"] != CARRIER_NOT_READY:
        return 1
    if codes["am-receive-only"] != RECEIVE_ONLY or codes["satellite-held"] != CARRIER_HELD:
        return 1
    if rows[0].get("readiness") != "READY":
        return 1
    return 0
