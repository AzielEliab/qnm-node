"""Mutation of the refusal guards. A surviving mutant fails this file."""

from __future__ import annotations

from types import MappingProxyType

import qnm  # noqa: F401

from qnsd.spine.carrier import FLAGS as CARRIER_FLAGS
from qnsd.spine.carrier import CarrierError, open_carrier
from qnsd.spine.codec import GENESIS, canonical_bytes, key_from_seed
from qnsd.spine.frame import FLAGS as FRAME_FLAGS
from qnsd.spine.frame import accept_frame, accept_frame_bytes, accept_options, emit_ack, emit_packet, empty_chain
from qnsd.spine.l0 import FLAGS as L0_FLAGS
from qnsd.spine.l0 import resolve_l0_target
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
    assert resolve_l0_target("hub.aziel")["ok"] is False


def _assert_icann() -> None:
    result = resolve_l0_target("example.com")
    assert result.get("ok") is False
    assert result.get("reason") == "icann name refused as an l0 target"


def _assert_not_ready() -> None:
    try:
        open_carrier("d2d_nfc", probe=lambda: False).send(b"{}")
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
    print("MUTATION killed=" + ",".join(killed))
    print("MUTATION survived=" + ",".join(survived))
    captured = capsys.readouterr()
    assert "MUTATION survived=" in captured.out
    assert survived == []
    assert len(killed) == len(CASES)
