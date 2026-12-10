"""Frame emit, accept, parser codes, and JS agreement."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

import qnm  # noqa: F401

from qnsd.spine.codec import GENESIS, canonical_bytes, key_from_seed
from qnsd.spine.frame import (
    accept_frame_bytes,
    accept_options,
    empty_chain,
    emit_ack,
    emit_packet,
    verify_frame,
)
from qnsd.spine.pin import CONTRACT_DIR
from qnsd.spine.strict import parse_ingested

VECTOR = json.loads((CONTRACT_DIR / "plane-p-frame.vector.json").read_text(encoding="utf-8"))
ROOT = Path(__file__).resolve().parents[1]


def test_seed_is_created_mode_0600(tmp_path: Path) -> None:
    import os
    import stat

    from qnsd.spine.carrier import open_carrier
    from qnsd.spine.session import Endpoint

    node = Endpoint(tmp_path, open_carrier("d2d_lan", scope="same-host-rehearsal", host="127.0.0.1"))
    seed = tmp_path / "keys" / "ed25519.seed"
    assert stat.S_IMODE(seed.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "keys").stat().st_mode) == 0o700
    assert node.handle.startswith("#")
    assert os.path.isfile(seed)


def test_bad_signature_handle_prev_and_payload_are_refused() -> None:
    sender = key_from_seed(bytes.fromhex(VECTOR["seed_a_hex"]))
    receiver = key_from_seed(bytes.fromhex(VECTOR["seed_b_hex"]))
    other = key_from_seed(b"\x04" * 32)
    payload = b"bound-checks"
    frame = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=payload,
    )
    chain = empty_chain()
    flipped = dict(frame)
    flipped["sig"] = ("A" if frame["sig"][:1] != "A" else "B") + frame["sig"][1:]
    bad_sig = accept_frame_bytes(chain, canonical_bytes(flipped), accept_options(expected_tip=GENESIS, payload=payload))
    assert bad_sig["reason"] == "signature does not verify"
    assert chain["tips"]["packets"] == {}
    mismatched = emit_packet(
        sender[0],
        src_handle=other[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=payload,
    )
    bad_handle = accept_frame_bytes(chain, canonical_bytes(mismatched), accept_options(expected_tip=GENESIS, payload=payload))
    assert bad_handle["reason"] == "handle does not match the public key"
    assert chain["tips"]["packets"] == {}
    wrong_prev = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash="ab" * 32,
        payload=payload,
    )
    genesis = accept_frame_bytes(chain, canonical_bytes(wrong_prev), accept_options(expected_tip=GENESIS, payload=payload))
    assert genesis["reason"] == "prev_hash does not match the previous frame"
    assert chain["tips"]["packets"] == {}
    stored = accept_frame_bytes(chain, canonical_bytes(frame), accept_options(expected_tip=GENESIS, payload=payload))
    assert stored["ok"] is True
    nxt = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=2,
        prev_hash="cd" * 32,
        payload=payload,
    )
    linked = accept_frame_bytes(chain, canonical_bytes(nxt), accept_options(expected_tip=stored["frame_hash"], payload=payload))
    assert linked["reason"] == "prev_hash does not match the previous frame"
    assert chain["tips"]["packets"][sender[3]]["hash"] == stored["frame_hash"]
    payload_miss = accept_frame_bytes(empty_chain(), canonical_bytes(frame), accept_options(expected_tip=GENESIS, payload=b"other"))
    assert payload_miss["reason"] == "payload does not match payload_hash"
    stranger = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=other[3],
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=payload,
    )
    refused = accept_frame_bytes(
        empty_chain(),
        canonical_bytes(stranger),
        {**accept_options(expected_tip=GENESIS, payload=payload), "local_handle": receiver[3], "peer_handle": sender[3]},
    )
    assert refused["reason"] == "destination is not this node"
    pinned = accept_frame_bytes(
        empty_chain(),
        canonical_bytes(frame),
        {**accept_options(expected_tip=GENESIS, payload=payload), "local_handle": receiver[3], "peer_handle": other[3]},
    )
    assert pinned["reason"] == "peer is not the pinned sender"


def test_vector_signature_and_expected_tip() -> None:
    chain = empty_chain()
    checked = verify_frame(VECTOR["frame"])
    assert checked["ok"] is True
    assert checked["frame_hash"] == VECTOR["canonical_sha256"]
    assert checked["decryption_complete"] is False
    assert checked["live"] is False
    missing = accept_frame_bytes(chain, canonical_bytes(VECTOR["frame"]), accept_options(include_tip=False))
    assert missing["ok"] is False
    assert missing["reason"] == "expected_tip is required"
    assert chain["tips"]["packets"] == {}
    stale = accept_frame_bytes(
        chain,
        canonical_bytes(VECTOR["frame"]),
        accept_options(expected_tip="ab" * 32),
    )
    assert stale["reason"] == "expected_tip does not match"
    assert chain["tips"]["packets"] == {}
    held = accept_frame_bytes(chain, canonical_bytes(VECTOR["frame"]), {**accept_options(), "cost_incurring": True})
    assert held["reason"] == "COST-HELD"
    accepted = accept_frame_bytes(
        chain,
        canonical_bytes(VECTOR["frame"]),
        accept_options(expected_tip=GENESIS, payload=VECTOR["payload_utf8"].encode()),
    )
    assert accepted["ok"] is True
    assert accepted["frame_hash"] == VECTOR["canonical_sha256"]
    again = accept_frame_bytes(
        chain,
        canonical_bytes(VECTOR["frame"]),
        accept_options(expected_tip=accepted["frame_hash"]),
    )
    assert again["reason"] == "sequence replay"
    assert chain["tips"]["packets"][VECTOR["handle_a"]]["hash"] == accepted["frame_hash"]


def test_ack_is_bound_to_hash_and_signer() -> None:
    sender = key_from_seed(bytes.fromhex(VECTOR["seed_a_hex"]))
    receiver = key_from_seed(bytes.fromhex(VECTOR["seed_b_hex"]))
    other = key_from_seed(b"\x03" * 32)
    chain = empty_chain()
    packet = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=b"spine-ack-bind",
    )
    stored = accept_frame_bytes(chain, canonical_bytes(packet), accept_options(expected_tip=GENESIS, payload=b"spine-ack-bind"))
    assert stored["ok"] is True
    good = emit_ack(
        receiver[0],
        src_handle=receiver[3],
        dst_handle=sender[3],
        public_key=receiver[2],
        seq=1,
        prev_hash=GENESIS,
        payload_hash_hex=packet["payload_hash"],
        packet_id=stored["frame_hash"],
        ack_level="received",
    )
    assert accept_frame_bytes(chain, canonical_bytes(good), accept_options(expected_tip=GENESIS))["ok"] is True
    bad_hash = emit_ack(
        receiver[0],
        src_handle=receiver[3],
        dst_handle=sender[3],
        public_key=receiver[2],
        seq=1,
        prev_hash=GENESIS,
        payload_hash_hex=packet["payload_hash"],
        packet_id="cd" * 32,
        ack_level="received",
    )
    fresh = empty_chain()
    accept_frame_bytes(fresh, canonical_bytes(packet), accept_options(expected_tip=GENESIS, payload=b"spine-ack-bind"))
    refused = accept_frame_bytes(fresh, canonical_bytes(bad_hash), accept_options(expected_tip=GENESIS))
    assert refused["reason"] == "packet is not in the chain"
    assert fresh["tips"]["acks"] == {}
    bad_signer = emit_ack(
        other[0],
        src_handle=other[3],
        dst_handle=sender[3],
        public_key=other[2],
        seq=1,
        prev_hash=GENESIS,
        payload_hash_hex=packet["payload_hash"],
        packet_id=stored["frame_hash"],
        ack_level="received",
    )
    other_chain = empty_chain()
    accept_frame_bytes(other_chain, canonical_bytes(packet), accept_options(expected_tip=GENESIS, payload=b"spine-ack-bind"))
    mismatch = accept_frame_bytes(other_chain, canonical_bytes(bad_signer), accept_options(expected_tip=GENESIS))
    assert mismatch["reason"] == "ack signer is not the destination"
    assert other_chain["tips"]["acks"] == {}


@pytest.mark.parametrize(
    ("name", "text", "code"),
    [
        ("duplicate-key", '{"a":1,"a":2}', "DUPLICATE_JSON_KEY"),
        ("noncanonical", '{"a":1.0}', "NONCANONICAL_NUMBER"),
        ("exponent", '{"a":1e2}', "NONCANONICAL_NUMBER"),
        ("unsafe", '{"a":9007199254740993}', "UNSAFE_INTEGER"),
        ("trailing", '{"a":1}{"b":2}', "MALFORMED_JSON"),
        ("control", '{"a":"\x01"}', "MALFORMED_JSON"),
    ],
)
def test_parser_codes(name: str, text: str, code: str) -> None:
    _value, got, reason = parse_ingested(text)
    assert got == code
    if code in {"MALFORMED_JSON", "JSON_DEPTH"}:
        assert reason == "frame json refused"
    else:
        assert reason


def test_depth_boundary() -> None:
    def nested(depth: int) -> str:
        return '{"a":' * depth + "1" + "}" * depth

    _value, code32, _reason = parse_ingested(nested(32))
    assert code32 == ""
    _value, code33, reason = parse_ingested(nested(33))
    assert code33 == "JSON_DEPTH"
    assert reason == "frame json refused"


def test_python_and_node_parser_codes_agree() -> None:
    node = shutil.which("node")
    if not node:
        pytest.fail("node is required so the JS and Python parsers can be compared")
    cases = [
        {"name": "duplicate-key", "text": '{"a":1,"a":2}'},
        {"name": "noncanonical", "text": '{"a":1.0}'},
        {"name": "exponent", "text": '{"a":1e2}'},
        {"name": "unsafe", "text": '{"a":9007199254740993}'},
        {"name": "trailing", "text": '{"a":1}{"b":2}'},
        {"name": "control", "text": '{"a":"\u0001"}'},
        {"name": "depth33", "text": '{"a":' * 33 + "1" + "}" * 33},
        {"name": "depth32", "text": '{"a":' * 32 + "1" + "}" * 32},
        {"name": "surrogate", "text": '{"\\ud83d\\ude00":1,"\U0001f600":2}'},
    ]
    path = ROOT / "tests" / "js" / "cases.json"
    path.write_text(json.dumps(cases), encoding="utf-8")
    try:
        proc = subprocess.run(
            [node, str(ROOT / "tests" / "js" / "spine_agree.mjs"), str(path)],
            check=True,
            capture_output=True,
            text=True,
        )
    finally:
        path.unlink(missing_ok=True)
    js_rows = {row["name"]: row for row in json.loads(proc.stdout)}
    for row in cases:
        _value, code, _reason = parse_ingested(row["text"])
        assert js_rows[row["name"]]["code"] == code
