"""Zero-drop handoff: chunks, fountain repair, ack-bound release."""

from __future__ import annotations

import hashlib

import pytest

import qnm  # noqa: F401

from qnsd.spine.codec import GENESIS, canonical_bytes, key_from_seed
from qnsd.spine.frame import emit_ack, emit_packet, frame_hash
from qnsd.spine.handoff import (
    CHUNK_HEADER_LEN,
    MIN_CHUNK_MTU,
    QR_SYMBOL_MAX,
    FountainDecoder,
    FountainEncoder,
    Handoff,
    SeenSet,
    chunk_frame,
    unpack_chunk,
)


def _packet(payload: bytes = b"handoff-bytes") -> tuple[dict, bytes, str]:
    sender = key_from_seed(b"\x31" * 32)
    receiver = key_from_seed(b"\x32" * 32)
    packet = emit_packet(
        sender[0],
        src_handle=sender[3],
        dst_handle=receiver[3],
        public_key=sender[2],
        seq=1,
        prev_hash=GENESIS,
        payload=payload,
    )
    wire = canonical_bytes(packet)
    return packet, wire, frame_hash(packet)


def _ack(packet: dict, packet_id: str, level: str, *, signer=None, packet_id_override: str | None = None) -> dict:
    sender = key_from_seed(b"\x31" * 32)
    receiver = signer or key_from_seed(b"\x32" * 32)
    return emit_ack(
        receiver[0],
        src_handle=receiver[3],
        dst_handle=sender[3],
        public_key=receiver[2],
        seq=1,
        prev_hash=GENESIS,
        payload_hash_hex=packet["payload_hash"],
        packet_id=packet_id if packet_id_override is None else packet_id_override,
        ack_level=level,
    )


def test_chunk_header_is_74_and_small_mtu_is_refused() -> None:
    chunks = chunk_frame(b"abc", MIN_CHUNK_MTU)
    assert CHUNK_HEADER_LEN == 74
    assert MIN_CHUNK_MTU == 75
    assert chunks[0][:4] == b"AZN\x01"
    assert len(chunks[0]) <= MIN_CHUNK_MTU
    assert unpack_chunk(chunks[0])["slice"] == b"a"
    joined = b"".join(unpack_chunk(blob)["slice"] for blob in chunks)
    assert joined == b"abc"
    with pytest.raises(Exception) as caught:
        chunk_frame(b"abc", 74)
    assert getattr(caught.value, "code", "") == "CARRIER-MTU"
    wide = chunk_frame(b"z" * 3000, QR_SYMBOL_MAX)
    assert wide
    assert all(len(blob) <= QR_SYMBOL_MAX for blob in wide)


def test_copy_stays_until_hash_and_signer_bound_stored_ack() -> None:
    packet, wire, digest = _packet()
    handoff = Handoff()
    stored = handoff.submit(wire)
    assert stored["ok"] is True
    assert stored["delivered"] is False
    assert stored["copy_held"] is True
    assert stored["live"] is False
    assert stored["frame_hash"] == digest
    assert stored["decryption_complete"] is False
    again = handoff.submit(wire)
    assert again["deduped"] is True
    assert again["delivered"] is False

    early = handoff.accept_ack(_ack(packet, digest, "received"))
    assert early["ok"] is True
    assert early["delivered"] is False
    assert early["copy_held"] is True
    assert handoff.status(digest)["delivered"] is False

    verified = handoff.accept_ack(_ack(packet, digest, "verified"))
    assert verified["delivered"] is False
    assert handoff.status(digest)["copy_held"] is True

    stranger = key_from_seed(b"\x33" * 32)
    wrong_signer = handoff.accept_ack(_ack(packet, digest, "stored", signer=stranger))
    assert wrong_signer["ok"] is False
    assert wrong_signer["code"] == "ACK-SIGNER"
    assert wrong_signer["delivered"] is False
    assert handoff.status(digest)["delivered"] is False

    wrong_hash = handoff.accept_ack(_ack(packet, digest, "stored", packet_id_override="ab" * 32))
    assert wrong_hash["code"] == "ACK-HASH"
    assert wrong_hash["delivered"] is False

    broken = _ack(packet, digest, "stored")
    broken["sig"] = ("A" if broken["sig"][:1] != "A" else "B") + broken["sig"][1:]
    refused = handoff.accept_ack(broken)
    assert refused["ok"] is False
    assert refused["delivered"] is False
    assert handoff.status(digest)["copy_held"] is True

    released = handoff.accept_ack(_ack(packet, digest, "stored"))
    assert released["ok"] is True
    assert released["delivered"] is True
    assert released["copy_held"] is False
    assert released["live"] is False
    assert released["ack_level"] == "stored"
    assert handoff.status(digest)["delivered"] is True
    assert handoff.status(digest)["copy_held"] is False


def test_resume_on_another_carrier_by_chunk_index() -> None:
    _packet_body, wire, digest = _packet(b"resume-across-carriers-" + (b"q" * 80))
    sender = Handoff()
    receiver = Handoff()
    assert sender.submit(wire)["delivered"] is False
    first = sender.emit_chunks(digest, 96, carrier_id="d2d_lan")
    assert first["delivered"] is False
    assert first["copy_held"] is True
    assert len(first["chunks"]) > 2
    held: list[int] = []
    for blob in first["chunks"][:2]:
        got = receiver.ingest(blob)
        assert got["delivered"] is False
        assert got["complete"] is False
        held.append(int(got["index"]))
    progressed = sender.note_progress(digest, held)
    assert progressed["delivered"] is False
    second = sender.emit_chunks(digest, 96, carrier_id="d2d_photon")
    assert second["indexes"][0] == 2
    assert 0 not in second["indexes"]
    assert 1 not in second["indexes"]
    finished = None
    for blob in second["chunks"]:
        finished = receiver.ingest(blob)
        assert finished["delivered"] is False
    assert finished is not None
    assert finished["complete"] is True
    assert finished["frame_hash"] == digest
    assert finished["frame"] == wire
    assert hashlib.sha256(finished["frame"]).digest() == hashlib.sha256(wire).digest()
    assert sender.status(digest)["delivered"] is False
    assert sender.status(digest)["carriers"] == ["d2d_lan", "d2d_photon"]
    duplicate = receiver.ingest(first["chunks"][0])
    assert duplicate["deduped"] is True
    assert duplicate["delivered"] is False


def test_same_index_with_a_different_chunk_hash_is_refused() -> None:
    _packet_body, wire, digest = _packet()
    sender = Handoff()
    receiver = Handoff()
    sender.submit(wire)
    chunks = sender.emit_chunks(digest, 90)["chunks"]
    assert receiver.ingest(chunks[0])["ok"] is True
    parsed = unpack_chunk(chunks[0])
    flipped = bytearray(parsed["slice"])
    flipped[0] ^= 0x01
    sl = bytes(flipped)
    forged = (
        chunks[0][:40]
        + hashlib.sha256(sl).digest()
        + len(sl).to_bytes(2, "big")
        + sl
    )
    refused = receiver.ingest(forged)
    assert refused["ok"] is False
    assert refused["code"] == "CHUNK-CONFLICT"
    assert refused["delivered"] is False


def test_fountain_repairs_a_gap_without_claiming_delivery() -> None:
    _packet_body, wire, digest = _packet(b"fountain-" + (b"p" * 200))
    encoder = FountainEncoder(wire)
    decoder = FountainDecoder()
    recovered = None
    for esi in range(encoder.k):
        recovered = decoder.add(encoder.symbol(esi))
    assert recovered is not None
    assert recovered["complete"] is True
    assert recovered["frame"] == wire
    assert hashlib.sha256(recovered["frame"]).digest() == encoder.wire_hash

    sparse = FountainDecoder()
    done = None
    symbols = [encoder.symbol(esi) for esi in range(1, encoder.k)]
    symbols.extend(encoder.symbol(encoder.k + extra) for extra in range(40))
    for blob in symbols:
        done = sparse.add(blob)
        if done.get("complete"):
            break
    assert done is not None and done["complete"] is True
    assert done["frame"] == wire

    sender = Handoff()
    receiver = Handoff()
    sender.submit(wire)
    offered = sender.fountain_symbols(digest, [esi for esi in range(1, encoder.k)] + [encoder.k + n for n in range(40)])
    assert offered["delivered"] is False
    finished = None
    for blob in offered["symbols"]:
        finished = receiver.ingest(blob)
        assert finished["delivered"] is False
        if finished.get("complete"):
            break
    assert finished is not None and finished["complete"] is True
    assert finished["frame_hash"] == digest
    assert finished["delivered"] is False
    assert sender.status(digest)["delivered"] is False
    assert receiver.seen.hit(digest) is True
    second = receiver.ingest(offered["symbols"][-1])
    assert second["delivered"] is False


def test_packet_hash_dedupe_and_seen_set_expiry() -> None:
    clock = {"now": 0}

    def _now() -> float:
        return clock["now"]

    seen = SeenSet(bound=2, ttl=86400, clock=_now)
    assert seen.add("a" * 64) is True
    assert seen.add("a" * 64) is False
    assert seen.hit("b" * 64) is False
    assert seen.add("b" * 64) is True
    assert seen.add("c" * 64) is True
    assert seen.hit("a" * 64) is False
    assert seen.hit("c" * 64) is True
    clock["now"] = 86400
    assert seen.hit("c" * 64) is False
    assert seen.add("c" * 64) is True

    packet, wire, digest = _packet(b"dedupe-" + (b"d" * 120))
    sender = Handoff(clock=_now)
    receiver = Handoff(clock=_now)
    sender.submit(wire)
    chunks = sender.emit_chunks(digest, 100)["chunks"]
    last = None
    for blob in chunks:
        last = receiver.ingest(blob)
    assert last is not None and last["deduped"] is False
    assert last["frame_hash"] == digest
    offered = sender.fountain_symbols(digest, list(range(FountainEncoder(wire).k)))
    again = None
    for blob in offered["symbols"]:
        again = receiver.ingest(blob)
        if again.get("complete"):
            break
    assert again is not None and again["deduped"] is True
    assert again["delivered"] is False
    assert receiver.status(digest)["delivered"] is False
    _ = packet


def test_operator_drop_does_not_claim_delivery() -> None:
    packet, wire, digest = _packet()
    handoff = Handoff()
    handoff.submit(wire)
    dropped = handoff.drop(digest)
    assert dropped["delivered"] is False
    assert dropped["copy_held"] is False
    late = handoff.accept_ack(_ack(packet, digest, "stored"))
    assert late["ack_ok"] is True
    assert late["delivered"] is False
    assert handoff.status(digest)["delivered"] is False
