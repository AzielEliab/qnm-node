"""Zero-drop handoff: chunks, fountain repair, ack-bound release."""

from __future__ import annotations

import hashlib

import pytest

import qnm  # noqa: F401

from qnsd.spine.codec import GENESIS, canonical_bytes, key_from_seed
from qnsd.spine.frame import emit_ack, emit_packet, frame_hash
from qnsd.spine.carrier import CarrierError
from qnsd.spine.handoff import (
    CHUNK_HEADER_LEN,
    CHUNK_MAGIC,
    FOUNTAIN_MAGIC,
    MAX_ASSEMBLIES,
    MAX_SYMBOL_SIZE,
    MIN_CHUNK_MTU,
    QR_SYMBOL_MAX,
    SERIAL_FRAME_MAX,
    FountainDecoder,
    FountainEncoder,
    Handoff,
    SeenSet,
    chunk_frame,
    unpack_chunk,
    unpack_fountain,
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
    pinned = sender.emit_chunks(digest, 120, carrier_id="d2d_rf")
    assert pinned["ok"] is False
    assert pinned["code"] == "CARRIER-MTU"
    assert sender.status(digest)["carriers"] == ["d2d_lan", "d2d_photon"]
    replay = None
    for blob in first["chunks"][:2] + second["chunks"]:
        replay = receiver.ingest(blob)
        assert replay["delivered"] is False
        assert replay.get("code") != "CHUNK-CONFLICT"
    assert replay is not None and replay["deduped"] is True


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


def test_bytes_checks_refuse_an_int_before_allocation() -> None:
    huge = 10**8
    for call in (
        lambda: chunk_frame(huge, 75),
        lambda: unpack_chunk(huge),
        lambda: unpack_fountain(huge),
        lambda: FountainEncoder(huge),
    ):
        with pytest.raises(CarrierError) as caught:
            call()
        assert caught.value.code == "CARRIER-BYTES"
    decoder = FountainDecoder()
    added = decoder.add(huge)
    assert added["code"] == "CARRIER-BYTES"
    assert added["delivered"] is False
    refused = Handoff().ingest(huge)
    assert refused["code"] == "CARRIER-BYTES"
    assert refused["delivered"] is False


def test_chunk_hash_and_reassembled_wire_hash_are_enforced() -> None:
    _packet_body, wire, digest = _packet()
    sender = Handoff()
    sender.submit(wire)
    chunks = sender.emit_chunks(digest, 90)["chunks"]
    tampered = bytearray(chunks[0])
    tampered[40] ^= 0x01
    with pytest.raises(CarrierError) as caught:
        unpack_chunk(bytes(tampered))
    assert caught.value.code == "CHUNK-HASH"
    forged = []
    for blob in chunks:
        raw = bytearray(blob)
        raw[8:40] = b"\xab" * 32
        forged.append(bytes(raw))
    receiver = Handoff()
    last = None
    for blob in forged:
        last = receiver.ingest(blob)
    assert last is not None
    assert last["ok"] is False
    assert last["code"] == "CHUNK-HASH"
    assert last["delivered"] is False
    assert receiver._assemblies == {}


def test_symbol_hash_and_decoder_wire_hash_are_enforced() -> None:
    frame = b"x" * 40
    encoder = FountainEncoder(frame)
    assert encoder.k > 1
    symbol = bytearray(encoder.symbol(0))
    symbol[46] ^= 0x01
    with pytest.raises(CarrierError) as caught:
        unpack_fountain(bytes(symbol))
    assert caught.value.code == "FOUNTAIN-HASH"
    decoder = FountainDecoder()
    first = decoder.add(encoder.symbol(0))
    assert first["ok"] is True
    assert first["complete"] is False
    other = bytearray(encoder.symbol(1))
    other[14:46] = b"\xcd" * 32
    mismatched = decoder.add(bytes(other))
    assert mismatched["code"] == "FOUNTAIN-HEADER"
    assert mismatched["delivered"] is False
    assert decoder.recovered is None
    assert decoder.wire_hash == encoder.wire_hash


def test_ack_binds_payload_hash_and_destination_handle() -> None:
    packet, wire, digest = _packet()
    handoff = Handoff()
    handoff.submit(wire)
    sender = key_from_seed(b"\x31" * 32)
    receiver = key_from_seed(b"\x32" * 32)
    wrong_payload = emit_ack(
        receiver[0],
        src_handle=receiver[3],
        dst_handle=sender[3],
        public_key=receiver[2],
        seq=1,
        prev_hash=GENESIS,
        payload_hash_hex="cd" * 32,
        packet_id=digest,
        ack_level="stored",
    )
    refused = handoff.accept_ack(wrong_payload)
    assert refused["code"] == "ACK-HASH"
    assert refused["delivered"] is False
    other = key_from_seed(b"\x41" * 32)
    wrong_dst = emit_ack(
        receiver[0],
        src_handle=receiver[3],
        dst_handle=other[3],
        public_key=receiver[2],
        seq=1,
        prev_hash=GENESIS,
        payload_hash_hex=packet["payload_hash"],
        packet_id=digest,
        ack_level="stored",
    )
    missed = handoff.accept_ack(wrong_dst)
    assert missed["code"] == "ACK-SIGNER"
    assert missed["delivered"] is False
    assert handoff.status(digest)["delivered"] is False
    assert handoff.status(digest)["copy_held"] is True


def test_indexes_and_esis_are_validated_before_mutation() -> None:
    _packet_body, wire, digest = _packet()
    handoff = Handoff()
    handoff.submit(wire)
    refused = handoff.note_progress(digest, [0, -1])
    assert refused["code"] == "CHUNK-HEADER"
    assert handoff.status(digest)["indexes_done"] == []
    refused_type = handoff.note_progress(digest, 0)  # type: ignore[arg-type]
    assert refused_type["code"] == "CHUNK-HEADER"
    assert handoff.status(digest)["indexes_done"] == []
    symbols = handoff.fountain_symbols(digest, [0, -1])
    assert symbols["code"] == "FOUNTAIN-HEADER"
    assert "symbols" not in symbols
    handoff.drop(digest)
    progressed = handoff.note_progress(digest, [0])
    assert progressed["ok"] is False
    assert handoff.status(digest)["indexes_done"] == []


def test_delivery_stops_emission_and_survives_drop() -> None:
    packet, wire, digest = _packet()
    handoff = Handoff()
    handoff.submit(wire)
    assert handoff.accept_ack(_ack(packet, digest, "stored"))["delivered"] is True
    emitted = handoff.emit_chunks(digest, 96, carrier_id="d2d_lan")
    assert emitted["code"] == "HANDOFF-DELIVERED"
    assert emitted["delivered"] is True
    assert emitted["copy_held"] is False
    assert "chunks" not in emitted
    repair = handoff.fountain_symbols(digest, [0])
    assert repair["code"] == "HANDOFF-DELIVERED"
    assert repair["delivered"] is True
    assert repair["copy_held"] is False
    dropped = handoff.drop(digest)
    assert dropped["delivered"] is True
    assert dropped["copy_held"] is False
    assert handoff.status(digest)["delivered"] is True


def test_fountain_hash_failure_does_not_poison_the_decoder() -> None:
    frame = b"abc"
    encoder = FountainEncoder(frame)
    bad = bytearray(encoder.symbol(0))
    bad[12:14] = (encoder.pad + 1).to_bytes(2, "big")
    decoder = FountainDecoder()
    failed = decoder.add(bytes(bad))
    assert failed["code"] == "FOUNTAIN-HASH"
    assert decoder.recovered is None
    assert decoder.wire_hash is None
    recovered = None
    for esi in range(encoder.k):
        recovered = decoder.add(encoder.symbol(esi))
    assert recovered is not None and recovered["complete"] is True
    assert recovered["frame"] == frame
    assert recovered["delivered"] is False


def test_slice_sum_and_fountain_bounds_and_assembly_cap() -> None:
    data = b"q" * 1024
    symbol_hash = hashlib.sha256(data).digest()
    wide = (
        FOUNTAIN_MAGIC
        + (0).to_bytes(4, "big")
        + (100).to_bytes(2, "big")
        + MAX_SYMBOL_SIZE.to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + (b"\x11" * 32)
        + symbol_hash
        + data
    )
    assert 100 * MAX_SYMBOL_SIZE > SERIAL_FRAME_MAX
    with pytest.raises(CarrierError) as caught:
        unpack_fountain(wide)
    assert caught.value.code == "FOUNTAIN-HEADER"
    oversized = b"z" * (MAX_SYMBOL_SIZE + 1)
    fat = (
        FOUNTAIN_MAGIC
        + (0).to_bytes(4, "big")
        + (1).to_bytes(2, "big")
        + len(oversized).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + (b"\x22" * 32)
        + hashlib.sha256(oversized).digest()
        + oversized
    )
    with pytest.raises(CarrierError) as caught:
        unpack_fountain(fat)
    assert caught.value.code == "FOUNTAIN-HEADER"

    def _one(index: int, total: int, wire_hash: bytes, sl: bytes) -> bytes:
        return (
            CHUNK_MAGIC
            + index.to_bytes(2, "big")
            + total.to_bytes(2, "big")
            + wire_hash
            + hashlib.sha256(sl).digest()
            + len(sl).to_bytes(2, "big")
            + sl
        )

    wire_hash = b"\x33" * 32
    receiver = Handoff()
    first = receiver.ingest(_one(0, 2, wire_hash, b"a" * 40000))
    assert first["complete"] is False
    second = receiver.ingest(_one(1, 2, wire_hash, b"b" * 40000))
    assert second["code"] == "CARRIER-MTU"
    assert second["delivered"] is False
    assert receiver._assemblies == {}
    restarted = receiver.ingest(_one(0, 1, wire_hash, b"z"))
    assert restarted.get("code") != "CHUNK-CONFLICT"

    capped = Handoff()
    holders = []
    for n in range(MAX_ASSEMBLIES + 1):
        raw = b"ab" + n.to_bytes(2, "big")
        chunks = chunk_frame(raw, 76)
        holders.append(chunks)
        got = capped.ingest(chunks[0])
        assert got["ok"] is True and got["complete"] is False
    tail = capped.ingest(holders[0][1])
    assert tail["ok"] is True
    assert tail["complete"] is False
    assert len(capped._assemblies) <= MAX_ASSEMBLIES


def test_seen_set_bound_zero_inserts_nothing() -> None:
    seen = SeenSet(bound=0, ttl=86400, clock=lambda: 1)
    assert seen.add("ab" * 32) is False
    assert seen.hit("ab" * 32) is False
    assert seen.add("cd" * 32) is False
