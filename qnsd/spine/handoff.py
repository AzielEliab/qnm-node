"""Zero-drop handoff above the carrier adapters.

Carriers move raw ``AZN-SPINE-FRAME-1.0`` bytes. This module chunks
those bytes, can add systematic fountain repair symbols, and keeps the
sender's copy until an ack is hash-bound and signer-bound. Reassembly
is not delivery. ``delivered`` stays false until that ack verifies.

The fountain code is systematic: the first symbols are the source
blocks, and later symbols are XOR repair blocks chosen from a hash of
the frame. It is not an RFC 6330 RaptorQ code. The decoder output is
the raw frame bytes, and those bytes still have to pass the normal
frame check.

Author: Aziel Eliab
License: Apache-2.0
"""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable

from qnsd.spine.carrier import CarrierError
from qnsd.spine.codec import AUTHOR, canonical_bytes
from qnsd.spine.frame import verify_frame
from qnsd.spine.strict import parse_ingested

CHUNK_MAGIC = b"AZN\x01"
FOUNTAIN_MAGIC = b"AZN\x02"
CHUNK_HEADER_LEN = 74
MIN_CHUNK_MTU = 75
QR_SYMBOL_MAX = 2953
SERIAL_FRAME_MAX = 65536
SEEN_BOUND = 4096
SEEN_TTL = 86400
SYMBOL_SIZE = 32
FOUNTAIN_HEADER_LEN = 78
MAX_SOURCE_SYMBOLS = 2048
MAX_SYMBOL_SIZE = 1024
MAX_ASSEMBLIES = 64
MAX_FOUNTAINS = 64
MAX_RECOVERED = 64


def _as_bytes(blob: Any) -> bytes:
    """Refuse an int before ``bytes(n)`` allocates ``n`` zero bytes."""
    if not isinstance(blob, (bytes, bytearray)):
        raise CarrierError("CARRIER-BYTES", "carrier moves bytes only")
    return bytes(blob)


def _closed(code: str, reason: str, **extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "ok": False,
        "code": code,
        "reason": reason,
        "delivered": False,
        "live": False,
        "copy_held": False,
        "decryption_complete": False,
        "author": AUTHOR,
    }
    row.update(extra)
    row["delivered"] = bool(row.get("delivered"))
    row["live"] = False
    row["decryption_complete"] = False
    row["author"] = AUTHOR
    return row


def _open(**extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "ok": True,
        "code": "",
        "reason": "",
        "delivered": False,
        "live": False,
        "copy_held": False,
        "decryption_complete": False,
        "author": AUTHOR,
    }
    row.update(extra)
    row["live"] = False
    row["decryption_complete"] = False
    row["author"] = AUTHOR
    return row


def chunk_frame(frame: bytes, mtu: int) -> list[bytes]:
    """Split raw frame bytes into AZN-CARRIERS-1.0 chunks.

    The header is 74 bytes. A non-empty frame needs ``mtu`` of at least
    75 so one slice byte fits. The header is carrier framing. It is not
    a spine field.
    """
    if isinstance(mtu, bool) or not isinstance(mtu, int) or mtu < CHUNK_HEADER_LEN:
        raise CarrierError("CARRIER-MTU", "mtu cannot carry the chunk header")
    raw = _as_bytes(frame)
    if len(raw) > SERIAL_FRAME_MAX:
        raise CarrierError("CARRIER-MTU", "frame exceeds 65536 bytes")
    if raw and mtu < MIN_CHUNK_MTU:
        raise CarrierError("CARRIER-MTU", "mtu exchange below 75")
    body = mtu - CHUNK_HEADER_LEN
    parts = [raw[index : index + body] for index in range(0, len(raw), body)] if raw else [b""]
    if not parts:
        parts = [b""]
    if len(parts) > 65535:
        raise CarrierError("CARRIER-MTU", "too many chunks")
    wire_hash = hashlib.sha256(raw).digest()
    total = len(parts)
    chunks: list[bytes] = []
    for index, sl in enumerate(parts):
        blob = (
            CHUNK_MAGIC
            + index.to_bytes(2, "big")
            + total.to_bytes(2, "big")
            + wire_hash
            + hashlib.sha256(sl).digest()
            + len(sl).to_bytes(2, "big")
            + sl
        )
        if len(blob) > mtu and raw:
            raise CarrierError("CARRIER-MTU", "chunk exceeds mtu")
        chunks.append(blob)
    return chunks


def unpack_chunk(blob: bytes) -> dict[str, Any]:
    """Return one chunk. A bad header or a bad slice hash is a refusal."""
    data = _as_bytes(blob)
    if len(data) > CHUNK_HEADER_LEN + SERIAL_FRAME_MAX:
        raise CarrierError("CARRIER-MTU", "chunk oversize")
    if len(data) < CHUNK_HEADER_LEN or not data.startswith(CHUNK_MAGIC):
        raise CarrierError("CHUNK-HEADER", "chunk header refused")
    index = int.from_bytes(data[4:6], "big")
    total = int.from_bytes(data[6:8], "big")
    wire_hash = data[8:40]
    chunk_hash = data[40:72]
    length = int.from_bytes(data[72:74], "big")
    if total < 1 or index >= total or length != len(data) - CHUNK_HEADER_LEN:
        raise CarrierError("CHUNK-HEADER", "chunk header refused")
    sl = data[CHUNK_HEADER_LEN:]
    if hashlib.sha256(sl).digest() != chunk_hash:
        raise CarrierError("CHUNK-HASH", "chunk hash refused")
    return {
        "index": index,
        "total": total,
        "wire_hash": wire_hash,
        "chunk_hash": chunk_hash,
        "slice": sl,
    }


def _xor_into(dst: bytearray, src: bytes) -> None:
    for index, byte in enumerate(src):
        dst[index] ^= byte


def neighbors(esi: int, count: int, seed: bytes) -> tuple[int, ...]:
    """Source indexes mixed into fountain symbol ``esi``.

    Symbols below ``count`` are systematic and carry one source block.
    """
    if count <= 0 or esi < 0:
        return ()
    if esi < count:
        return (esi,)
    degree = count if count < 3 else 3
    picked: list[int] = []
    counter = 0
    while len(picked) < degree and counter < 64:
        digest = hashlib.sha256(seed + esi.to_bytes(4, "big") + counter.to_bytes(2, "big")).digest()
        counter += 1
        for offset in range(0, len(digest) - 1, 2):
            idx = int.from_bytes(digest[offset : offset + 2], "big") % count
            if idx not in picked:
                picked.append(idx)
            if len(picked) == degree:
                break
    return tuple(picked)


class FountainEncoder:
    """Systematic fountain encoder over the raw frame bytes."""

    def __init__(self, frame: bytes, *, symbol_size: int = SYMBOL_SIZE) -> None:
        if isinstance(symbol_size, bool) or not isinstance(symbol_size, int) or symbol_size < 1 or symbol_size > MAX_SYMBOL_SIZE:
            raise CarrierError("FOUNTAIN-HEADER", "symbol size refused")
        self.frame = _as_bytes(frame)
        self.symbol_size = symbol_size
        self.wire_hash = hashlib.sha256(self.frame).digest()
        pad = (-len(self.frame)) % symbol_size
        if not self.frame:
            pad = symbol_size
        self.pad = pad
        padded = self.frame + bytes(pad)
        self.k = len(padded) // symbol_size
        if self.k < 1 or self.k > MAX_SOURCE_SYMBOLS:
            raise CarrierError("FOUNTAIN-HEADER", "frame is outside the fountain bound")
        self.blocks = [padded[index * symbol_size : (index + 1) * symbol_size] for index in range(self.k)]

    def symbol(self, esi: int) -> bytes:
        if isinstance(esi, bool) or not isinstance(esi, int) or esi < 0 or esi > 0xFFFFFFFF:
            raise CarrierError("FOUNTAIN-HEADER", "symbol id refused")
        mixed = bytearray(self.symbol_size)
        for index in neighbors(esi, self.k, self.wire_hash):
            _xor_into(mixed, self.blocks[index])
        data = bytes(mixed)
        return (
            FOUNTAIN_MAGIC
            + esi.to_bytes(4, "big")
            + self.k.to_bytes(2, "big")
            + self.symbol_size.to_bytes(2, "big")
            + self.pad.to_bytes(2, "big")
            + self.wire_hash
            + hashlib.sha256(data).digest()
            + data
        )


def unpack_fountain(blob: bytes) -> dict[str, Any]:
    data = _as_bytes(blob)
    if len(data) > FOUNTAIN_HEADER_LEN + MAX_SYMBOL_SIZE:
        raise CarrierError("FOUNTAIN-HEADER", "symbol size refused")
    if len(data) < FOUNTAIN_HEADER_LEN or not data.startswith(FOUNTAIN_MAGIC):
        raise CarrierError("FOUNTAIN-HEADER", "fountain header refused")
    esi = int.from_bytes(data[4:8], "big")
    count = int.from_bytes(data[8:10], "big")
    symbol_size = int.from_bytes(data[10:12], "big")
    pad = int.from_bytes(data[12:14], "big")
    wire_hash = data[14:46]
    symbol_hash = data[46:78]
    payload = data[78:]
    if symbol_size < 1 or symbol_size > MAX_SYMBOL_SIZE or len(payload) != symbol_size or pad > symbol_size:
        raise CarrierError("FOUNTAIN-HEADER", "symbol size refused")
    if count < 1 or count > MAX_SOURCE_SYMBOLS:
        raise CarrierError("FOUNTAIN-HEADER", "fountain header refused")
    raw_len = count * symbol_size - pad
    if raw_len < 0 or raw_len > SERIAL_FRAME_MAX:
        raise CarrierError("FOUNTAIN-HEADER", "fountain frame oversize")
    if hashlib.sha256(payload).digest() != symbol_hash:
        raise CarrierError("FOUNTAIN-HASH", "fountain symbol hash refused")
    return {
        "esi": esi,
        "k": count,
        "symbol_size": symbol_size,
        "pad": pad,
        "wire_hash": wire_hash,
        "data": payload,
    }


def _solve(equations: list[tuple[int, bytes]], count: int) -> list[bytes] | None:
    """Gaussian elimination over GF(2). ``None`` means the rank is short."""
    rows: list[tuple[int, bytearray]] = [(mask, bytearray(data)) for mask, data in equations]
    pivot_at = [-1] * count
    row_index = 0
    for col in range(count):
        selected = None
        for index in range(row_index, len(rows)):
            if rows[index][0] & (1 << col):
                selected = index
                break
        if selected is None:
            return None
        rows[row_index], rows[selected] = rows[selected], rows[row_index]
        mask, data = rows[row_index]
        for index in range(len(rows)):
            if index != row_index and rows[index][0] & (1 << col):
                other_mask, other = rows[index]
                _xor_into(other, data)
                rows[index] = (other_mask ^ mask, other)
        pivot_at[col] = row_index
        row_index += 1
    blocks: list[bytes] = []
    for col in range(count):
        mask, data = rows[pivot_at[col]]
        if mask != (1 << col):
            return None
        blocks.append(bytes(data))
    return blocks


class FountainDecoder:
    """Collects symbols until the raw frame bytes fall out."""

    def __init__(self) -> None:
        self._rows: list[tuple[int, bytes]] = []
        self._seen: set[int] = set()
        self._seen_order: list[int] = []
        self.k: int | None = None
        self.symbol_size: int | None = None
        self.pad: int | None = None
        self.wire_hash: bytes | None = None
        self.recovered: bytes | None = None

    def _reset(self) -> None:
        self._rows.clear()
        self._seen.clear()
        self._seen_order.clear()
        self.k = None
        self.symbol_size = None
        self.pad = None
        self.wire_hash = None
        self.recovered = None

    def _remember(self, esi: int) -> None:
        self._seen.add(esi)
        self._seen_order.append(esi)
        cap = max(int(self.k or 1) * 4, 1)
        while len(self._seen_order) > cap:
            old = self._seen_order.pop(0)
            self._seen.discard(old)

    def add(self, blob: bytes) -> dict[str, Any]:
        if not isinstance(blob, (bytes, bytearray)):
            return _closed("CARRIER-BYTES", "carrier moves bytes only")
        if self.recovered is not None:
            return _open(deduped=True, complete=True, frame=self.recovered)
        try:
            symbol = unpack_fountain(blob)
        except CarrierError as exc:
            return _closed(exc.code, exc.detail)
        if self.wire_hash is None:
            self.k = int(symbol["k"])
            self.symbol_size = int(symbol["symbol_size"])
            self.pad = int(symbol["pad"])
            self.wire_hash = bytes(symbol["wire_hash"])
        elif (
            symbol["k"] != self.k
            or symbol["symbol_size"] != self.symbol_size
            or symbol["pad"] != self.pad
            or symbol["wire_hash"] != self.wire_hash
        ):
            return _closed("FOUNTAIN-HEADER", "fountain symbol does not match this frame")
        esi = int(symbol["esi"])
        if esi in self._seen:
            return _open(deduped=True, complete=False, esi=esi)
        assert self.k is not None and self.wire_hash is not None and self.pad is not None
        mask = 0
        for index in neighbors(esi, self.k, self.wire_hash):
            mask |= 1 << index
        if mask == 0:
            return _closed("FOUNTAIN-HEADER", "fountain symbol has no sources")
        self._remember(esi)
        self._rows.append((mask, bytes(symbol["data"])))
        if len(self._rows) > self.k * 4:
            self._rows.pop(0)
        solved = _solve(self._rows, self.k)
        if solved is None:
            return _open(deduped=False, complete=False, esi=esi)
        raw = b"".join(solved)
        if self.pad:
            if self.pad > len(raw):
                self._reset()
                return _closed("FOUNTAIN-HASH", "fountain pad refused")
            raw = raw[: len(raw) - self.pad]
        if hashlib.sha256(raw).digest() != self.wire_hash:
            self._reset()
            return _closed("FOUNTAIN-HASH", "fountain output hash refused")
        self.recovered = raw
        return _open(deduped=False, complete=True, esi=esi, frame=raw)


class SeenSet:
    """Forward cache keyed by the packet hash. It is not a chain tip."""

    def __init__(self, *, bound: int = SEEN_BOUND, ttl: int = SEEN_TTL, clock: Callable[[], float] | None = None) -> None:
        self.bound = bound
        self.ttl = ttl
        self._clock = clock or (lambda: 0.0)
        self._order: list[str] = []
        self._at: dict[str, int] = {}

    def _now(self, now: int | None) -> int:
        if now is None:
            return int(self._clock())
        return int(now)

    def _purge(self, now: int) -> None:
        live: list[str] = []
        for key in self._order:
            stored = self._at.get(key)
            if stored is None or now - stored >= self.ttl:
                self._at.pop(key, None)
                continue
            live.append(key)
        self._order = live

    def hit(self, key: str, now: int | None = None) -> bool:
        self._purge(self._now(now))
        return key in self._at

    def add(self, key: str, now: int | None = None) -> bool:
        """Store ``key``. Return false when it is already present."""
        current = self._now(now)
        self._purge(current)
        if key in self._at:
            return False
        if self.bound <= 0:
            return False
        while len(self._order) >= self.bound and self._order:
            oldest = self._order.pop(0)
            self._at.pop(oldest, None)
        self._order.append(key)
        self._at[key] = current
        return True


@dataclass
class _Copy:
    wire: bytes
    packet_hash: str
    wire_hash: bytes
    src_handle: str
    dst_handle: str
    payload_hash: str
    transfer_mtu: int | None = None
    indexes_done: set[int] = field(default_factory=set)
    ack_levels: list[str] = field(default_factory=list)
    copy_held: bool = True
    delivered: bool = False
    dropped: bool = False
    carriers: list[str] = field(default_factory=list)


@dataclass
class _Assembly:
    total: int | None = None
    wire_hash: bytes | None = None
    slices: dict[int, bytes] = field(default_factory=dict)
    chunk_hashes: dict[int, bytes] = field(default_factory=dict)


class Handoff:
    """Keeps a packet until a stored ack names its hash and its destination.

    Chunk progress and fountain recovery never set ``delivered``.
    """

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or (lambda: 0.0)
        self.seen = SeenSet(clock=self._clock)
        self._copies: dict[str, _Copy] = {}
        self._assemblies: OrderedDict[str, _Assembly] = OrderedDict()
        self._fountains: OrderedDict[str, FountainDecoder] = OrderedDict()
        self._recovered: OrderedDict[str, bytes] = OrderedDict()

    def _open_assembly(self, key: str) -> _Assembly:
        if key in self._assemblies:
            self._assemblies.move_to_end(key)
            return self._assemblies[key]
        box = _Assembly()
        self._assemblies[key] = box
        while len(self._assemblies) > MAX_ASSEMBLIES:
            self._assemblies.popitem(last=False)
        return box

    def _drop_assembly(self, key: str) -> None:
        self._assemblies.pop(key, None)

    def _open_fountain(self, key: str) -> FountainDecoder:
        if key in self._fountains:
            self._fountains.move_to_end(key)
            return self._fountains[key]
        decoder = FountainDecoder()
        self._fountains[key] = decoder
        while len(self._fountains) > MAX_FOUNTAINS:
            self._fountains.popitem(last=False)
        return decoder

    def _remember_recovered(self, packet_hash: str, wire: bytes) -> None:
        self._recovered[packet_hash] = wire
        self._recovered.move_to_end(packet_hash)
        while len(self._recovered) > MAX_RECOVERED:
            self._recovered.popitem(last=False)

    def submit(self, frame: bytes) -> dict[str, Any]:
        """Store one verified packet. The copy stays until a stored ack."""
        if not isinstance(frame, (bytes, bytearray)):
            return _closed("CARRIER-BYTES", "carrier moves bytes only")
        try:
            text = bytes(frame).decode("utf-8")
        except UnicodeError:
            return _closed("MALFORMED_JSON", "frame json refused")
        value, code, reason = parse_ingested(text)
        if code:
            return _closed(code, reason or "frame json refused")
        checked = verify_frame(value)
        if not checked["ok"]:
            return _closed("HANDOFF-FRAME", str(checked.get("reason") or "frame refused"))
        body = checked["frame"]
        if body.get("kind") != "packet":
            return _closed("BRIDGE-PACKET-ONLY", "ack or receipt is not a handoff packet")
        wire = canonical_bytes(body)
        packet_hash = str(checked["frame_hash"])
        if packet_hash in self._copies:
            copy = self._copies[packet_hash]
            return _open(
                deduped=True,
                delivered=False,
                copy_held=copy.copy_held and not copy.delivered,
                frame_hash=packet_hash,
                dst_handle=copy.dst_handle,
            )
        copy = _Copy(
            wire=wire,
            packet_hash=packet_hash,
            wire_hash=hashlib.sha256(wire).digest(),
            src_handle=str(body["src_handle"]),
            dst_handle=str(body["dst_handle"]),
            payload_hash=str(body["payload_hash"]),
        )
        self._copies[packet_hash] = copy
        return _open(
            deduped=False,
            delivered=False,
            copy_held=True,
            frame_hash=packet_hash,
            dst_handle=copy.dst_handle,
            src_handle=copy.src_handle,
        )

    def emit_chunks(self, packet_hash: str, mtu: int, *, carrier_id: str = "") -> dict[str, Any]:
        """Chunks still missing on this send. A new carrier resumes by index."""
        copy = self._copies.get(packet_hash)
        if copy is None or copy.dropped:
            return _closed("HANDOFF-UNKNOWN", "no copy")
        if copy.delivered:
            return _closed("HANDOFF-DELIVERED", "copy already released", delivered=True, copy_held=False)
        if isinstance(mtu, bool) or not isinstance(mtu, int):
            return _closed("CARRIER-MTU", "mtu refused")
        if copy.transfer_mtu is not None and mtu != copy.transfer_mtu:
            return _closed("CARRIER-MTU", "transfer mtu is already pinned")
        try:
            chunks = chunk_frame(copy.wire, mtu)
        except CarrierError as exc:
            return _closed(exc.code, exc.detail)
        if copy.transfer_mtu is None:
            copy.transfer_mtu = mtu
        pending = [index for index in range(len(chunks)) if index not in copy.indexes_done]
        if carrier_id:
            copy.carriers.append(carrier_id)
        return _open(
            delivered=False,
            copy_held=bool(copy.copy_held),
            frame_hash=packet_hash,
            carrier_id=carrier_id,
            indexes=pending,
            chunks=[chunks[index] for index in pending],
            total=len(chunks),
        )

    def note_progress(self, packet_hash: str, indexes: list[int] | tuple[int, ...]) -> dict[str, Any]:
        """Record chunk indexes a peer already holds. This is not an ack."""
        copy = self._copies.get(packet_hash)
        if copy is None or copy.dropped:
            return _closed("HANDOFF-UNKNOWN", "no copy")
        if not isinstance(indexes, (list, tuple)):
            return _closed("CHUNK-HEADER", "chunk index refused")
        clean: list[int] = []
        for index in indexes:
            if isinstance(index, bool) or not isinstance(index, int) or index < 0:
                return _closed("CHUNK-HEADER", "chunk index refused")
            clean.append(index)
        copy.indexes_done.update(clean)
        return _open(
            delivered=False,
            copy_held=copy.copy_held and not copy.delivered,
            frame_hash=packet_hash,
            indexes_done=sorted(copy.indexes_done),
        )

    def fountain_symbols(self, packet_hash: str, esis: list[int]) -> dict[str, Any]:
        copy = self._copies.get(packet_hash)
        if copy is None or copy.dropped:
            return _closed("HANDOFF-UNKNOWN", "no copy")
        if copy.delivered:
            return _closed("HANDOFF-DELIVERED", "copy already released", delivered=True, copy_held=False)
        if not isinstance(esis, (list, tuple)):
            return _closed("FOUNTAIN-HEADER", "symbol id refused")
        clean: list[int] = []
        for esi in esis:
            if isinstance(esi, bool) or not isinstance(esi, int) or esi < 0 or esi > 0xFFFFFFFF:
                return _closed("FOUNTAIN-HEADER", "symbol id refused")
            clean.append(esi)
        try:
            encoder = FountainEncoder(copy.wire)
            symbols = [encoder.symbol(esi) for esi in clean]
        except CarrierError as exc:
            return _closed(exc.code, exc.detail)
        return _open(
            delivered=False,
            copy_held=bool(copy.copy_held),
            frame_hash=packet_hash,
            symbols=symbols,
            k=encoder.k,
        )

    def ingest(self, blob: bytes) -> dict[str, Any]:
        """Take one chunk or one fountain symbol. Delivery stays false."""
        if not isinstance(blob, (bytes, bytearray)):
            return _closed("CARRIER-BYTES", "carrier moves bytes only")
        data = bytes(blob)
        if data.startswith(CHUNK_MAGIC):
            return self._ingest_chunk(data)
        if data.startswith(FOUNTAIN_MAGIC):
            return self._ingest_fountain(data)
        return _closed("CHUNK-HEADER", "unknown carrier framing")

    def _finish_wire(self, wire: bytes) -> dict[str, Any]:
        try:
            text = wire.decode("utf-8")
        except UnicodeError:
            return _closed("MALFORMED_JSON", "frame json refused")
        value, code, reason = parse_ingested(text)
        if code:
            return _closed(code, reason or "frame json refused")
        checked = verify_frame(value)
        if not checked["ok"]:
            return _closed("HANDOFF-FRAME", str(checked.get("reason") or "frame refused"), recovered=False)
        if checked["frame"].get("kind") != "packet":
            return _closed("BRIDGE-PACKET-ONLY", "ack or receipt is not a handoff packet")
        packet_hash = str(checked["frame_hash"])
        fresh = self.seen.add(packet_hash)
        self._remember_recovered(packet_hash, wire)
        return _open(
            delivered=False,
            deduped=not fresh,
            complete=True,
            recovered=True,
            frame=wire,
            frame_hash=packet_hash,
            dst_handle=str(checked["frame"]["dst_handle"]),
        )

    def _ingest_chunk(self, blob: bytes) -> dict[str, Any]:
        try:
            chunk = unpack_chunk(blob)
        except CarrierError as exc:
            return _closed(exc.code, exc.detail)
        key = chunk["wire_hash"].hex()
        box = self._open_assembly(key)
        if box.wire_hash is None:
            box.wire_hash = bytes(chunk["wire_hash"])
            box.total = int(chunk["total"])
        elif box.wire_hash != chunk["wire_hash"] or box.total != chunk["total"]:
            self._drop_assembly(key)
            return _closed("CHUNK-CONFLICT", "chunk frame hash refused")
        index = int(chunk["index"])
        previous = box.chunk_hashes.get(index)
        if previous is not None:
            if previous != chunk["chunk_hash"]:
                self._drop_assembly(key)
                return _closed("CHUNK-CONFLICT", "chunk index reused with a different hash")
            return _open(delivered=False, deduped=True, complete=False, index=index, frame_hash="")
        incoming = len(chunk["slice"])
        held = sum(len(piece) for piece in box.slices.values())
        if held + incoming > SERIAL_FRAME_MAX:
            self._drop_assembly(key)
            return _closed("CARRIER-MTU", "frame exceeds 65536 bytes")
        box.chunk_hashes[index] = bytes(chunk["chunk_hash"])
        box.slices[index] = bytes(chunk["slice"])
        assert box.total is not None
        if len(box.slices) < box.total or any(i not in box.slices for i in range(box.total)):
            return _open(
                delivered=False,
                deduped=False,
                complete=False,
                index=index,
                indexes=sorted(box.slices),
                total=box.total,
            )
        wire = b"".join(box.slices[i] for i in range(box.total))
        if hashlib.sha256(wire).digest() != box.wire_hash:
            self._drop_assembly(key)
            return _closed("CHUNK-HASH", "frame hash refused")
        self._drop_assembly(key)
        finished = self._finish_wire(wire)
        finished["index"] = index
        finished["delivered"] = False
        return finished

    def _ingest_fountain(self, blob: bytes) -> dict[str, Any]:
        try:
            symbol = unpack_fountain(blob)
        except CarrierError as exc:
            return _closed(exc.code, exc.detail)
        key = symbol["wire_hash"].hex()
        decoder = self._open_fountain(key)
        added = decoder.add(blob)
        added["delivered"] = False
        if added.get("code") == "FOUNTAIN-HASH":
            self._fountains.pop(key, None)
            return added
        if not added.get("complete") or "frame" not in added:
            return added
        frame = bytes(added["frame"])
        self._fountains.pop(key, None)
        finished = self._finish_wire(frame)
        finished["delivered"] = False
        finished["esi"] = added.get("esi")
        return finished

    def accept_ack(self, ack: dict[str, Any]) -> dict[str, Any]:
        """Release the copy only when the ack names this packet and its destination.

        ``received`` and ``verified`` do not release the copy. A signature
        that does not verify does not count.
        """
        checked = verify_frame(ack)
        if not checked["ok"]:
            return _closed("ACK-REFUSED", str(checked.get("reason") or "ack refused"), delivered=False)
        body = checked["frame"]
        if body.get("kind") != "ack":
            return _closed("ACK-REFUSED", "frame is not an ack", delivered=False)
        packet_hash = str(body.get("packet_id") or "")
        copy = self._copies.get(packet_hash)
        if copy is None or copy.wire_hash is None:
            return _closed("ACK-HASH", "ack packet_id is not a held packet", delivered=False)
        if str(body.get("payload_hash") or "") != copy.payload_hash:
            return _closed("ACK-HASH", "ack payload_hash does not match the packet", delivered=False)
        if str(body.get("src_handle") or "") != copy.dst_handle:
            return _closed("ACK-SIGNER", "ack signer is not the destination", delivered=False)
        if str(body.get("dst_handle") or "") != copy.src_handle:
            return _closed("ACK-SIGNER", "ack destination is not the packet source", delivered=False)
        level = str(body.get("ack_level") or "")
        if level not in copy.ack_levels:
            copy.ack_levels.append(level)
        if level != "stored":
            return _open(
                delivered=False,
                copy_held=copy.copy_held and not copy.dropped,
                frame_hash=packet_hash,
                ack_level=level,
                ack_ok=True,
            )
        if copy.dropped:
            return _open(
                delivered=False,
                copy_held=False,
                frame_hash=packet_hash,
                ack_level=level,
                ack_ok=True,
                reason="operator drop",
            )
        copy.delivered = True
        copy.copy_held = False
        return _open(delivered=True, copy_held=False, frame_hash=packet_hash, ack_level="stored", ack_ok=True)

    def drop(self, packet_hash: str) -> dict[str, Any]:
        """Operator drop. This does not claim delivery and does not rewrite a chain."""
        copy = self._copies.get(packet_hash)
        if copy is None:
            return _closed("HANDOFF-UNKNOWN", "no copy")
        if copy.delivered:
            return _open(delivered=True, copy_held=False, frame_hash=packet_hash, reason="already delivered")
        copy.dropped = True
        copy.copy_held = False
        return _open(delivered=False, copy_held=False, frame_hash=packet_hash, reason="operator drop")

    def status(self, packet_hash: str) -> dict[str, Any]:
        copy = self._copies.get(packet_hash)
        if copy is None:
            recovered = packet_hash in self._recovered
            return _open(
                delivered=False,
                copy_held=False,
                frame_hash=packet_hash,
                recovered=recovered,
                known=recovered,
            )
        return _open(
            delivered=bool(copy.delivered),
            copy_held=bool(copy.copy_held),
            frame_hash=packet_hash,
            ack_levels=list(copy.ack_levels),
            indexes_done=sorted(copy.indexes_done),
            carriers=list(copy.carriers),
            dst_handle=copy.dst_handle,
        )


__all__ = [
    "CHUNK_HEADER_LEN",
    "CHUNK_MAGIC",
    "FOUNTAIN_MAGIC",
    "MIN_CHUNK_MTU",
    "QR_SYMBOL_MAX",
    "FountainDecoder",
    "FountainEncoder",
    "Handoff",
    "SeenSet",
    "chunk_frame",
    "neighbors",
    "unpack_chunk",
    "unpack_fountain",
]
