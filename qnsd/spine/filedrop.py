"""AZN-FILE-DROP-1.0 header.

The first line is canonical JSON. Its keys are exactly ``count``,
``file_hash``, and ``v``. A different set is ``FILE-DROP-HEADER``.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from qnsd.spine.strict import parse_ingested

FILE_DROP_KEYS = ("count", "file_hash", "v")
FILE_DROP_WIRE = "AZN-FILE-DROP-1.0"
FILE_DROP_MAX = 64
FRAME_MAX = 65536
# AZN-CARRIERS-1.0: the file is at most 1 MiB (2**20 bytes).
FILE_DROP_BYTES = 1 << 20


def _closed(reason: str, code: str) -> dict[str, Any]:
    return {"ok": False, "reason": reason, "code": code, "frames": [], "decryption_complete": False}


def _canonical(header: dict[str, Any]) -> str:
    return json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _keys_exact(header: Any) -> bool:
    if type(header) is not dict:
        return False
    if len(header) != len(FILE_DROP_KEYS):
        return False
    return all(key in header for key in FILE_DROP_KEYS)


def write_file_drop(frames: list[bytes]) -> bytes:
    """Pack frames. The header keys are exactly ``count``, ``file_hash``, and ``v``."""
    blobs = [bytes(frame) for frame in frames]
    header = {
        "count": len(blobs),
        "file_hash": hashlib.sha256(b"".join(blobs)).hexdigest(),
        "v": FILE_DROP_WIRE,
    }
    parts = [_canonical(header).encode("utf-8"), b"\n"]
    for blob in blobs:
        parts.append(len(blob).to_bytes(4, "big"))
        parts.append(blob)
        parts.append(hashlib.sha256(blob).digest())
    return b"".join(parts)


def read_file_drop(raw: bytes) -> dict[str, Any]:
    """Read a file drop. Extra header keys and trailing bytes are refused."""
    if not isinstance(raw, (bytes, bytearray)):
        return _closed("frame json refused", "MALFORMED_JSON")
    data = bytes(raw)
    if len(data) > FILE_DROP_BYTES:
        return _closed("file drop oversize", "FILE-DROP-OVERSIZE")
    nl = data.find(b"\n")
    if nl < 0:
        return _closed("file drop header refused", "FILE-DROP-HEADER")
    try:
        line = data[:nl].decode("utf-8", "strict")
        header, code, reason = parse_ingested(line)
    except (UnicodeError, ValueError, RecursionError):
        return _closed("file drop header refused", "FILE-DROP-HEADER")
    if code:
        return _closed(reason or "file drop header refused", code)
    if not _keys_exact(header) or header.get("v") != FILE_DROP_WIRE or line != _canonical(header):
        return _closed("file drop header refused", "FILE-DROP-HEADER")
    count = header["count"]
    if isinstance(count, bool) or not isinstance(count, int) or count < 0 or count > FILE_DROP_MAX:
        return _closed("file drop count refused", "FILE-DROP-COUNT")
    file_hash = header["file_hash"]
    if not isinstance(file_hash, str) or len(file_hash) != 64 or any(ch not in "0123456789abcdef" for ch in file_hash):
        return _closed("file drop hash refused", "FILE-DROP-HASH")
    frames: list[bytes] = []
    offset = nl + 1
    for _ in range(count):
        if offset + 4 > len(data):
            return _closed("file drop truncated", "FILE-DROP-TRUNCATED")
        size = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        if size > FRAME_MAX:
            return _closed("file drop oversize", "FILE-DROP-OVERSIZE")
        if offset + size + 32 > len(data):
            return _closed("file drop truncated", "FILE-DROP-TRUNCATED")
        frame = data[offset : offset + size]
        offset += size
        digest = data[offset : offset + 32]
        offset += 32
        if hashlib.sha256(frame).digest() != digest:
            return _closed("file drop hash refused", "FILE-DROP-HASH")
        frames.append(frame)
    if offset != len(data):
        return _closed("file drop trailing bytes", "FILE-DROP-TRAILING")
    if hashlib.sha256(b"".join(frames)).hexdigest() != file_hash:
        return _closed("file drop hash refused", "FILE-DROP-HASH")
    return {"ok": True, "reason": "", "code": "", "frames": frames, "decryption_complete": False}
