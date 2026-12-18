"""Append-only local chain — QNM-BUILD-1.0 §8 / NO-REWRITE-1.0.

Receipts live on disk under data/chain/. ``rewrite`` and ``mutate``
refuse. There is no rewrite key. No remote tip. This is not
lattice_online and not mesh_complete.

Load recomputes each record, requires ``seq`` to be an int equal to
its position, and requires each ``prev`` to be the previous record's
hash. The first ``prev`` is 64 zeros. Load refuses when a stored hash
does not match that recomputation. The tip is the hash of the last
record. A replaced file whose records recompute and whose tip matches
the last record is loaded. Truncation (tail deletion) is a disclosed
limit: this class does not keep a tip or a count outside the chain
file, so a shorter file that still recomputes is not detected here.

Two ``Chain`` instances on one root do not fork the file. ``append``
holds an exclusive lock and refuses when the file no longer matches
this instance (``QNM-CHAIN-WRITER``). The refused writer loads a new
``Chain`` on that root and appends from the file tip.

A file forked by an older concurrent writer still refuses to load
(``QNM-CHAIN-TIP``). Repair does not modify that file. ``fork_prefix``
returns the leading records whose prev links and hashes still recompute.
Write those bytes to a new chain file. The forked tail stays in the old file.

A record that is nested too deeply, or an integer past the conversion
limit, refuses with ``QNM-CHAIN-TIP``. Load and append do not raise
``RecursionError`` or ``ValueError`` for those records.
"""

from __future__ import annotations

import fcntl
import json
import os
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from qnm.boot import AUTHOR, SPEC, QNMRefuse, _utc_now, sha256_hex

GENESIS_PREV = "0" * 64
CHAIN_NAME = "node.jsonl"
LOCK_NAME = CHAIN_NAME + ".lock"
DETAIL_NESTED = "chain record is too deeply nested"
DETAIL_INT = "chain record integer exceeds the conversion limit"

_THREAD_LOCKS: dict[str, threading.Lock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


def _thread_lock_for(path: Path) -> threading.Lock:
    key = os.path.realpath(path)
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


def _shape_refuse(exc: BaseException) -> None:
    if isinstance(exc, RecursionError):
        raise QNMRefuse("QNM-CHAIN-TIP", DETAIL_NESTED) from exc
    raise QNMRefuse("QNM-CHAIN-TIP", DETAIL_INT) from exc


def _dumps(obj: Any) -> str:
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except RecursionError as exc:
        _shape_refuse(exc)
    except ValueError as exc:
        _shape_refuse(exc)
    raise QNMRefuse("QNM-CHAIN-TIP", DETAIL_INT)


def _loads(line: str) -> Any:
    try:
        return json.loads(line)
    except RecursionError as exc:
        _shape_refuse(exc)
    except json.JSONDecodeError as exc:
        raise QNMRefuse("QNM-CHAIN-TIP", "chain record is not valid json") from exc
    except ValueError as exc:
        _shape_refuse(exc)
    raise QNMRefuse("QNM-CHAIN-TIP", DETAIL_INT)


def _canonical(obj: dict[str, Any]) -> bytes:
    return _dumps(obj).encode("utf-8")


def _core(
    *,
    author: str,
    body: dict[str, Any],
    kind: str,
    prev: str,
    seq: int,
    spec: str,
    utc: str,
) -> dict[str, Any]:
    return {
        "author": author,
        "body": body,
        "kind": kind,
        "prev": prev,
        "seq": seq,
        "spec": spec,
        "utc": utc,
    }


def _expected_hash(core: dict[str, Any]) -> str:
    return sha256_hex(_canonical(core))


def _rows_from_file(raw: bytes) -> list[Any]:
    """Split on ``\\n`` only. ``str.splitlines`` also splits on U+2028."""
    if raw.startswith(b"\xef\xbb\xbf"):
        raise QNMRefuse("QNM-CHAIN-TIP", "chain file has a byte order mark")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise QNMRefuse("QNM-CHAIN-TIP", "chain file is not utf-8") from exc
    if text.startswith("\ufeff"):
        raise QNMRefuse("QNM-CHAIN-TIP", "chain file has a byte order mark")
    if text and not text.endswith("\n"):
        raise QNMRefuse("QNM-CHAIN-TIP", "truncated sequence record")
    parts = text.split("\n")
    if text:
        parts = parts[:-1]
    rows: list[Any] = []
    for line in parts:
        if not line.strip():
            continue
        rows.append(_loads(line))
    return rows


def _link_from_row(row: Any, *, index: int, expected_prev: str, tip: bool) -> "Link":
    if not isinstance(row, dict):
        raise QNMRefuse("QNM-CHAIN-TIP", "chain record is not an object")
    try:
        seq = row["seq"]
        kind = row["kind"]
        body = row["body"]
        prev = row["prev"]
        stored = row["hash"]
        utc = row["utc"]
    except KeyError as exc:
        raise QNMRefuse("QNM-CHAIN-TIP", "chain record is missing a field") from exc
    if not isinstance(body, dict):
        raise QNMRefuse("QNM-CHAIN-TIP", "chain body is not an object")
    if type(seq) is not int:
        raise QNMRefuse("QNM-CHAIN-TIP", "chain seq is not an int")
    if seq != index + 1:
        raise QNMRefuse("QNM-CHAIN-TIP", "chain seq does not match its position")
    if str(prev) != expected_prev:
        detail = (
            "chain prev is not genesis"
            if index == 0
            else "chain prev does not match the previous record"
        )
        raise QNMRefuse("QNM-CHAIN-TIP", detail)
    try:
        link = Link(
            seq=seq,
            kind=str(kind),
            body=dict(body),
            prev=str(prev),
            hash=str(stored),
            utc=str(utc),
            spec=str(row.get("spec", SPEC)),
            author=str(row.get("author", AUTHOR)),
        )
    except (TypeError, ValueError) as exc:
        raise QNMRefuse("QNM-CHAIN-TIP", "chain record is incomplete") from exc
    expected = _expected_hash(
        _core(
            author=link.author,
            body=link.body,
            kind=link.kind,
            prev=link.prev,
            seq=link.seq,
            spec=link.spec,
            utc=link.utc,
        )
    )
    if link.hash != expected:
        detail = (
            "stored tip hash does not match the recomputed record"
            if tip
            else "stored hash does not match the recomputed record"
        )
        raise QNMRefuse("QNM-CHAIN-TIP", detail)
    return link


def fork_prefix(raw: bytes) -> bytes:
    """Leading records that still form one chain.

    An older pair of writers could append two records with the same
    ``prev``. Load refuses that file (``QNM-CHAIN-TIP``) and does not
    modify it. Repair writes these bytes to a new chain file. Records
    after the first break stay in the old file.
    """
    if raw.startswith(b"\xef\xbb\xbf"):
        return b""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return b""
    if text.startswith("\ufeff"):
        return b""
    if text and not text.endswith("\n"):
        cut = text.rfind("\n")
        text = "" if cut < 0 else text[: cut + 1]
    if not text:
        return b""
    kept: list[str] = []
    prev = GENESIS_PREV
    index = 0
    for line in text.split("\n")[:-1]:
        if not line.strip():
            kept.append(line)
            continue
        try:
            link = _link_from_row(
                _loads(line),
                index=index,
                expected_prev=prev,
                tip=False,
            )
        except QNMRefuse:
            break
        kept.append(line)
        prev = link.hash
        index += 1
    while kept and not kept[-1].strip():
        kept.pop()
    if not kept:
        return b""
    return ("\n".join(kept) + "\n").encode("utf-8")


@dataclass(frozen=True)
class Link:
    seq: int
    kind: str
    body: dict[str, Any]
    prev: str
    hash: str
    utc: str
    spec: str = SPEC
    author: str = AUTHOR


class Chain:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.path = self.root / "data" / "chain" / CHAIN_NAME
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._links: list[Link] = []
        if self.path.is_file():
            self._load()

    def __len__(self) -> int:
        return len(self._links)

    def __iter__(self) -> Iterator[Link]:
        return iter(self._links)

    @property
    def tip(self) -> str:
        return self._links[-1].hash if self._links else GENESIS_PREV

    def _load(self) -> None:
        """Adopt the file only after the link walk and the hash check.

        A failed load does not replace records already held in memory.
        A file whose every record recomputes, including a full replacement
        of this file, is adopted. Truncation (tail deletion) is not
        detected: no tip or count is held outside the file.
        """
        rows = _rows_from_file(self.path.read_bytes())
        last = len(rows) - 1
        links: list[Link] = []
        prev = GENESIS_PREV
        for index, row in enumerate(rows):
            link = _link_from_row(row, index=index, expected_prev=prev, tip=index == last)
            links.append(link)
            prev = link.hash
        self._links = links

    def _file_tip(self) -> tuple[int, str]:
        """Record count and stored tip of the file, without adopting it."""
        if not self.path.is_file():
            return 0, GENESIS_PREV
        raw = self.path.read_bytes()
        if not raw:
            return 0, GENESIS_PREV
        rows = _rows_from_file(raw)
        if not rows:
            return 0, GENESIS_PREV
        last = rows[-1]
        if not isinstance(last, dict):
            raise QNMRefuse("QNM-CHAIN-TIP", "chain record is not an object")
        stored = last.get("hash")
        if not isinstance(stored, str):
            raise QNMRefuse("QNM-CHAIN-TIP", "chain record is missing a field")
        return len(rows), stored

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        """One writer for this chain file, across threads and processes."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        thread_lock = _thread_lock_for(self.path)
        thread_lock.acquire()
        fd: int | None = None
        try:
            fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR, 0o644)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            if fd is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
            thread_lock.release()

    @property
    def _lock_path(self) -> Path:
        return self.path.with_name(LOCK_NAME)

    def _write_line(self, encoded: bytes) -> None:
        fd = os.open(self.path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o644)
        try:
            view = memoryview(encoded)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise QNMRefuse("QNM-CHAIN-WRITER", "chain append wrote no bytes")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)

    def _lumen_record(
        self, payload: dict[str, Any], lumen_gate: dict[str, Any] | None
    ) -> tuple[str, dict[str, Any]]:
        from qnsd.spine.lumen_ingress import CHAIN_RECORD_KIND, chain_record, check_with_gate

        if not isinstance(lumen_gate, dict):
            raise QNMRefuse("QNM-APG-POISON", "forbidden live symbol")
        envelope = payload.get("envelope", payload)
        result = check_with_gate(envelope, lumen_gate)
        if not result.get("ok"):
            raise QNMRefuse(str(result.get("code") or "LUMEN-REFUSED"), str(result.get("reason") or ""))
        return CHAIN_RECORD_KIND, chain_record(result)

    def append(
        self,
        kind: str,
        body: dict[str, Any] | None = None,
        *,
        lumen_gate: dict[str, Any] | None = None,
    ) -> Link:
        if kind in ("lattice_online", "mesh_complete", "Mandible"):
            raise QNMRefuse("QNM-APG-POISON", "forbidden live symbol")
        payload = dict(body or {})
        if kind in ("Lumen", "lumen"):
            # 2026-12-17: the bare kind "Lumen" is still a forbidden live
            # symbol unless the body is a signed, scoped Lumen frame that
            # passes the vault-layer check against the caller gate in
            # ``lumen_gate``. The stored record uses kind
            # ``lumen_ingress`` and never the live symbol.
            kind, payload = self._lumen_record(payload, lumen_gate)
        with self._exclusive():
            count, file_tip = self._file_tip()
            if count != len(self._links) or file_tip != self.tip:
                raise QNMRefuse(
                    "QNM-CHAIN-WRITER",
                    "another chain writer advanced this root; append refused",
                )
            prev = self.tip
            utc = _utc_now()
            seq = len(self._links) + 1
            core = _core(
                author=AUTHOR,
                body=payload,
                kind=kind,
                prev=prev,
                seq=seq,
                spec=SPEC,
                utc=utc,
            )
            digest = _expected_hash(core)
            link = Link(
                seq=seq,
                kind=kind,
                body=payload,
                prev=prev,
                hash=digest,
                utc=utc,
            )
            line = _dumps(
                {
                    "seq": link.seq,
                    "kind": link.kind,
                    "body": link.body,
                    "prev": link.prev,
                    "hash": link.hash,
                    "utc": link.utc,
                    "spec": link.spec,
                    "author": link.author,
                }
            )
            self._write_line((line + "\n").encode("utf-8"))
            self._links.append(link)
        return link

    def verify(self) -> dict[str, Any]:
        errors: list[str] = []
        prev = GENESIS_PREV
        for i, link in enumerate(self._links):
            core = _core(
                author=link.author,
                body=link.body,
                kind=link.kind,
                prev=link.prev,
                seq=link.seq,
                spec=link.spec,
                utc=link.utc,
            )
            expected = _expected_hash(core)
            if link.hash != expected:
                errors.append(f"index {i}: hash mismatch")
            if link.prev != prev:
                errors.append(f"index {i}: broken prev")
            prev = link.hash
        return {
            "ok": not errors,
            "length": len(self._links),
            "tip": self.tip,
            "errors": errors,
        }

    def rewrite(self, *_args: object, **_kwargs: object) -> None:
        raise QNMRefuse("QNM-NO-REWRITE", "chain is append-only; no rewrite")

    def mutate(self, *_args: object, **_kwargs: object) -> None:
        raise QNMRefuse("QNM-NO-REWRITE", "chain is append-only; no mutate")

    def rewrite_key(self, *_args: object, **_kwargs: object) -> None:
        raise QNMRefuse("QNM-NO-REWRITE-KEY", "there is no rewrite key")
