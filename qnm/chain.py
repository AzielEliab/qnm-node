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
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from qnm.boot import AUTHOR, SPEC, QNMRefuse, _utc_now, sha256_hex

GENESIS_PREV = "0" * 64
CHAIN_NAME = "node.jsonl"


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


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
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise QNMRefuse("QNM-CHAIN-TIP", "chain record is not valid json") from exc
    return rows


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
            link = self._link_from_row(row, index=index, expected_prev=prev, tip=index == last)
            links.append(link)
            prev = link.hash
        self._links = links

    def _link_from_row(self, row: Any, *, index: int, expected_prev: str, tip: bool) -> Link:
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

    def append(self, kind: str, body: dict[str, Any] | None = None) -> Link:
        if kind in ("lattice_online", "mesh_complete", "Lumen", "Mandible"):
            raise QNMRefuse("QNM-APG-POISON", "forbidden live symbol")
        payload = dict(body or {})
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
        line = json.dumps(
            {
                "seq": link.seq,
                "kind": link.kind,
                "body": link.body,
                "prev": link.prev,
                "hash": link.hash,
                "utc": link.utc,
                "spec": link.spec,
                "author": link.author,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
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
