"""LAN-local sequence ledger. Calls classify_link. Does not change it.

Startup replays every stored record through classify_link before that
history becomes the tip. A truncated file, a record that does not
parse, or a replay refusal is renamed to ``seq.jsonl.quarantine`` and
is not loaded. While a quarantine file remains, a later start refuses
instead of trusting a new empty history.

A history that is only a shorter valid prefix still replays. This file
has no separate length witness, so dropping complete lines from the
end is not detected here.

One lock covers preview, accept, and tip. accept holds it across
classify, the append, and the tip update.
"""

from __future__ import annotations

import json
import os
import stat
import threading
from pathlib import Path
from typing import Any

from qnm.fedmesh.chain import classify_link
from qnm.fedmesh.wire import GENESIS_PREV
from qnsd.lan.contract import LanRefuse

_QUARANTINE_PREFIX = "seq.jsonl.quarantine"


class SeqLedger:
    def __init__(self, root: Path) -> None:
        self.path = Path(root) / "data" / "lan" / "seq.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path.parent, stat.S_IRWXU)
        self._lock = threading.Lock()
        self.tips: dict[str, dict[str, Any]] = {}
        self.seen: dict[tuple[str, int], str] = {}
        held = self._quarantine_held()
        if held is not None:
            raise LanRefuse(
                "QNS-LAN-QUARANTINE",
                "sequence history is quarantined and is not trusted",
                outcome="refused",
                security=True,
            )
        if self.path.is_file():
            self._load()

    def tip(self, handle: str) -> tuple[int, str]:
        with self._lock:
            row = self.tips.get(handle)
            if row is None:
                return 0, GENESIS_PREV
            return int(row["seq"]), str(row["hash"])

    def preview(self, handle: str, seq: int, prev: str, digest: str) -> None:
        with self._lock:
            self._classify(handle, seq, prev, digest)

    def accept(self, handle: str, seq: int, prev: str, digest: str) -> None:
        with self._lock:
            self._classify(handle, seq, prev, digest)
            row = {"handle": handle, "seq": int(seq), "prev": str(prev), "hash": str(digest)}
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._remember(row)

    def _classify(self, handle: str, seq: int, prev: str, digest: str) -> None:
        self._classify_against(self.tips, self.seen, handle, seq, prev, digest)

    def _classify_against(
        self,
        tips: dict[str, dict[str, Any]],
        seen: dict[tuple[str, int], str],
        handle: str,
        seq: int,
        prev: str,
        digest: str,
        *,
        load: bool = False,
    ) -> None:
        key = (handle, int(seq))
        tip = tips.get(handle)
        try:
            classify_link(
                seen=seen.get(key),
                tip_seq=None if tip is None else int(tip["seq"]),
                tip_hash=None if tip is None else str(tip["hash"]),
                seq=int(seq),
                prev=str(prev),
                digest=str(digest),
            )
        except Exception as exc:
            code = getattr(exc, "code", "FED-FORK")
            if load:
                outcome = "refused"
                security = True
            else:
                security = code != "FED-GAP"
                outcome = "temporary" if code == "FED-GAP" else "refused"
            raise LanRefuse(str(code), "sequence refused", outcome=outcome, security=security) from exc

    def _remember(self, row: dict[str, Any]) -> None:
        handle = str(row["handle"])
        seq = int(row["seq"])
        self.seen[(handle, seq)] = str(row["hash"])
        self.tips[handle] = {"seq": seq, "hash": str(row["hash"])}

    def _quarantine_held(self) -> Path | None:
        if not self.path.parent.is_dir():
            return None
        for path in sorted(self.path.parent.glob(_QUARANTINE_PREFIX + "*")):
            if path.name.endswith(".reason") or not path.is_file():
                continue
            return path
        return None

    def _quarantine_file(self, code: str, detail: str) -> None:
        if not self.path.is_file():
            return
        dest = self.path.parent / _QUARANTINE_PREFIX
        n = 0
        while dest.exists():
            n += 1
            dest = self.path.parent / f"{_QUARANTINE_PREFIX}.{n}"
        os.replace(self.path, dest)
        reason = dest.parent / (dest.name + ".reason")
        reason.write_text(f"{code}\n{detail}\n", encoding="utf-8")

    def _load(self) -> None:
        try:
            tips, seen = self._validated_history(self.path.read_bytes())
        except LanRefuse as exc:
            self._quarantine_file(exc.code, exc.detail)
            raise
        self.tips = tips
        self.seen = seen

    def _validated_history(self, raw: bytes) -> tuple[dict[str, dict[str, Any]], dict[tuple[str, int], str]]:
        if raw and not raw.endswith(b"\n"):
            raise LanRefuse(
                "QNS-LAN-QUARANTINE",
                "truncated sequence history",
                outcome="refused",
                security=True,
            )
        try:
            text = raw.decode("utf-8")
        except UnicodeError as exc:
            raise LanRefuse(
                "QNS-LAN-QUARANTINE",
                "sequence history is not valid records",
                outcome="refused",
                security=True,
            ) from exc
        rows: list[dict[str, Any]] = []
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise LanRefuse(
                    "QNS-LAN-QUARANTINE",
                    "sequence history is not valid records",
                    outcome="refused",
                    security=True,
                ) from exc
            if not isinstance(row, dict):
                raise LanRefuse(
                    "QNS-LAN-QUARANTINE",
                    "sequence history is not valid records",
                    outcome="refused",
                    security=True,
                )
            rows.append(row)
        tips: dict[str, dict[str, Any]] = {}
        seen: dict[tuple[str, int], str] = {}
        for row in rows:
            try:
                handle = str(row["handle"])
                seq = int(row["seq"])
                prev = str(row["prev"])
                digest = str(row["hash"])
            except (KeyError, TypeError, ValueError) as exc:
                raise LanRefuse(
                    "QNS-LAN-QUARANTINE",
                    "sequence record is incomplete",
                    outcome="refused",
                    security=True,
                ) from exc
            self._classify_against(tips, seen, handle, seq, prev, digest, load=True)
            seen[(handle, seq)] = digest
            tips[handle] = {"seq": seq, "hash": digest}
        return tips, seen
