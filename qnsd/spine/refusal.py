"""Hash-linked refusal records.

``verify_all`` checks each stored line. The line's Ed25519 signature
is over the canonical body that was written, including ``stored``.
``prev_hash`` is the previous record hash. That is a tamper-evident
link. It is not a claim that the log cannot be copied.

The log stops at ``MAX_REFUSALS`` records and answers
``REFUSAL-LOG-FULL``. It does not drop earlier lines. The bridge
forward-dedup set is separate and stays in that process. A restart
forgets which frame hashes were forwarded. The accept chain does not.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from qnsd.spine.codec import AUTHOR, GENESIS, WIRE, canonical_bytes, sha256_hex, sign_body, verify_signature

MAX_REFUSALS = 1024

FLAGS = {
    "enforce_stored_in_hash": True,
    "enforce_refusal_sig": True,
    "enforce_record_hash": True,
}


class RefusalLog:
    def __init__(
        self,
        path: Path,
        private: Ed25519PrivateKey,
        public_key: str,
        *,
        max_records: int = MAX_REFUSALS,
    ) -> None:
        self.max_records = max_records
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.is_file():
            self.path.write_text("", encoding="utf-8")
        self.private = private
        self.public_key = public_key
        self.prev = self._last_hash()

    def _last_hash(self) -> str:
        prev = GENESIS
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            prev = str(row.get("record_hash") or prev)
        return prev

    def _count(self) -> int:
        return sum(1 for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip())

    def seal(self, *, reason: str, code: str, claimed_hash: str, claimed_signer: str) -> dict[str, Any]:
        if self._count() >= self.max_records:
            return {
                "ok": False,
                "stored": False,
                "bounded": True,
                "reason": "refusal log is full",
                "code": "REFUSAL-LOG-FULL",
                "prev_hash": self.prev,
                "decryption_complete": False,
                "live": False,
                "author": AUTHOR,
            }
        body = {
            "v": WIRE,
            "kind": "refusal",
            "reason": reason,
            "code": code,
            "claimed_hash": claimed_hash,
            "claimed_signer": claimed_signer,
            "prev_hash": self.prev,
            "public_key": self.public_key,
            "decryption_complete": False,
            "live": False,
            "author": AUTHOR,
        }
        if FLAGS["enforce_stored_in_hash"]:
            body["stored"] = True
        signed = sign_body(self.private, body)
        record_hash = sha256_hex(canonical_bytes(body))
        signed["record_hash"] = record_hash
        if not FLAGS["enforce_stored_in_hash"]:
            signed["stored"] = True
        signed["decryption_complete"] = False
        signed["live"] = False
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(signed, sort_keys=True, separators=(",", ":")) + "\n")
        self.prev = record_hash
        return signed

    def verify_all(self) -> dict[str, Any]:
        prev = GENESIS
        count = 0
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            body = {key: value for key, value in row.items() if key not in ("sig", "record_hash")}
            digest = sha256_hex(canonical_bytes(body))
            hash_ok = (not FLAGS["enforce_record_hash"]) or row.get("record_hash") == digest
            if row.get("prev_hash") != prev or not hash_ok:
                return {"ok": False, "reason": "refusal link broken", "count": count, "live": False, "decryption_complete": False}
            if FLAGS["enforce_refusal_sig"] and not verify_signature(str(row.get("public_key") or ""), body, str(row.get("sig") or "")):
                return {"ok": False, "reason": "refusal signature does not verify", "count": count, "live": False, "decryption_complete": False}
            if row.get("decryption_complete") is not False or row.get("live") is not False:
                return {"ok": False, "reason": "refusal honesty broken", "live": False, "decryption_complete": False}
            prev = digest
            count += 1
        return {
            "ok": True,
            "count": count,
            "tip": prev,
            "live": False,
            "decryption_complete": False,
            "author": AUTHOR,
        }
