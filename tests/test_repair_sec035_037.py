"""Repair-register acceptance tests for SEC-035, SEC-036, and SEC-037.

SEC-035 distinguishes a local-file copy of the identity directory from
remote transport security, and records the file fallback as an owner
decision.

SEC-036: altered or truncated sequence history is quarantined and is
not loaded as the tip.

SEC-037: one lock serializes classify and commit, so a duplicate and a
conflicting packet cannot both append.
"""

from __future__ import annotations

import json
import shutil
import stat
import threading
from pathlib import Path

import pytest

from qnm.boot import QNMRefuse
from qnm.fedmesh.identity import UNATTENDED_NAME, load_or_create_owner, open_keystore

CUSTODY_NAME = "custody.json"
from qnm.fedmesh.wire import GENESIS_PREV
from qnsd.lan.contract import LanRefuse
from qnsd.lan.ledger import SeqLedger

ROOT = Path(__file__).resolve().parents[1]
HANDLE = "peer"


class _FakeKeyring:
    def __init__(self) -> None:
        self.items: dict[str, bytes] = {}

    def get(self, account: str) -> bytes | None:
        return self.items.get(account)

    def set(self, account: str, secret: bytes) -> None:
        self.items[account] = bytes(secret)


def _custody(directory: Path) -> dict:
    return json.loads((directory / CUSTODY_NAME).read_text(encoding="utf-8"))


def _directory_bytes(directory: Path) -> bytes:
    blob = b""
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            blob += path.read_bytes()
    return blob


def test_sec_035_keyring_copy_is_not_transport_security(tmp_path: Path, monkeypatch) -> None:
    """Local-file compromise and remote transport are different controls."""
    ring = _FakeKeyring()
    monkeypatch.setattr("qnm.fedmesh.identity.system_keyring", lambda: ring, raising=False)
    directory = tmp_path / "keyring-owner"
    ident = load_or_create_owner(directory, None)
    assert not (directory / UNATTENDED_NAME).exists()
    record = _custody(directory)
    assert ident.custody_tier == "os-keyring"
    assert ident.seal_kind == "os-keyring"
    assert record["tier"] == "os-keyring"
    assert record["fallback"] is False
    assert record["secret_beside_ciphertext"] is False
    assert record["local_file_compromise"] == "does-not-open"
    assert record["remote_transport"] == "separate-control"
    assert record["hardware_backed"] is False
    assert "needs owner decision" in record["owner_decision"]
    secret = next(iter(ring.items.values()))
    assert secret not in _directory_bytes(directory)

    copied = tmp_path / "keyring-copy"
    shutil.copytree(directory, copied)
    with pytest.raises(QNMRefuse) as missing:
        load_or_create_owner(copied, None, keyring=_FakeKeyring())
    assert missing.value.code == "FED-PASSPHRASE"
    assert not (copied / UNATTENDED_NAME).exists()
    reopened = load_or_create_owner(copied, None, keyring=ring)
    assert reopened.handle == ident.handle

    monkeypatch.setattr("qnm.fedmesh.identity.system_keyring", lambda: None, raising=False)
    file_dir = tmp_path / "file-owner"
    file_ident = load_or_create_owner(file_dir, None)
    file_record = _custody(file_dir)
    assert file_ident.custody_tier == "unattended-file"
    assert file_record["fallback"] is True
    assert file_record["fallback_reason"] == "file-permissions-only"
    assert file_record["secret_beside_ciphertext"] is True
    assert file_record["local_file_compromise"] == "opens-keystore"
    assert file_record["remote_transport"] == record["remote_transport"] == "separate-control"
    assert file_record["local_file_compromise"] != record["local_file_compromise"]
    assert "needs owner decision" in file_record["owner_decision"]
    unattended = file_dir / UNATTENDED_NAME
    assert stat.S_IMODE(unattended.stat().st_mode) == 0o600
    file_copy = tmp_path / "file-copy"
    shutil.copytree(file_dir, file_copy)
    opened = open_keystore(file_copy, (file_copy / UNATTENDED_NAME).read_bytes())
    assert opened.handle == file_ident.handle
    assert opened.custody_tier == "unattended-file"

    stored = len(ring.items)
    phrase = load_or_create_owner(tmp_path / "phrase", "correct horse battery", keyring=ring)
    phrase_record = _custody(tmp_path / "phrase")
    assert phrase.custody_tier == "passphrase"
    assert phrase_record["fallback"] is False
    assert phrase_record["local_file_compromise"] == "does-not-open"
    assert phrase_record["remote_transport"] == "separate-control"
    assert not (tmp_path / "phrase" / UNATTENDED_NAME).exists()
    assert len(ring.items) == stored
    with pytest.raises(QNMRefuse) as phrase_copy:
        load_or_create_owner(tmp_path / "phrase", None, keyring=_FakeKeyring())
    assert phrase_copy.value.code == "FED-PASSPHRASE"

    threat = (ROOT / "docs" / "THREAT-MODEL-1.0.md").read_text(encoding="utf-8").lower()
    assert "local-file compromise" in threat
    assert "remote transport" in threat
    assert "os-keyring" in threat
    assert "unattended-file" in threat
    assert "needs owner decision" in threat


def _accept_chain(root: Path, n: int = 3) -> None:
    ledger = SeqLedger(root)
    prev = GENESIS_PREV
    for seq in range(1, n + 1):
        digest = f"{seq:064x}"
        ledger.accept(HANDLE, seq, prev, digest)
        prev = digest


def _ledger_file(root: Path) -> Path:
    return root / "data" / "lan" / "seq.jsonl"


def _quarantine(root: Path) -> Path:
    return root / "data" / "lan" / "seq.jsonl.quarantine"


def test_sec_036_altered_or_truncated_history_is_not_trusted(tmp_path: Path) -> None:
    good = tmp_path / "good"
    _accept_chain(good)
    reloaded = SeqLedger(good)
    assert reloaded.tip(HANDLE) == (3, f"{3:064x}")
    assert reloaded.tip("other") == (0, GENESIS_PREV)

    altered_root = tmp_path / "altered"
    altered = _ledger_file(altered_root)
    altered.parent.mkdir(parents=True)
    lines = _ledger_file(good).read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[1])
    row["hash"] = "ab" * 32
    lines[1] = json.dumps(row, sort_keys=True, separators=(",", ":"))
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    altered.write_bytes(payload)
    with pytest.raises(LanRefuse) as fork:
        SeqLedger(altered_root)
    assert fork.value.code == "FED-FORK"
    assert _quarantine(altered_root).read_bytes() == payload
    assert not altered.exists()
    with pytest.raises(LanRefuse) as held:
        SeqLedger(altered_root)
    assert held.value.code == "QNS-LAN-QUARANTINE"
    assert not altered.exists()

    gap_root = tmp_path / "gap"
    gap = _ledger_file(gap_root)
    gap.parent.mkdir(parents=True)
    kept = lines[0] + "\n" + lines[2] + "\n"
    gap.write_text(kept, encoding="utf-8")
    with pytest.raises(LanRefuse) as gap_exc:
        SeqLedger(gap_root)
    assert gap_exc.value.code == "FED-GAP"
    assert _quarantine(gap_root).read_text(encoding="utf-8") == kept
    with pytest.raises(LanRefuse) as gap_held:
        SeqLedger(gap_root)
    assert gap_held.value.code == "QNS-LAN-QUARANTINE"

    cut_root = tmp_path / "cut"
    cut = _ledger_file(cut_root)
    cut.parent.mkdir(parents=True)
    original = _ledger_file(good).read_bytes()
    truncated = original[:-8]
    assert not truncated.endswith(b"\n")
    cut.write_bytes(truncated)
    with pytest.raises(LanRefuse) as cut_exc:
        SeqLedger(cut_root)
    assert cut_exc.value.code == "QNS-LAN-QUARANTINE"
    assert _quarantine(cut_root).read_bytes() == truncated
    with pytest.raises(LanRefuse):
        SeqLedger(cut_root)
    assert not cut.exists()


def _one_commit(tmp_path: Path, monkeypatch, digests: tuple[str, str], expect: str) -> None:
    ledger = SeqLedger(tmp_path)
    original = SeqLedger._classify
    gate = threading.Lock()
    release = threading.Event()
    held = threading.Event()
    other = threading.Event()
    holder: dict[str, int] = {}
    errors: list[str] = []

    def wrapped(self, handle, seq, prev, digest):
        original(self, handle, seq, prev, digest)
        with gate:
            if "id" not in holder:
                holder["id"] = threading.get_ident()
                am_holder = True
            else:
                am_holder = False
                other.set()
        if am_holder:
            held.set()
            assert release.wait(5)

    monkeypatch.setattr(SeqLedger, "_classify", wrapped)

    def run(digest: str) -> None:
        try:
            ledger.accept(HANDLE, 1, GENESIS_PREV, digest)
        except LanRefuse as exc:
            errors.append(exc.code)

    first = threading.Thread(target=run, args=(digests[0],))
    second = None
    first.start()
    try:
        assert held.wait(2)
        second = threading.Thread(target=run, args=(digests[1],))
        second.start()
        raced = other.wait(1.0)
        assert not ledger.path.exists()
    finally:
        release.set()
        first.join(5)
        if second is not None:
            second.join(5)
    assert raced is False
    assert not first.is_alive()
    assert second is not None and not second.is_alive()
    lines = [line for line in ledger.path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 1
    assert json.loads(lines[0])["hash"] == digests[0]
    assert errors == [expect]
    again = SeqLedger(tmp_path)
    assert again.tip(HANDLE) == (1, digests[0])


def test_sec_037_conflicting_packets_cannot_both_commit(tmp_path: Path, monkeypatch) -> None:
    _one_commit(tmp_path, monkeypatch, ("ab" * 32, "cd" * 32), "FED-FORK")


def test_sec_037_duplicate_packets_cannot_both_commit(tmp_path: Path, monkeypatch) -> None:
    same = "ef" * 32
    _one_commit(tmp_path, monkeypatch, (same, same), "FED-REPLAY")
