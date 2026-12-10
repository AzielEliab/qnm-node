"""The same-host rehearsal script prints a hash-linked receipt per step."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import qnm  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]


def test_rehearsal_script_passes_and_links_receipts() -> None:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "spine_rehearsal.py")],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    prev = "0" * 64
    for row in rows:
        assert row["prev_hash"] == prev
        assert row["live"] is False
        assert row["decryption_complete"] is False
        assert row["sig"]
        prev = row["record_hash"]
    by_step = {row["step"]: row for row in rows}
    assert by_step["packet"]["ok"] is True
    assert by_step["ack-bound"]["ok"] is True
    assert by_step["ack-hash"]["ok"] is False
    assert by_step["ack-signer"]["ok"] is False
    assert by_step["missing-tip"]["reason"] == "expected_tip is required"
    assert by_step["stale-tip"]["reason"] == "expected_tip does not match"
    assert by_step["l0-hub"]["ok"] is False
    assert by_step["l0-icann"]["ok"] is False
    assert by_step["packet"]["readiness"] == "READY"
    assert by_step["tojson"]["reason"] == "toJSON refused"
    assert by_step["proxy"]["reason"] == "proxy refused"
