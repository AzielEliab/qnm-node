"""Chain load checks the stored tip hash against a recomputation.

A replaced file that still recomputes is loaded. Chain does not keep a
tip or a count outside the chain file, so that replacement is not
detected here.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qnm.boot import QNMRefuse
from qnm.chain import Chain

ROOT = Path(__file__).resolve().parents[1]
LIMIT = "does not keep a tip or a count outside"


def test_tampered_tip_is_refused(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    chain.append("note", {"n": 1})
    chain.append("note", {"n": 2})
    held = chain.tip
    lines = chain.path.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[-1])
    row["hash"] = "ab" * 32
    lines[-1] = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    chain.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(QNMRefuse) as exc:
        Chain(tmp_path)
    assert exc.value.code == "QNM-CHAIN-TIP"
    assert "stored tip hash does not match" in exc.value.detail
    assert chain.tip == held
    with pytest.raises(QNMRefuse):
        chain._load()
    assert chain.tip == held


def test_consistent_rewrite_loads_without_an_outside_anchor(tmp_path: Path) -> None:
    original = Chain(tmp_path / "original")
    original.append("note", {"n": 1})
    original.append("note", {"n": 2})
    replacement = Chain(tmp_path / "replacement")
    replacement.append("other", {"n": 9})
    assert replacement.verify()["ok"] is True
    assert replacement.tip != original.tip
    original.path.write_bytes(replacement.path.read_bytes())
    loaded = Chain(tmp_path / "original")
    assert loaded.verify()["ok"] is True
    assert loaded.tip == replacement.tip
    assert len(loaded) == 1
    source = (ROOT / "qnm" / "chain.py").read_text(encoding="utf-8")
    no_rewrite = (ROOT / "docs" / "NO-REWRITE-1.0.md").read_text(encoding="utf-8")
    build = (ROOT / "docs" / "QNM-BUILD-1.0.md").read_text(encoding="utf-8")
    assert LIMIT in source
    assert LIMIT in no_rewrite
    assert LIMIT in build
