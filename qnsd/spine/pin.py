"""Pinned aznet contract and aziel-runtime carrier papers.

The constants are the lock. A vendored byte that changes without a
matching constant fails the drift test.

The vendored tree is the ``contract/`` directory only. Its node tests
(``node --test contract/test/*.test.mjs``) expect the aznet repository
layout, including ``aznet.names``. They are not run from this checkout.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_DIR = REPO_ROOT / "vendor" / "aznet-contract"
D2D_DIR = REPO_ROOT / "vendor" / "aziel-runtime"
CONTRACT_PIN_PATH = Path(__file__).resolve().parent / "contract_pin.json"
D2D_PIN_PATH = Path(__file__).resolve().parent / "d2d_pin.json"

# 2026-12-17: pin moved to aznet main after #19 and #20 merged.
# Earlier pin ec26b668 stays in the history of this file and in the
# published runbook paragraph. It is not the current lock.
CONTRACT_COMMIT = "36ac7213535f4a566a34dd03f24abe53376bac90"
CONTRACT_TREE = "095bacba34be77fe9c94d7ebae5decaad40953fc"
CONTRACT_CONTENT = "4ead6059f7644a84d8c307223efa504048e0ade7f0fe6b0910c3617391d53d12"

D2D_COMMIT = "52ccab1d6ccb3f87bafdb9a7b022425a2b6ba1ea"
D2D_CONTENT = "23cf63274775c19730f3fc606f2556d6aafb698123e0a055cbddbdc380cf0d99"


def content_sha256(root: Path) -> tuple[dict[str, str], str]:
    files: dict[str, str] = {}
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        if "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        rel = path.relative_to(root).as_posix()
        files[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    blob = "".join(f"{name}\0{digest}\n" for name, digest in files.items()).encode()
    return files, hashlib.sha256(blob).hexdigest()


def load_pin(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))
