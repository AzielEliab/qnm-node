"""Pin drift for the aznet contract and the carrier papers."""

from __future__ import annotations

import json
import re

import qnm  # noqa: F401

from qnsd.spine.carrier import BEARERS, CATALOG, CONTRACT_CARRIER_IDS, LEGACY_BEARERS
from qnsd.spine.pin import (
    CONTRACT_COMMIT,
    CONTRACT_CONTENT,
    CONTRACT_DIR,
    CONTRACT_PIN_PATH,
    CONTRACT_TREE,
    D2D_COMMIT,
    D2D_CONTENT,
    D2D_DIR,
    D2D_PIN_PATH,
    content_sha256,
    load_pin,
)

REQUIRED_ROWS = (
    "d2d_lan",
    "d2d_wifi",
    "d2d_bluetooth",
    "d2d_rf",
    "d2d_photon",
    "d2d_nfc",
    "d2d_serial",
    "usb_file_drop",
    "sd_card",
    "am",
    "fm",
    "xm_sdars",
    "sat_rx",
    "satellite_relay",
)


def _table_tokens(text: str) -> set[str]:
    found: set[str] = set()
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        for cell in line.strip("|").split("|"):
            for token in re.findall(r"`([A-Za-z0-9_-]+)`", cell):
                found.add(token)
    return found


def test_contract_pin_matches_vendored_bytes() -> None:
    pin = load_pin(CONTRACT_PIN_PATH)
    files, digest = content_sha256(CONTRACT_DIR)
    assert pin["commit"] == CONTRACT_COMMIT
    assert pin["tree"] == CONTRACT_TREE
    assert pin["content_sha256"] == CONTRACT_CONTENT
    assert digest == CONTRACT_CONTENT
    assert files == pin["files"]
    assert (CONTRACT_DIR / "lib" / "spine.mjs").is_file()
    assert (CONTRACT_DIR / "plane-p-frame.md").is_file()
    assert (CONTRACT_DIR / "plane-p-frame.schema.json").is_file()
    assert (CONTRACT_DIR / "strict_json.py").is_file()


def test_d2d_pin_matches_vendored_bytes() -> None:
    pin = load_pin(D2D_PIN_PATH)
    files, digest = content_sha256(D2D_DIR)
    assert pin["commit"] == D2D_COMMIT
    assert pin["content_sha256"] == D2D_CONTENT
    assert digest == D2D_CONTENT
    assert files == pin["files"]


def test_logged_carrier_rows_are_registered() -> None:
    d2d = (D2D_DIR / "docs/designs/D2D-CARRIERS-1.0.md").read_text(encoding="utf-8")
    bands = (D2D_DIR / "docs/designs/QNM-RF-BANDS-1.0.md").read_text(encoding="utf-8")
    tokens = _table_tokens(d2d) | _table_tokens(bands)
    required = set(REQUIRED_ROWS)
    for token in tokens:
        if token.startswith("d2d_"):
            required.add(token)
        if token == "store_forward":
            required.add("satellite_relay")
        if token in {"am", "fm", "xm_sdars", "sat_rx", "satellite_relay"}:
            required.add(token)
    missing = sorted(required - set(CATALOG))
    assert missing == []
    assert "d2d_nfc" in CATALOG
    assert "d2d_serial" in CATALOG
    assert "sd_card" in CATALOG
    pin = json.loads(D2D_PIN_PATH.read_text(encoding="utf-8"))
    assert pin["commit"] == D2D_COMMIT
    missing_contract = sorted(set(CONTRACT_CARRIER_IDS) - set(CATALOG))
    assert missing_contract == []
    manifest = json.loads((CONTRACT_DIR / "node-manifest.example.json").read_text(encoding="utf-8"))
    assert tuple(sorted(manifest["bearers"])) == tuple(sorted(BEARERS))
    assert all(value is False for value in manifest["bearers"].values())
    assert set(LEGACY_BEARERS) < set(BEARERS)
    assert "plc" not in BEARERS
    held = CATALOG["xm_sdars"]
    relay = CATALOG["satellite_relay"]
    assert held["held"] is True and held["enabled"] is False and held["transmit"] is False
    assert relay["held"] is True and relay["enabled"] is False and relay["transmit"] is False
