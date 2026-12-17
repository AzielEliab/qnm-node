"""AZN-FILE-DROP-1.0 header keys and the carrier bearer list."""

from __future__ import annotations

import json

import qnm  # noqa: F401

from qnsd.spine.carrier import BEARERS, LEGACY_BEARERS
from qnsd.spine.filedrop import FILE_DROP_BYTES, FILE_DROP_KEYS, read_file_drop, write_file_drop
from qnsd.spine.pin import CONTRACT_DIR


def test_file_drop_header_keys_are_exact() -> None:
    packed = write_file_drop([])
    opened = read_file_drop(packed)
    assert opened["ok"] is True
    assert opened["frames"] == []
    assert opened["decryption_complete"] is False
    line = packed.split(b"\n", 1)[0].decode("utf-8")
    header = json.loads(line)
    assert list(header) == list(FILE_DROP_KEYS) or set(header) == set(FILE_DROP_KEYS)
    assert list(json.loads(json.dumps(header, sort_keys=True, separators=(",", ":")))) == ["count", "file_hash", "v"]
    extra = dict(header)
    extra["evil"] = "extra"
    bad = json.dumps(extra, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    refused = read_file_drop(bad)
    assert refused["ok"] is False
    assert refused["code"] == "FILE-DROP-HEADER"
    assert refused["decryption_complete"] is False
    spaced = (line + " ").encode("utf-8") + b"\n"
    assert read_file_drop(spaced)["code"] == "FILE-DROP-HEADER"
    body = write_file_drop([b"frame-a", b"frame-b"])
    again = read_file_drop(body)
    assert again["ok"] is True
    assert again["frames"] == [b"frame-a", b"frame-b"]
    trailed = read_file_drop(body + b"\n")
    assert trailed["code"] == "FILE-DROP-TRAILING"


def test_file_drop_refuses_one_mib_and_trailing_bytes() -> None:
    packed = write_file_drop([b"frame-a"])
    trailed = read_file_drop(packed + b"\x00")
    assert trailed["ok"] is False
    assert trailed["code"] == "FILE-DROP-TRAILING"
    assert trailed["frames"] == []
    assert trailed["decryption_complete"] is False
    exact = packed + b"\x00" * (FILE_DROP_BYTES - len(packed))
    assert len(exact) == FILE_DROP_BYTES
    assert read_file_drop(exact)["code"] == "FILE-DROP-TRAILING"
    over = exact + b"\x00"
    assert len(over) == FILE_DROP_BYTES + 1
    refused = read_file_drop(over)
    assert refused["ok"] is False
    assert refused["code"] == "FILE-DROP-OVERSIZE"
    assert refused["frames"] == []
    assert refused["decryption_complete"] is False


def test_malformed_file_drop_headers_are_refusals() -> None:
    bad_utf8 = read_file_drop(b"\xff\n")
    assert bad_utf8["ok"] is False
    assert bad_utf8["code"] == "FILE-DROP-HEADER"
    assert bad_utf8["decryption_complete"] is False
    huge = b'{"count":' + b"1" * 4301 + b',"file_hash":"' + b"ab" * 32 + b'","v":"AZN-FILE-DROP-1.0"}\n'
    huge_result = read_file_drop(huge)
    assert huge_result["ok"] is False
    assert huge_result["code"] == "UNSAFE_INTEGER"
    assert huge_result["decryption_complete"] is False
    nested = (b'{"a":' * 100_000) + b"1" + (b"}" * 100_000) + b"\n"
    nested_result = read_file_drop(nested)
    assert nested_result["ok"] is False
    assert nested_result["code"] == "JSON_DEPTH"
    assert nested_result["decryption_complete"] is False


def test_bearer_allowlist_matches_the_manifest() -> None:
    manifest = json.loads((CONTRACT_DIR / "node-manifest.example.json").read_text(encoding="utf-8"))
    assert tuple(sorted(BEARERS)) == tuple(sorted(manifest["bearers"]))
    assert all(value is False for value in manifest["bearers"].values())
    assert "xm" in BEARERS and "satellite" in BEARERS
    assert "plc" not in BEARERS and "plc" not in LEGACY_BEARERS
    assert set(LEGACY_BEARERS) <= set(BEARERS)
    assert "usb" in BEARERS and "usb" not in LEGACY_BEARERS
