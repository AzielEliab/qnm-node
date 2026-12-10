"""Ingest parser. The vendored contract parser is the byte authority.

Refusal codes match ``parseStrictJson`` in the pinned spine.mjs.
"""

from __future__ import annotations

import importlib.util
import json
from typing import Any

from qnsd.spine.pin import CONTRACT_DIR

FLAGS = {
    "use_strict_parser": True,
    "allow_controls": False,
    "allow_trailing": False,
    "ignore_depth": False,
}

_MODULE = None


def _parser():
    global _MODULE
    if _MODULE is None:
        path = CONTRACT_DIR / "strict_json.py"
        spec = importlib.util.spec_from_file_location("aznet_contract_strict_json", path)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load {path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MODULE = module
    return _MODULE


def strict_reason(code: str) -> str:
    if code == "DUPLICATE_JSON_KEY":
        return "duplicate json key"
    if code == "UNSAFE_INTEGER":
        return "unsafe integer"
    if code == "NONCANONICAL_NUMBER":
        return "non-canonical number"
    return "frame json refused"


def parse_ingested(text: str) -> tuple[Any, str, str]:
    """Return ``(value, code, reason)``. An empty code means the parse held."""
    source = str(text)
    if FLAGS["allow_controls"]:
        source = "".join(ch for ch in source if ord(ch) >= 32 or ch in "\n\r\t")
    if FLAGS["ignore_depth"] or not FLAGS["use_strict_parser"]:
        try:
            return json.loads(source), "", ""
        except json.JSONDecodeError:
            return None, "MALFORMED_JSON", "frame json refused"
    parser = _parser()
    try:
        return parser.parse_strict(source), "", ""
    except parser.StrictJsonError as exc:
        if FLAGS["allow_trailing"] and exc.code == "MALFORMED_JSON" and "trailing" in str(exc).lower():
            try:
                value, _end = json.JSONDecoder().raw_decode(source.lstrip())
                return value, "", ""
            except json.JSONDecodeError:
                pass
        code = str(exc.code or "MALFORMED_JSON")
        return None, code, strict_reason(code)
