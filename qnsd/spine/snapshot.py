"""Own-data snapshot for a frame object.

The snapshot reads stored values. It does not call ``toJSON``. A proxy,
a symbol key, or an extra ``toJSON`` is a refusal.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any

from qnsd.spine.codec import SAFE_INT

FLAGS = {
    "enforce_tojson": True,
    "enforce_symbol": True,
    "enforce_proxy": True,
    "max_depth": 32,
}


def _fail(reason: str) -> dict[str, Any]:
    return {"ok": False, "reason": reason}


def _is_proxy(value: Any) -> bool:
    if isinstance(value, MappingProxyType):
        return True
    return "proxy" in type(value).__name__.lower()


def _has_tojson(value: Any) -> bool:
    if isinstance(value, dict) and "toJSON" in value:
        return True
    declared = getattr(type(value), "__dict__", {})
    if "toJSON" in declared:
        return True
    own = getattr(value, "__dict__", None)
    return isinstance(own, dict) and "toJSON" in own


def snapshot_value(value: Any, depth: int = 0) -> dict[str, Any]:
    if value is None or isinstance(value, str) or isinstance(value, bool):
        return {"ok": True, "value": value}
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > SAFE_INT:
            return _fail("unsafe integer")
        return {"ok": True, "value": value}
    if isinstance(value, float):
        return _fail("non-canonical number")
    if FLAGS["enforce_proxy"] and _is_proxy(value):
        return _fail("proxy refused")
    if depth > FLAGS["max_depth"]:
        return _fail("frame json refused")
    if FLAGS["enforce_tojson"] and _has_tojson(value):
        return _fail("toJSON refused")
    if isinstance(value, list) and type(value) is list:
        copy: list[Any] = []
        for item in value:
            child = snapshot_value(item, depth + 1)
            if not child["ok"]:
                return child
            copy.append(child["value"])
        return {"ok": True, "value": copy}
    if isinstance(value, dict) and type(value) is dict:
        copy_d: dict[str, Any] = {}
        for key, stored in value.items():
            if not isinstance(key, str):
                if FLAGS["enforce_symbol"]:
                    return _fail("symbol key refused")
                key = "symbol"
            child = snapshot_value(stored, depth + 1)
            if not child["ok"]:
                return child
            copy_d[key] = child["value"]
        return {"ok": True, "value": copy_d}
    if _has_tojson(value):
        return _fail("toJSON refused")
    return _fail("proxy refused" if FLAGS["enforce_proxy"] else "frame json refused")


def snapshot_frame(frame: Any) -> dict[str, Any]:
    if FLAGS["enforce_proxy"] and _is_proxy(frame):
        return _fail("proxy refused")
    if type(frame) is not dict:
        return _fail("frame must be an object")
    snap = snapshot_value(frame, 0)
    if not snap["ok"]:
        return snap
    return {"ok": True, "frame": snap["value"]}
