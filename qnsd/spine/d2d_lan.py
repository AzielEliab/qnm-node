"""UDP multicast discovery beside the LAN-TCP carrier.

The discovery group is a numeric organization-local address. A name,
including a ``.az`` name, is refused before any system resolver call.
Public and ICANN targets stay refused. A beacon is presence and a tip
hash. It does not set ``live`` and it does not set readiness to READY.

Author: Aziel Eliab
License: Apache-2.0
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any

from qnsd.spine.carrier import NOT_READY, CarrierError, require_literal_host
from qnsd.spine.codec import AUTHOR
from qnsd.spine.l0 import resolve_l0_target

# ``$`` matches before a trailing newline. ``\Z`` does not.
TIP_HASH = re.compile(r"\A[0-9a-f]{64}\Z")

DISCOVERY_GROUP = "239.192.42.1"
DISCOVERY_PORT = 47891
BEACON_MAGIC = b"AZND"
ORG_LOCAL = ipaddress.ip_network("239.192.0.0/14")


def _card(**extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "ok": False,
        "code": "",
        "reason": "",
        "live": False,
        "readiness": NOT_READY,
        "delivered": False,
        "second_device": False,
        "mock": False,
        "decryption_complete": False,
        "author": AUTHOR,
    }
    row.update(extra)
    row["live"] = False
    row["readiness"] = NOT_READY
    row["delivered"] = False
    row["second_device"] = False
    row["mock"] = False
    row["decryption_complete"] = False
    row["author"] = AUTHOR
    return row


def beacon(tip_hash: str) -> bytes:
    """Presence and a tip hash. Not a spine frame."""
    if not isinstance(tip_hash, str) or TIP_HASH.fullmatch(tip_hash) is None:
        raise CarrierError("DISCOVERY-TIP", "tip hash refused")
    return BEACON_MAGIC + bytes((1,)) + bytes.fromhex(tip_hash)


def parse_beacon(data: bytes) -> dict[str, Any]:
    """Refuse a non-byte value before ``bytes(n)`` can allocate ``n`` zeros."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return _card(code="DISCOVERY-BEACON", reason="beacon refused")
    raw = bytes(data)
    if len(raw) != 37 or not raw.startswith(BEACON_MAGIC) or raw[4] != 1:
        return _card(code="DISCOVERY-BEACON", reason="beacon refused")
    return _card(ok=True, tip_hash=raw[5:].hex(), bytes=len(raw))


def discovery_destination(host: str, port: int) -> tuple[str, int]:
    """Numeric multicast sockaddr. Names never reach ``getaddrinfo``."""
    if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
        raise CarrierError("CARRIER-OVERFLOW", "port refused")
    if port == 8891:
        raise CarrierError("CARRIER-PORT", "port 8891 is the local page")
    looked = resolve_l0_target(str(host or ""), sidenet_available=True)
    if not looked["ok"]:
        code = str(looked.get("code") or "L0-TARGET-REFUSED")
        reason = str(looked.get("reason") or "l0 target refused")
        if code in ("CAP7-NO-OS-DNS", "NUL") or "icann" in reason or "hub" in reason:
            raise CarrierError(code, reason)
    try:
        parsed = ipaddress.ip_address(str(looked["host"] or host).strip())
    except ValueError as exc:
        raise CarrierError(str(looked.get("code") or "L0-TARGET-REFUSED"), str(looked.get("reason") or "l0 target refused")) from exc
    if parsed.version != 4 or parsed not in ORG_LOCAL:
        raise CarrierError("L0-TARGET-REFUSED", "public target refused")
    literal = str(parsed)
    try:
        infos = socket.getaddrinfo(literal, port, socket.AF_INET, socket.SOCK_DGRAM, 0, socket.AI_NUMERICHOST)
    except (socket.gaierror, UnicodeError, OverflowError, TypeError) as exc:
        raise CarrierError("CAP7-NO-OS-DNS", "numeric host refused") from exc
    sockaddr = infos[0][4]
    return (str(sockaddr[0]), int(sockaddr[1]))


def announce(
    tip_hash: str,
    *,
    bind_host: str = "127.0.0.1",
    group: str = DISCOVERY_GROUP,
    port: int = DISCOVERY_PORT,
    sock: Any = None,
) -> dict[str, Any]:
    """Validate a beacon and, when ``sock`` is set, hand it to that socket.

    Absence of a socket is not a transmit. Readiness stays NOT-READY.
    """
    if not isinstance(bind_host, str) or not bind_host.strip():
        raise CarrierError("L0-TARGET-REFUSED", "bind host refused")
    bound = require_literal_host(bind_host)
    dest = discovery_destination(group, port)
    payload = beacon(tip_hash)
    handed = False
    if sock is not None:
        try:
            sock.sendto(payload, dest)
        except (OSError, AttributeError) as exc:
            raise CarrierError("CARRIER-OS", "discovery send refused") from exc
        handed = True
    return _card(ok=True, handed=handed, group=dest[0], port=dest[1], bind_host=bound, bytes=len(payload))


__all__ = [
    "BEACON_MAGIC",
    "DISCOVERY_GROUP",
    "DISCOVERY_PORT",
    "announce",
    "beacon",
    "discovery_destination",
    "parse_beacon",
]
