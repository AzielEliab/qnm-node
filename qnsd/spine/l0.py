"""L0 connect-target order for this node.

Sidenet first. A hub hostname or an ICANN name is refused. This
function does not open a socket and does not fall back to a hub.
Cap-7 is not ICANN. ``decryption_complete`` stays false.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any

from qnsd.spine.codec import AUTHOR

FLAGS = {
    "enforce_hub": True,
    "enforce_icann": True,
}

HUB_HOSTS = frozenset({"aziel-runtime.vibelock.workers.dev"})
HUB_SUFFIXES = (".workers.dev",)
HUB_LABELS = frozenset({"hub", "azhub", "fraggate", "hub-sites-fraggate"})
ICANN_TLDS = frozenset(
    {
        "com",
        "net",
        "org",
        "edu",
        "gov",
        "io",
        "dev",
        "app",
        "cloud",
        "uk",
        "co",
        "info",
        "biz",
        "xyz",
        "ai",
        "ru",
    }
)
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _closed(reason: str, code: str = "L0-TARGET-REFUSED") -> dict[str, Any]:
    return {
        "ok": False,
        "reason": reason,
        "code": code,
        "path": "",
        "host": "",
        "used_fallback": False,
        "cap7_resolves_to_hub": False,
        "cap7_is_icann": False,
        "os_dns": False,
        "public_index": "",
        "decryption_complete": False,
        "live": False,
        "author": AUTHOR,
    }


def _open(host: str) -> dict[str, Any]:
    return {
        "ok": True,
        "reason": "",
        "code": "",
        "path": "aznet-sidenet",
        "order": 1,
        "host": host,
        "used_fallback": False,
        "answer_scope": "aznet-sidenet",
        "cap7_resolves_to_hub": False,
        "cap7_is_icann": False,
        "os_dns": False,
        "public_index": "",
        "decryption_complete": False,
        "live": False,
        "author": AUTHOR,
    }


def canonical_ip(text: str) -> str | None:
    """Collapse inet_aton aliases to a dotted address.

    ``134744072`` and ``0x8080808`` are the same address as ``8.8.8.8``.
    ``ipaddress.ip_address`` does not see those forms. This does not call
    DNS.
    """
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(text)
    except OSError:
        return None
    return str(ipaddress.IPv4Address(packed))


def _ip_sidenet(host: str) -> bool:
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return False
    if str(parsed) in ("0.0.0.0", "::"):
        return False
    if parsed.is_loopback or parsed.is_private or parsed.is_link_local:
        return True
    return False


def _is_cap7_name(host: str) -> bool:
    """``.az`` is the internal Cap-7 mesh suffix. ``.aziel`` is the public index.

    Azerbaijan holds the ICANN ccTLD ``.az``. A Cap-7 name is not that
    zone, and this function does not ask the operating system to look
    one up.
    """
    return host in ("az", "aziel") or host.endswith(".az") or host.endswith(".aziel")


def public_index_name(name: str) -> str:
    """Index-facing form. The suffix is ``.aziel``, never ``.az``."""
    for suffix in (".aziel", ".az"):
        if name.endswith(suffix):
            label = name[: -len(suffix)]
            if label and "." not in label and LABEL.match(label):
                return label + ".aziel"
            return ""
    return ""


def _is_hub(host: str) -> bool:
    if host in HUB_HOSTS or host in HUB_LABELS:
        return True
    if any(host.endswith(suffix) for suffix in HUB_SUFFIXES):
        return True
    labels = host.split(".")
    return any(label in HUB_LABELS for label in labels)


def _is_icann(host: str) -> bool:
    if "." not in host:
        return False
    tld = host.rsplit(".", 1)[-1]
    return tld in ICANN_TLDS


def _sidenet_name(host: str) -> bool:
    if _ip_sidenet(host):
        return True
    if any(ch in host for ch in " \t\r\n\u00a0"):
        return False
    if not host.isascii() or any(ord(ch) < 32 for ch in host):
        return False
    labels = host.split(".")
    if any(label.startswith("xn--") or not LABEL.match(label) for label in labels):
        return False
    if len(labels) == 1:
        return True
    return False


def resolve_l0_target(host: str, *, sidenet_available: bool = True) -> dict[str, Any]:
    """Choose a connect target. Never a hub. Never an ICANN name."""
    name = str(host or "").strip().lower()
    if not name or name in ("0.0.0.0", "::", ""):
        return _closed("l0 target refused")
    if FLAGS["enforce_hub"] and _is_hub(name):
        return _closed("hub hostname refused as an l0 target")
    if _is_cap7_name(name):
        closed = _closed("cap-7 name is not an os dns lookup", "CAP7-NO-OS-DNS")
        closed["public_index"] = public_index_name(name)
        return closed
    alias = canonical_ip(name)
    if alias is not None:
        name = alias
        if name in ("0.0.0.0",):
            return _closed("l0 target refused")
    if FLAGS["enforce_icann"] and _is_icann(name):
        return _closed("icann name refused as an l0 target")
    if not _sidenet_name(name):
        return _closed("l0 target refused")
    if not sidenet_available:
        return _closed("sidenet down; hub fallback is refused")
    return _open(name)


def resolve_l0_candidates(candidates: list[dict[str, str]], *, sidenet_available: bool) -> dict[str, Any]:
    """Walk candidates sidenet-first. A later hub is not a fallback."""
    chosen = None
    for row in candidates:
        host = str(row.get("host") or "")
        role = str(row.get("role") or "")
        if role == "hub" or (FLAGS["enforce_hub"] and _is_hub(host.lower())):
            continue
        if FLAGS["enforce_icann"] and _is_icann(host.lower()):
            continue
        looked = resolve_l0_target(host, sidenet_available=True)
        if looked["ok"] and chosen is None:
            chosen = looked
    if chosen and sidenet_available:
        return chosen
    if chosen and not sidenet_available:
        return _closed("sidenet down; hub fallback is refused")
    return _closed("l0 target refused")
