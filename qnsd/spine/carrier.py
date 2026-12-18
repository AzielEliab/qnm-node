"""Carrier adapters. LAN TCP is the only implemented carrier.

Readiness ``READY`` is limited to ``d2d_lan`` inside the same-host
rehearsal scope. Every other row is ``NOT-READY``. Hardware that is
absent is ``REFUSE`` / ``QNM-RADIO-ABSENT``. Nothing here is a mock
LIVE. ``icann`` and ``cap7-egress`` stay ``AZP-BEARER-REFUSE``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from qnsd.spine.codec import AUTHOR
from qnsd.spine.l0 import resolve_l0_target

FLAGS = {
    "enforce_not_ready": True,
    "enforce_receive_only": True,
    "enforce_held": True,
    "enforce_bind_l0": True,
    "enforce_bind_target": True,
    "enforce_connect_target": True,
    "enforce_local_loopback": True,
    "enforce_peer_loopback": True,
    "enforce_rehearsal_scope": True,
    "enforce_accept_peer": True,
    "enforce_numeric_host": True,
    "enforce_socket_ready": True,
    "enforce_open_host": True,
    "enforce_absent": True,
    "enforce_clean_error": True,
}

# AZN-CARRIERS-1.0 bearer names at aznet 36ac721. The legacy nine still
# check. xm and satellite stay off.
BEARERS = (
    "lan",
    "wifi",
    "bluetooth",
    "rf",
    "photon",
    "nfc",
    "serial",
    "usb",
    "sd",
    "am",
    "fm",
    "sat_rx",
    "xm",
    "satellite",
)
LEGACY_BEARERS = (
    "lan",
    "wifi",
    "bluetooth",
    "rf",
    "photon",
    "am",
    "fm",
    "xm",
    "satellite",
)
CONTRACT_CARRIER_IDS = (
    "d2d_lan",
    "d2d_wifi",
    "d2d_bluetooth",
    "d2d_rf",
    "d2d_photon",
    "d2d_nfc",
    "d2d_serial",
    "usb_drop",
    "sd_card",
    "am",
    "fm",
    "sat_rx",
    "xm_sdars",
    "satellite_relay",
)

READY = "READY"
NOT_READY = "NOT-READY"
UNPROVEN = "UNPROVEN"
REHEARSAL_SCOPE = "same-host-rehearsal"
ABSENT = "QNM-RADIO-ABSENT"
CARRIER_NOT_READY = "CARRIER-NOT-READY"
RECEIVE_ONLY = "RECEIVE-ONLY"
CARRIER_HELD = "CARRIER-HELD"
BEARER_REFUSE = "AZP-BEARER-REFUSE"

Probe = Callable[[], bool]


class CarrierError(Exception):
    def __init__(self, code: str, detail: str = "", **extra: Any) -> None:
        super().__init__(detail or code)
        self.code = code
        self.detail = detail or code
        self.extra = extra


def negotiate_bearer(name: str) -> dict[str, Any]:
    """Refuse icann and cap7-egress. Do not paint them live."""
    token = str(name or "").strip().lower()
    if token in ("icann", "cap7-egress"):
        return {
            "ok": False,
            "code": BEARER_REFUSE,
            "bearer": token,
            "live": False,
            "public_icann": False,
            "cap7_public_egress": False,
            "fail_closed": True,
            "author": AUTHOR,
            "message": f"{token} is not an implemented bearer. Refused.",
        }
    return {
        "ok": False,
        "code": BEARER_REFUSE,
        "bearer": token,
        "live": False,
        "public_icann": False,
        "cap7_public_egress": False,
        "fail_closed": True,
        "author": AUTHOR,
        "message": "Unknown bearer is refused. Nothing is painted LIVE.",
    }


def chunk_bytes(payload: bytes, mtu: int) -> list[bytes]:
    """Split raw frame bytes the way a short-range carrier would.

    Each chunk is index, count, then bytes. The spine frame is still
    verified above the carrier, on the joined bytes.
    """
    if mtu < 16:
        raise CarrierError("CARRIER-MTU", "mtu too small to chunk")
    body = mtu - 8
    parts = [payload[index : index + body] for index in range(0, len(payload), body)] or [b""]
    count = len(parts)
    return [index.to_bytes(4, "big") + count.to_bytes(4, "big") + part for index, part in enumerate(parts)]


def join_chunks(chunks: list[bytes]) -> bytes:
    rows = []
    total = None
    for blob in chunks:
        if len(blob) < 8:
            raise CarrierError("CARRIER-FRAMING", "short chunk")
        index = int.from_bytes(blob[:4], "big")
        count = int.from_bytes(blob[4:8], "big")
        if total is None:
            total = count
        if count != total or index != len(rows):
            raise CarrierError("CARRIER-FRAMING", "chunk order refused")
        rows.append(blob[8:])
    if total != len(rows):
        raise CarrierError("CARRIER-FRAMING", "chunk count refused")
    return b"".join(rows)


SERIAL_MAX = 65536


def serial_frame(payload: bytes) -> bytes:
    """Length, then the raw frame, then SHA-256 of those bytes.

    Field order matches AZN-CARRIERS-1.0: ``length``, frame, ``frame_hash``.
    ``N`` above 65536 is oversize.
    """
    if not isinstance(payload, (bytes, bytearray)):
        raise CarrierError("CARRIER-BYTES", "carrier moves bytes only")
    raw = bytes(payload)
    if len(raw) > SERIAL_MAX:
        raise CarrierError("CARRIER-FRAMING", "serial frame oversize")
    return len(raw).to_bytes(4, "big") + raw + hashlib.sha256(raw).digest()


def serial_unframe(blob: bytes) -> bytes:
    if not isinstance(blob, (bytes, bytearray)):
        raise CarrierError("CARRIER-FRAMING", "serial frame short")
    data = bytes(blob)
    if len(data) < 36:
        raise CarrierError("CARRIER-FRAMING", "serial frame short")
    length = int.from_bytes(data[:4], "big")
    if length > SERIAL_MAX:
        raise CarrierError("CARRIER-FRAMING", "serial frame oversize")
    need = 4 + length + 32
    if len(data) != need:
        raise CarrierError("CARRIER-FRAMING", "serial frame length refused")
    payload = data[4 : 4 + length]
    digest = data[4 + length : need]
    if hashlib.sha256(payload).digest() != digest:
        raise CarrierError("CARRIER-FRAMING", "serial hash refused")
    return payload


def _dev_present(patterns: tuple[str, ...]) -> bool:
    root = Path("/dev")
    sysfs = Path("/sys")
    if not root.is_dir():
        return False
    for pattern in patterns:
        if pattern.startswith("sys:"):
            probe = sysfs / pattern[4:]
            if probe.exists():
                return True
            continue
        if any(root.glob(pattern)):
            return True
    return False


def _port_is_real(text: str) -> bool:
    token = text.strip().lower()
    return token not in ("", "0", "0x0")


def uart_device_is_real(name: str, *, dev: Path = Path("/dev"), sysfs: Path = Path("/sys")) -> bool:
    """USB-serial counts. A ttyS node with I/O port 0 is a phantom."""
    node = dev / name
    if not node.exists():
        return False
    if name.startswith(("ttyUSB", "ttyACM")):
        return True
    if not name.startswith(("ttyS", "ttyAMA")):
        return False
    for relative in ("device/port", "port", "device/iomem_base"):
        probe = sysfs / "class" / "tty" / name / relative
        if not probe.is_file():
            continue
        try:
            if _port_is_real(probe.read_text(encoding="utf-8")):
                return True
        except OSError:
            continue
    return False


def probe_serial(dev: Path = Path("/dev"), sysfs: Path = Path("/sys")) -> bool:
    if not dev.is_dir():
        return False
    for pattern in ("ttyUSB*", "ttyACM*", "ttyS*", "ttyAMA*"):
        for node in dev.glob(pattern):
            if uart_device_is_real(node.name, dev=dev, sysfs=sysfs):
                return True
    return False


def probe_sd_card() -> bool:
    return _dev_present(("mmcblk*", "sys:block/mmcblk0", "sys:class/block/mmcblk0"))


def probe_usb_drop() -> bool:
    """A removable USB disk, not the machine's boot disk."""
    block = Path("/sys/block")
    if not block.is_dir():
        return False
    for node in block.glob("sd*"):
        flag = node / "removable"
        try:
            if not flag.is_file() or flag.read_text(encoding="utf-8").strip() != "1":
                continue
            if "usb" in os.path.realpath(node / "device"):
                return True
        except OSError:
            continue
    return False


def probe_photon() -> bool:
    return _dev_present(("video*",))


def probe_sdr() -> bool:
    return _dev_present(("swradio*", "sys:class/sdr", "sys:bus/usb/drivers/dvb_usb_rtl28xxu"))


def probe_nfc() -> bool:
    from qnsd.phy import probe_nfc as phy_nfc

    card = phy_nfc()
    return bool(card.get("live"))


def probe_wifi() -> bool:
    from qnsd.phy import probe_wifi as phy_wifi

    return bool(phy_wifi().get("live"))


def probe_bluetooth() -> bool:
    from qnsd.phy import probe_bluetooth as phy_bt

    return bool(phy_bt().get("live"))


def probe_cellular() -> bool:
    from qnsd.phy import probe_cellular as phy_cell

    return bool(phy_cell().get("live"))


def _honesty(*, present: bool, held: bool = False, enabled: bool = True) -> dict[str, Any]:
    if held or not enabled:
        state = "HELD"
        code = ABSENT
        armed = False
    elif present:
        state = "ARMED"
        code = ""
        armed = True
    else:
        state = "REFUSE"
        code = ABSENT
        armed = False
    return {
        "state": state,
        "code": code,
        "armed": armed,
        "hardware_present": bool(present) and not held,
        "live": False,
        "mock": False,
        "enabled": bool(enabled) and not held,
        "author": AUTHOR,
    }


@dataclass
class Carrier:
    """Moves raw AZN-SPINE-FRAME-1.0 bytes. It does not verify them."""

    id: str
    mtu: int
    op: str
    receive_only: bool = False
    held: bool = False
    enabled: bool = True
    transmit: bool = False
    implemented: bool = False
    scope: str = ""
    host: str = ""
    modes: tuple[str, ...] = ()
    framing: str = ""
    parent: str = ""
    probe: Probe | None = None
    spend: bool = False
    sku: bool = False
    _sock: socket.socket | None = field(default=None, repr=False)
    _server: socket.socket | None = field(default=None, repr=False)
    _buf: bytearray = field(default_factory=bytearray, repr=False)
    _peer_host: str = ""

    def _loopback(self, host: str) -> bool:
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    def _row_held(self) -> bool:
        """Catalog HELD survives a runtime flip of the instance flags."""
        spec = CATALOG.get(self.id)
        if spec is not None and spec.get("held"):
            return True
        return bool(self.held)

    def readiness(self) -> str:
        if not (self.id == "d2d_lan" and self.implemented):
            return NOT_READY
        if FLAGS["enforce_rehearsal_scope"] and self.scope != REHEARSAL_SCOPE:
            return UNPROVEN
        sock = self._sock or self._server
        if sock is None:
            if FLAGS["enforce_socket_ready"]:
                return UNPROVEN
            local = self.host
        else:
            try:
                local = sock.getsockname()[0]
            except (OSError, AttributeError):
                return UNPROVEN
            if not FLAGS["enforce_local_loopback"]:
                local = "127.0.0.1"
        if not self._loopback(local):
            return UNPROVEN
        if self._sock is not None and FLAGS["enforce_peer_loopback"]:
            try:
                peer = self._sock.getpeername()[0]
            except (OSError, AttributeError):
                peer = ""
            if peer and not self._loopback(peer):
                return UNPROVEN
        return READY

    def honesty(self) -> dict[str, Any]:
        held = self._row_held()
        present = bool(self.probe()) if self.probe else False
        if self.id == "d2d_lan":
            present = True
        if held:
            present = False
        row = _honesty(present=present, held=held, enabled=False if held else self.enabled)
        row.update(
            {
                "id": self.id,
                "op": self.op,
                "mtu": self.mtu,
                "readiness": NOT_READY if held else self.readiness(),
                "receive_only": self.receive_only,
                "transmit": False if held or self.receive_only else self.transmit,
                "held": held,
                "spend": False,
                "sku": False,
                "decryption_complete": False,
                "modes": list(self.modes),
                "framing": self.framing,
                "parent": self.parent,
                "implemented": self.implemented,
            }
        )
        if held:
            row["enabled"] = False
            row["live"] = False
            row["transmit"] = False
            row["spend"] = False
            row["sku"] = False
            row["readiness"] = NOT_READY
        return row

    def send(self, payload: bytes) -> None:
        if not isinstance(payload, (bytes, bytearray)):
            raise CarrierError("CARRIER-BYTES", "carrier moves bytes only")
        if self._row_held() and FLAGS["enforce_held"]:
            raise CarrierError(
                CARRIER_HELD,
                "paid path stays HELD",
                enabled=False,
                live=False,
                transmit=False,
                spend=False,
                sku=False,
            )
        if self.receive_only and FLAGS["enforce_receive_only"]:
            raise CarrierError(RECEIVE_ONLY, "receive-only carrier refuses send")
        if self._hardware_absent():
            raise CarrierError(ABSENT, "hardware absent")
        if self.readiness() == NOT_READY and FLAGS["enforce_not_ready"]:
            raise CarrierError(CARRIER_NOT_READY, f"{self.id} is NOT-READY")
        if len(payload) > self.mtu:
            raise CarrierError("CARRIER-MTU", "frame exceeds the carrier mtu")
        if self.id == "d2d_lan":
            self._send_tcp(bytes(payload))
            return
        if self.id == "d2d_serial":
            self._buf.extend(serial_frame(bytes(payload)))
            return
        self._buf.extend(bytes(payload))

    def recv(self) -> bytes:
        if self._row_held() and FLAGS["enforce_held"]:
            raise CarrierError(CARRIER_HELD, "paid path stays HELD", enabled=False, live=False, transmit=False)
        if self._hardware_absent():
            raise CarrierError(ABSENT, "hardware absent")
        if self.readiness() == NOT_READY and FLAGS["enforce_not_ready"]:
            raise CarrierError(CARRIER_NOT_READY, f"{self.id} is NOT-READY")
        if self.id == "d2d_lan":
            return self._recv_tcp()
        if self.id == "d2d_serial":
            if not self._buf:
                raise CarrierError("CARRIER-EMPTY", "no serial frame")
            blob = bytes(self._buf)
            self._buf.clear()
            return serial_unframe(blob)
        if not self._buf:
            raise CarrierError("CARRIER-EMPTY", "no frame")
        payload = bytes(self._buf)
        self._buf.clear()
        return payload

    def _hardware_absent(self) -> bool:
        if not FLAGS["enforce_absent"] or self.id == "d2d_lan" or self.probe is None:
            return False
        try:
            return not bool(self.probe())
        except (TypeError, ValueError, OSError):
            return True

    def bind(self, host: str, port: int) -> None:
        literal = _literal_connect_host(host) if FLAGS["enforce_bind_target"] else str(host)
        number = _port(port)
        if number == 8891:
            raise CarrierError("CARRIER-PORT", "port 8891 is the local page")
        sockaddr = _sockaddr(literal, number)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(sockaddr)
            sock.listen(1)
        except TimeoutError as exc:
            sock.close()
            raise CarrierError("CARRIER-TIMEOUT", "bind timed out") from exc
        except OverflowError as exc:
            sock.close()
            raise CarrierError("CARRIER-OVERFLOW", "port refused") from exc
        except TypeError as exc:
            sock.close()
            raise CarrierError("CARRIER-TYPE", "address refused") from exc
        except OSError as exc:
            sock.close()
            raise CarrierError("CARRIER-OS", "bind refused") from exc
        self._server = sock
        try:
            self.host = str(sock.getsockname()[0])
        except OSError:
            self.host = literal

    def accept(self, timeout: float = 30.0) -> None:
        if self._server is None:
            raise CarrierError("CARRIER-BIND", "listener is not bound")
        self._server.settimeout(timeout)
        try:
            conn, addr = self._server.accept()
        except socket.timeout as exc:
            raise CarrierError("CARRIER-TIMEOUT", "accept timed out") from exc
        peer = str(addr[0])
        looked = resolve_l0_target(peer, sidenet_available=True) if FLAGS["enforce_accept_peer"] else {"ok": True}
        if not looked["ok"]:
            conn.close()
            raise CarrierError(str(looked["code"] or "L0-TARGET-REFUSED"), str(looked["reason"]))
        conn.settimeout(5)
        self._sock = conn
        self._peer_host = peer

    def connect(self, host: str, port: int, *, source_port: int = 0) -> None:
        literal = _literal_connect_host(host) if FLAGS["enforce_connect_target"] else str(host)
        number = _port(port)
        local = _local_bind(self.host, source_port)
        peer = _sockaddr(literal, number)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if local is not None:
                sock.bind(local)
            sock.settimeout(5)
            sock.connect(peer)
        except TimeoutError as exc:
            sock.close()
            raise CarrierError("CARRIER-TIMEOUT", "connect timed out") from exc
        except OverflowError as exc:
            sock.close()
            raise CarrierError("CARRIER-OVERFLOW", "port refused") from exc
        except TypeError as exc:
            sock.close()
            raise CarrierError("CARRIER-TYPE", "address refused") from exc
        except OSError as exc:
            sock.close()
            raise CarrierError("CARRIER-OS", "connect refused") from exc
        self._sock = sock
        try:
            self._peer_host = str(sock.getpeername()[0])
        except OSError:
            self._peer_host = literal

    def discover(self, tip_hash: str, *, group: str = "", sock: Any = None) -> dict[str, Any]:
        """UDP multicast beacon beside LAN-TCP. This does not change readiness."""
        if self.id != "d2d_lan":
            raise CarrierError(CARRIER_NOT_READY, f"{self.id} is NOT-READY")
        from qnsd.spine.d2d_lan import DISCOVERY_GROUP, announce

        card = announce(
            tip_hash,
            bind_host=self.host or "127.0.0.1",
            group=group or DISCOVERY_GROUP,
            sock=sock,
        )
        card["readiness"] = NOT_READY
        card["live"] = False
        card["delivered"] = False
        card["mock"] = False
        return card

    def plan_bluetooth(
        self,
        payload: bytes,
        *,
        exchanged_mtu: int | None = None,
        backend: Any = None,
        mode: str = "ble-gatt",
    ) -> dict[str, Any]:
        """Chunk for BLE or frame for RFCOMM. The row stays NOT-READY."""
        if self._row_held() and FLAGS["enforce_held"]:
            raise CarrierError(CARRIER_HELD, "paid path stays HELD", enabled=False, live=False, transmit=False)
        if self.id not in ("d2d_bluetooth", "ble"):
            raise CarrierError(CARRIER_NOT_READY, f"{self.id} is NOT-READY")
        from qnsd.spine.d2d_bluetooth import BluetoothDriver

        driver = BluetoothDriver(backend)
        if mode == "rfcomm":
            card = driver.transmit_rfcomm(payload)
        elif mode == "ble-gatt":
            card = driver.transmit_gatt(payload, exchanged_mtu=exchanged_mtu)
        else:
            raise CarrierError("CARRIER-MODE", "bluetooth mode refused")
        card["readiness"] = NOT_READY
        card["live"] = False
        card["delivered"] = False
        card["mock"] = False
        return card

    def plan_rf(
        self,
        payload: bytes,
        *,
        hz: int,
        want_tx: bool = True,
        backend: Any = None,
        mode: str = "sdr",
        region: str = "ism",
        duty: int | None = None,
        power_dbm: int | None = None,
    ) -> dict[str, Any]:
        """Band policy for this row. HELD rows stay refused. Readiness stays NOT-READY."""
        from qnsd.spine.d2d_rf import RF_MODES, RF_REGIONS, RfDriver

        if not isinstance(want_tx, bool):
            raise CarrierError("RF-PARAM", "direction refused")
        if not isinstance(mode, str) or mode not in RF_MODES:
            raise CarrierError("CARRIER-MODE", "rf mode refused")
        if not isinstance(region, str) or region not in RF_REGIONS:
            raise CarrierError("CARRIER-MODE", "rf region refused")
        if duty is not None and (isinstance(duty, bool) or not isinstance(duty, int) or duty < 1 or duty > 100):
            raise CarrierError("RF-PARAM", "duty refused")
        if power_dbm is not None and (
            isinstance(power_dbm, bool) or not isinstance(power_dbm, int) or power_dbm < 0 or power_dbm > 30
        ):
            raise CarrierError("RF-PARAM", "power refused")
        driver = RfDriver(backend)
        if want_tx:
            card = driver.send(self.id, hz, payload)
        else:
            card = driver.receive(self.id, hz)
        card["readiness"] = NOT_READY
        card["live"] = False
        card["delivered"] = False
        card["mock"] = False
        return card

    def plan_photon(
        self,
        payload: bytes,
        *,
        mode: str = "ook",
        led: Any = None,
        camera: Any = None,
        symbol_rate: int | None = None,
        duty: int | None = None,
        brightness: int | None = None,
        chunk_size: int | None = None,
    ) -> dict[str, Any]:
        """OOK or an animated symbol sequence. The row stays NOT-READY."""
        if self._row_held() and FLAGS["enforce_held"]:
            raise CarrierError(CARRIER_HELD, "paid path stays HELD", enabled=False, live=False, transmit=False)
        if self.id not in ("d2d_photon", "qr"):
            raise CarrierError(CARRIER_NOT_READY, f"{self.id} is NOT-READY")
        from qnsd.spine.d2d_photon import MIN_CHUNK, PHOTON_MODES, SYMBOL_RATE_MAX, PhotonDriver, _require_int
        from qnsd.spine.handoff import QR_SYMBOL_MAX

        if not isinstance(mode, str) or mode not in PHOTON_MODES:
            raise CarrierError("CARRIER-MODE", "photon mode refused")
        _require_int(symbol_rate, low=1, high=SYMBOL_RATE_MAX, reason="symbol rate refused")
        _require_int(duty, low=1, high=100, reason="duty refused")
        _require_int(brightness, low=0, high=255, reason="brightness refused")
        _require_int(chunk_size, low=MIN_CHUNK, high=QR_SYMBOL_MAX, reason="chunk size refused")
        driver = PhotonDriver(led=led, camera=camera)
        if mode == "qr":
            card = driver.transmit_qr(payload)
        elif mode == "ook":
            card = driver.transmit_ook(payload)
        else:
            raise CarrierError("CARRIER-MODE", "photon mode refused")
        card["readiness"] = NOT_READY
        card["live"] = False
        card["delivered"] = False
        card["mock"] = False
        return card

    def close(self) -> None:
        for sock in (self._sock, self._server):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        self._sock = None
        self._server = None

    def _send_tcp(self, payload: bytes) -> None:
        if self._sock is None:
            raise CarrierError("CARRIER-DOWN", "lan tcp is not connected")
        self._sock.sendall(len(payload).to_bytes(4, "big") + payload)

    def _recv_tcp(self) -> bytes:
        if self._sock is None:
            raise CarrierError("CARRIER-DOWN", "lan tcp is not connected")
        header = self._read_exact(4)
        length = int.from_bytes(header, "big")
        if length < 1 or length > self.mtu:
            raise CarrierError("CARRIER-MTU", "frame length refused")
        return self._read_exact(length)

    def _read_exact(self, count: int) -> bytes:
        assert self._sock is not None
        buf = bytearray()
        while len(buf) < count:
            chunk = self._sock.recv(count - len(buf))
            if not chunk:
                raise CarrierError("CARRIER-DOWN", "connection closed")
            buf.extend(chunk)
        return bytes(buf)


def _port(port: int) -> int:
    if not FLAGS["enforce_clean_error"]:
        return int(port)
    try:
        number = int(port)
    except (TypeError, ValueError) as exc:
        raise CarrierError("CARRIER-TYPE", "port refused") from exc
    if isinstance(port, bool) or number < 0 or number > 65535:
        raise CarrierError("CARRIER-OVERFLOW", "port refused")
    return number


def _literal_connect_host(host: str) -> str:
    """Return a literal IPv4 address. A name never reaches the OS resolver."""
    target = resolve_l0_target(host, sidenet_available=True)
    if not target["ok"]:
        raise CarrierError(str(target["code"] or "L0-TARGET-REFUSED"), str(target["reason"]))
    literal = str(target["host"])
    try:
        parsed = ipaddress.ip_address(literal)
    except ValueError as exc:
        raise CarrierError("CAP7-NO-OS-DNS", "name is not a literal address") from exc
    if parsed.version != 4:
        raise CarrierError("AF-INET-LITERAL", "af_inet accepts an ipv4 literal only")
    return str(parsed)


def _sockaddr(host: str, port: int) -> tuple[str, int]:
    """Numeric IPv4 sockaddr. ``AI_NUMERICHOST`` does not look up a name."""
    if not FLAGS["enforce_numeric_host"]:
        return (host, port)
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST)
    except (socket.gaierror, UnicodeError, OverflowError, TypeError) as exc:
        raise CarrierError("CAP7-NO-OS-DNS", "numeric host refused") from exc
    sockaddr = infos[0][4]
    return (str(sockaddr[0]), int(sockaddr[1]))


def _local_bind(host: str, source_port: int) -> tuple[str, int] | None:
    if not host:
        return None
    if not FLAGS["enforce_bind_l0"]:
        return (host, source_port)
    return _sockaddr(_literal_connect_host(host), _port(source_port))


def require_literal_host(host: str) -> str:
    """Validate a configured bind address before it is stored on a carrier."""
    if not host:
        return ""
    return _literal_connect_host(host)


def _row(**kwargs: Any) -> dict[str, Any]:
    base = {
        "receive_only": False,
        "held": False,
        "enabled": True,
        "transmit": False,
        "implemented": False,
        "modes": (),
        "framing": "",
        "parent": "",
        "probe": None,
        "spend": False,
        "sku": False,
        "mtu": 1024,
    }
    base.update(kwargs)
    return base


CATALOG: dict[str, dict[str, Any]] = {
    row["id"]: row
    for row in (
        _row(
            id="d2d_lan",
            op="d2d_lan",
            mtu=65536,
            transmit=True,
            implemented=True,
            modes=("lan-tcp", "udp-multicast"),
            framing="length-prefix",
        ),
        _row(id="d2d_wifi", op="d2d_wifi", transmit=True, modes=("infrastructure", "wifi-direct"), probe=probe_wifi),
        _row(id="wifi-direct", op="d2d_wifi", transmit=True, parent="d2d_wifi", modes=("wifi-direct",), probe=probe_wifi),
        _row(id="d2d_bluetooth", op="d2d_bluetooth", transmit=True, modes=("ble-gatt", "rfcomm"), probe=probe_bluetooth),
        _row(id="ble", op="d2d_bluetooth", transmit=True, parent="d2d_bluetooth", modes=("ble-gatt", "rfcomm"), probe=probe_bluetooth),
        _row(
            id="d2d_rf",
            op="d2d_rf",
            transmit=True,
            modes=("cellular", "modemmanager", "sdr", "lora"),
            probe=probe_cellular,
        ),
        _row(
            id="d2d_photon",
            op="d2d_photon",
            mtu=256,
            transmit=True,
            modes=("flash", "ook", "qr"),
            framing="chunked",
            probe=probe_photon,
        ),
        _row(id="qr", op="d2d_photon", mtu=256, transmit=True, parent="d2d_photon", modes=("qr",), framing="chunked", probe=probe_photon),
        _row(id="d2d_nfc", op="d2d_nfc", mtu=180, transmit=True, modes=("tap",), framing="chunked", probe=probe_nfc),
        _row(
            id="d2d_serial",
            op="d2d_serial",
            mtu=1024,
            transmit=True,
            modes=("uart", "rs-232", "usb-serial"),
            framing="length-hash",
            probe=probe_serial,
        ),
        _row(id="usb_file_drop", op="usb_file_drop", mtu=65536, transmit=True, modes=("file-drop",), framing="file-drop", probe=probe_usb_drop),
        _row(id="usb_drop", op="usb_drop", mtu=65536, transmit=True, parent="usb_file_drop", modes=("file-drop",), framing="file-drop", probe=probe_usb_drop),
        _row(id="sd_card", op="sd_card", mtu=65536, transmit=True, parent="usb_file_drop", modes=("file-drop",), framing="file-drop", probe=probe_sd_card),
        _row(id="am", op="am", receive_only=True, transmit=False, parent="d2d_rf", probe=probe_sdr),
        _row(id="fm", op="fm", receive_only=True, transmit=False, parent="d2d_rf", probe=probe_sdr),
        _row(
            id="xm_sdars",
            op="xm_sdars",
            receive_only=True,
            held=True,
            enabled=False,
            transmit=False,
            parent="d2d_rf",
            probe=None,
        ),
        _row(id="sat_rx", op="sat_rx", receive_only=True, transmit=False, parent="d2d_rf", probe=probe_sdr),
        _row(
            id="satellite_relay",
            op="satellite_relay",
            held=True,
            enabled=False,
            transmit=False,
            receive_only=False,
            probe=None,
        ),
    )
}

LOGGED_OPS = (
    "d2d_lan",
    "d2d_wifi",
    "d2d_bluetooth",
    "d2d_rf",
    "d2d_photon",
    "d2d_nfc",
    "d2d_serial",
    "usb_file_drop",
    "usb_drop",
    "sd_card",
    "am",
    "fm",
    "xm_sdars",
    "sat_rx",
    "satellite_relay",
)


def registry_ids() -> tuple[str, ...]:
    return tuple(CATALOG)


def open_carrier(carrier_id: str, *, scope: str = "", host: str = "127.0.0.1", probe: Probe | None = None) -> Carrier:
    if carrier_id not in CATALOG:
        raise CarrierError(CARRIER_NOT_READY, f"{carrier_id} is not a logged carrier")
    spec = dict(CATALOG[carrier_id])
    row_probe = spec.pop("probe")
    if probe is not None:
        row_probe = probe
    spec.pop("id")
    if FLAGS["enforce_open_host"]:
        host = require_literal_host(host)
    return Carrier(id=carrier_id, scope=scope, host=host, probe=row_probe, **spec)


def file_drop_ids() -> tuple[str, ...]:
    return tuple(carrier_id for carrier_id, row in CATALOG.items() if row["framing"] == "file-drop")
