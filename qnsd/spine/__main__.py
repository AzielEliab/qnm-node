"""Operator commands for an AZN-SPINE-FRAME-1.0 LAN exchange.

Each host generates its own key in its data directory. The private
seed is not printed. Readiness on this command is UNPROVEN: a
same-host rehearsal is the only scope that can become READY, and only
after a loopback socket exists. Two machines are not that rehearsal.

``--expected-tip`` is required. There is no zero-tip default. The
accept chain is reloaded from the data directory, so a frame that was
already accepted is refused after a restart. ``listen`` requires
``--peer-card`` and accepts only that sender. ``--bind`` must be a
literal sidenet IPv4. A name, including ``.az``, is refused before a
socket call.

The bridge forward-dedup set is not reloaded. A restart forgets which
hashes that process had forwarded. The accept chain is the replay
record.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qnsd.spine.carrier import open_carrier
from qnsd.spine.codec import GENESIS, canonical_bytes
from qnsd.spine.frame import accept_options, emit_packet
from qnsd.spine.l0 import resolve_l0_target
from qnsd.spine.session import FLAGS as SESSION_FLAGS
from qnsd.spine.session import Endpoint, next_packet_seq


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="spine_lan")
    parser.add_argument("--data-dir", required=True)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("show")
    listen = sub.add_parser("listen")
    listen.add_argument("--bind", required=True)
    listen.add_argument("--port", type=int, default=8896)
    listen.add_argument("--expected-tip", default=None)
    listen.add_argument("--peer-card", default="", help="public card of the only accepted sender")
    listen.add_argument("--accept-timeout", type=float, default=30.0)
    send = sub.add_parser("send")
    send.add_argument("--bind", required=True)
    send.add_argument("--address", required=True, help="host:port of the peer")
    send.add_argument("--card", required=True, help="peer public card json")
    send.add_argument("--text", required=True)
    send.add_argument("--expected-tip", default=None)
    send.add_argument("--seq", type=int, default=None, help="packet seq; omitted means the next stored seq")
    sub.add_parser("receipts")
    args = parser.parse_args(argv)
    root = Path(args.data_dir)
    if args.cmd == "init":
        node = Endpoint(root, open_carrier("d2d_lan", scope="two-host", host="127.0.0.1"))
        print(json.dumps({**node.public_card(), "readiness": "UNPROVEN", "cross_host_proven": False}, indent=2))
        return 0
    if args.cmd == "show":
        card = json.loads((root / "keys" / "public.json").read_text(encoding="utf-8"))
        card["readiness"] = "UNPROVEN"
        card["cross_host_proven"] = False
        print(json.dumps(card, indent=2))
        return 0
    if args.cmd == "receipts":
        for name in ("receipts.jsonl", "refusals.jsonl"):
            path = root / "spine" / name
            print(json.dumps({"file": str(path), "exists": path.is_file(), "live": False}))
            if path.is_file():
                sys.stdout.write(path.read_text(encoding="utf-8"))
        return 0
    tip = _required_tip(args.expected_tip)
    if tip is None:
        print(json.dumps({"ok": False, "code": "EXPECTED-TIP-REQUIRED", "reason": "expected_tip is required", "live": False, "decryption_complete": False}))
        return 2
    if args.cmd == "listen" and SESSION_FLAGS["enforce_peer_card"] and not args.peer_card:
        print(json.dumps({"ok": False, "code": "PEER-CARD-REQUIRED", "reason": "listen refuses without a pinned sender", "live": False, "decryption_complete": False}))
        return 2
    if SESSION_FLAGS["enforce_cli_bind"]:
        bind_target = resolve_l0_target(args.bind)
        if not bind_target["ok"]:
            print(json.dumps(bind_target))
            return 2
    if args.cmd == "send" and SESSION_FLAGS["enforce_cli_address"]:
        address_host = args.address.rsplit(":", 1)[0]
        address_target = resolve_l0_target(address_host)
        if not address_target["ok"]:
            print(json.dumps(address_target))
            return 2
    try:
        node = Endpoint(root, open_carrier("d2d_lan", scope="two-host", host=args.bind))
    except Exception as exc:
        code = getattr(exc, "code", "L0-TARGET-REFUSED")
        print(json.dumps({"ok": False, "code": code, "reason": str(exc), "live": False, "decryption_complete": False}))
        return 2
    if node.carrier.readiness() == "READY":
        print(json.dumps({"ok": False, "reason": "two-host scope is not the rehearsal", "live": False}))
        return 2
    if args.cmd == "listen":
        peer = _peer_handle(args.peer_card)
        if SESSION_FLAGS["enforce_peer_card"] and not peer:
            print(json.dumps({"ok": False, "code": "PEER-CARD-REQUIRED", "reason": "peer card has no handle", "live": False, "decryption_complete": False}))
            return 2
        try:
            node.carrier.bind(args.bind, args.port)
        except Exception as exc:
            refused = _carrier_refusal(exc)
            print(json.dumps(refused))
            node.carrier.close()
            return 2
        bound = node.carrier.host
        print(json.dumps({"ok": True, "readiness": node.carrier.readiness(), "live": False, "decryption_complete": False, "bind": bound, "port": args.port, "accept_timeout": args.accept_timeout}))
        try:
            node.carrier.accept(timeout=args.accept_timeout)
        except Exception as exc:
            print(json.dumps(_carrier_refusal(exc)))
            node.carrier.close()
            return 1
        raw = node.recv_raw()
        pinned = peer if SESSION_FLAGS["enforce_listen_pin"] else ""
        result = node.ingest(raw, accept_options(expected_tip=tip), peer_handle=pinned or None)
        receipt = node.seal_step("listen", result)
        print(json.dumps(receipt, sort_keys=True))
        node.carrier.close()
        return 0 if result["ok"] else 1
    host, port_text = args.address.rsplit(":", 1)
    card = json.loads(Path(args.card).read_text(encoding="utf-8"))
    seq = next_packet_seq(node.chain, node.handle, args.seq)
    if SESSION_FLAGS["enforce_seq_floor"] and seq < 1:
        print(json.dumps({"ok": False, "code": "SEQ-REFUSED", "reason": "seq must start at 1", "live": False, "decryption_complete": False}))
        return 2
    packet = emit_packet(
        node.private,
        src_handle=node.handle,
        dst_handle=str(card["handle"]),
        public_key=node.public_key,
        seq=seq,
        prev_hash=tip,
        payload=args.text.encode("utf-8"),
    )
    stored = node.ingest(
        canonical_bytes(packet),
        accept_options(expected_tip=tip, payload=args.text.encode("utf-8")),
        inbound=False,
    )
    if not stored.get("ok"):
        if not SESSION_FLAGS["enforce_store_before_send"]:
            try:
                node.carrier.connect(host, int(port_text))
                node.send_frame(packet)
            except Exception:
                pass
        receipt = node.seal_step("send", stored)
        print(json.dumps(receipt, sort_keys=True))
        node.carrier.close()
        return 1
    try:
        node.carrier.connect(host, int(port_text))
    except Exception as exc:
        print(json.dumps(_carrier_refusal(exc)))
        node.carrier.close()
        return 2
    node.send_frame(packet)
    result = {
        "ok": True,
        "reason": "",
        "frame_hash": __import__("qnsd.spine.frame", fromlist=["frame_hash"]).frame_hash(packet),
        "readiness": node.carrier.readiness(),
        "live": False,
        "decryption_complete": False,
    }
    receipt = node.seal_step("send", result)
    print(json.dumps(receipt, sort_keys=True))
    node.carrier.close()
    return 0


def _required_tip(value: str | None) -> str | None:
    if value:
        return value
    if SESSION_FLAGS["enforce_explicit_tip"]:
        return None
    return GENESIS


def _peer_handle(path: str) -> str:
    if not SESSION_FLAGS["enforce_peer_card"] or not path:
        return ""
    card = json.loads(Path(path).read_text(encoding="utf-8"))
    return str(card.get("handle") or "")


def _carrier_refusal(exc: BaseException) -> dict[str, object]:
    code = getattr(exc, "code", "")
    if isinstance(exc, TimeoutError):
        code = code or "CARRIER-TIMEOUT"
    elif isinstance(exc, OverflowError):
        code = code or "CARRIER-OVERFLOW"
    elif isinstance(exc, TypeError):
        code = code or "CARRIER-TYPE"
    else:
        code = code or "CARRIER-OS"
    return {"ok": False, "code": code, "reason": str(exc), "live": False, "decryption_complete": False}


if __name__ == "__main__":
    sys.exit(main())
