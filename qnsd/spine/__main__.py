"""Operator commands for an AZN-SPINE-FRAME-1.0 LAN exchange.

Each host generates its own key in its data directory. The private
seed is not printed. Readiness on this command is UNPROVEN: a
same-host rehearsal is the only scope that is READY, and two
machines are not that rehearsal.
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
from qnsd.spine.session import Endpoint


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="spine_lan")
    parser.add_argument("--data-dir", required=True)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("show")
    listen = sub.add_parser("listen")
    listen.add_argument("--bind", required=True)
    listen.add_argument("--port", type=int, default=8896)
    listen.add_argument("--expected-tip", default=GENESIS)
    listen.add_argument("--peer-card", default="", help="public card of the only accepted sender")
    listen.add_argument("--accept-timeout", type=float, default=30.0)
    send = sub.add_parser("send")
    send.add_argument("--bind", required=True)
    send.add_argument("--address", required=True, help="host:port of the peer")
    send.add_argument("--card", required=True, help="peer public card json")
    send.add_argument("--text", required=True)
    send.add_argument("--expected-tip", default=GENESIS)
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
    looked = resolve_l0_target(args.bind if args.cmd == "listen" else args.address.split(":", 1)[0])
    if not looked["ok"]:
        print(json.dumps(looked))
        return 2
    node = Endpoint(root, open_carrier("d2d_lan", scope="two-host", host=args.bind))
    if node.carrier.readiness() == "READY":
        print(json.dumps({"ok": False, "reason": "two-host scope is not the rehearsal", "live": False}))
        return 2
    if args.cmd == "listen":
        node.carrier.host = args.bind
        node.carrier.bind(args.bind, args.port)
        print(json.dumps({"ok": True, "readiness": node.carrier.readiness(), "live": False, "decryption_complete": False, "bind": args.bind, "port": args.port, "accept_timeout": args.accept_timeout}))
        try:
            node.carrier.accept(timeout=args.accept_timeout)
        except Exception as exc:
            code = getattr(exc, "code", "CARRIER-TIMEOUT")
            print(json.dumps({"ok": False, "code": code, "reason": str(exc), "live": False, "decryption_complete": False}))
            node.carrier.close()
            return 1
        peer = ""
        if args.peer_card:
            peer = str(json.loads(Path(args.peer_card).read_text(encoding="utf-8")).get("handle") or "")
        raw = node.recv_raw()
        result = node.ingest(raw, accept_options(expected_tip=args.expected_tip), peer_handle=peer or None)
        receipt = node.seal_step("listen", result)
        print(json.dumps(receipt, sort_keys=True))
        node.carrier.close()
        return 0 if result["ok"] else 1
    host, port_text = args.address.rsplit(":", 1)
    card = json.loads(Path(args.card).read_text(encoding="utf-8"))
    node.carrier.host = args.bind
    node.carrier.connect(host, int(port_text))
    packet = emit_packet(
        node.private,
        src_handle=node.handle,
        dst_handle=str(card["handle"]),
        public_key=node.public_key,
        seq=1,
        prev_hash=args.expected_tip,
        payload=args.text.encode("utf-8"),
    )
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


if __name__ == "__main__":
    sys.exit(main())
