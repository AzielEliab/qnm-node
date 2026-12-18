"""Signed, scoped Lumen ingress — AZN-VAULT-LAYER-1.0 (aznet #21), lumen #40.

Uses the published spine test vector. Its seeds are test seeds, not
production keys and not a Lumen key.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from qnm.apg import APG
from qnm.boot import QNMRefuse
from qnm.chain import Chain
from qnm.node import Node
from qnsd.boot import QNSRefuse
from qnsd.chain import Chain as QNSDChain
from qnsd.node import Node as QNSDNode
from qnsd.spine.carrier import open_carrier, registry_ids
from qnsd.spine.codec import canonical_bytes, key_from_seed, sha256_hex, sign_body
from qnsd.spine.frame import empty_chain
from qnsd.spine.lumen_ingress import fraggate_lumen_ingress, verify_lumen_ingress
from qnsd.spine.pin import CONTRACT_CONTENT, content_sha256, CONTRACT_DIR

ROOT = Path(__file__).resolve().parents[1]
VECTOR = json.loads((ROOT / "vendor" / "aznet-contract" / "plane-p-frame.vector.json").read_text())
FRAME = VECTOR["frame"]
PIN = VECTOR["public_key_a"]
OTHER_PIN = VECTOR["public_key_b"]
GATE = {"pin": PIN, "scope": "low_risk_write", "confirm": True}
GENESIS = "0" * 64


def envelope(frame: dict | None = None, **spine_extra) -> dict:
    frame = dict(frame or FRAME)
    body = {k: v for k, v in frame.items() if k != "sig"}
    canon = canonical_bytes(body).decode("utf-8")
    spine = {
        "signed": True,
        "linkage": "ed25519",
        "body": body,
        "sig": frame.get("sig"),
        "canonical_utf8": canon,
        "frame_hash": sha256_hex(canon.encode("utf-8")),
    }
    spine.update(spine_extra)
    return {
        "spec": "AZN-VAULT-LAYER-1.0",
        "status": "NOT-READY",
        "egress": "lumen_to_aznet",
        "mirage_edge": None,
        "mirage_reversal": False,
        "lumen_encryption": False,
        "spine": spine,
    }


def raw(obj: dict) -> bytes:
    return json.dumps(obj).encode("utf-8")


def resign(body: dict, seed_hex: str = VECTOR["seed_a_hex"]) -> dict:
    private, _raw, _pub, _handle = key_from_seed(bytes.fromhex(seed_hex))
    return sign_body(private, body)


# --- valid -----------------------------------------------------------------


def test_valid_envelope_accepted() -> None:
    out = verify_lumen_ingress(raw(envelope()), **GATE)
    assert out["ok"] is True
    assert out["frame_hash"] == VECTOR["canonical_sha256"]
    assert out["stored"] is False
    assert out["direction"] == "lumen-to-aznet"
    assert out["door"] == "not-reversed"
    assert out["status"] == "NOT-READY"
    assert out["live"] is False
    assert out["decryption_complete"] is False


def test_valid_bare_frame_needs_direction() -> None:
    out = verify_lumen_ingress(FRAME, direction="lumen-to-aznet", **GATE)
    assert out["ok"] is True
    missing = verify_lumen_ingress(FRAME, **GATE)
    assert missing["ok"] is False
    assert missing["code"] == "AZN-VAULT-DOOR-REVERSAL"


def test_valid_envelope_object_and_text() -> None:
    assert verify_lumen_ingress(envelope(), **GATE)["ok"] is True
    assert verify_lumen_ingress(json.dumps(envelope()), **GATE)["ok"] is True


def test_apg_admits_valid_envelope_only_with_gate() -> None:
    apg = APG(GATE)
    apg.admit(raw(envelope()))
    assert apg.lumen_result is not None and apg.lumen_result["ok"] is True
    with pytest.raises(QNMRefuse) as exc:
        APG().admit(raw(envelope()))
    assert exc.value.code == "AZN-VAULT-LUMEN-KEY-UNPINNED"


def test_node_ingress_accepts_valid_envelope(tmp_path: Path) -> None:
    node = Node(tmp_path)
    node.boot(entropy=b"e", nonce=b"n")
    node.apg.lumen_gate = GATE
    out = node.ingress(raw(envelope()))
    assert out["ok"] is True
    assert out["lumen_ingress"] is True
    assert out["live"] is False
    assert out["status"] == "NOT-READY"
    assert len(node.chain) == 0 or node.chain.verify()["ok"]


def test_qnsd_ingress_accepts_valid_envelope(tmp_path: Path) -> None:
    node = QNSDNode(tmp_path)
    node.boot(entropy=b"e", nonce=b"n")
    node.apg.lumen_gate = GATE
    out = node.ingress(raw(envelope()))
    assert out["ok"] is True
    assert out["lumen_ingress"] is True
    assert out["walk"] is False
    # the next ordinary ingress is not mistaken for a Lumen frame
    again = node.ingress(b'{"op":"note","text":"clear"}')
    assert again.get("lumen_ingress") is not True


def test_chain_appends_verified_lumen_record(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    link = chain.append("Lumen", envelope(), lumen_gate=GATE)
    assert link.kind == "lumen_ingress"
    assert link.body["frame_hash"] == VECTOR["canonical_sha256"]
    assert link.body["status"] == "NOT-READY"
    assert link.body["live"] is False
    assert Chain(tmp_path).verify()["ok"] is True
    q = QNSDChain(tmp_path / "q")
    assert q.append("lumen", envelope(), lumen_gate=GATE).kind == "lumen_ingress"


def test_chain_store_path_and_replay() -> None:
    spine_chain = empty_chain()
    first = verify_lumen_ingress(envelope(), chain=spine_chain, expected_tip=GENESIS, **GATE)
    assert first["ok"] is True and first["stored"] is True
    replay = verify_lumen_ingress(envelope(), chain=spine_chain, expected_tip=first["frame_hash"], **GATE)
    assert replay["ok"] is False
    assert replay["reason"] == "sequence replay"
    assert spine_chain["tips"]["packets"][FRAME["src_handle"]]["hash"] == first["frame_hash"]


def test_fraggate_lumen_ops_run_check() -> None:
    for op in ("lumen", "lumen_hook"):
        out = fraggate_lumen_ingress("aznet", op, envelope(), GATE)
        assert out["ok"] is True, out
        assert out["op"] == op
        wrapped = fraggate_lumen_ingress("mesh", op, {"envelope": envelope()}, GATE)
        assert wrapped["ok"] is True
        bad = fraggate_lumen_ingress("aznet", op, envelope(), None)
        assert bad["code"] == "AZN-VAULT-LUMEN-KEY-UNPINNED"


def test_fraggate_other_ops_stay_stub() -> None:
    for op in ("mesh_discover", "store_forward", "hub", "interface"):
        out = fraggate_lumen_ingress("mesh", op, envelope(), GATE)
        assert out["ok"] is False
        assert out["code"] == "FG-STUB"
        assert out["status"] == "NOT-READY"


# --- refusals --------------------------------------------------------------


def _unsigned_envelope() -> dict:
    env = envelope()
    env["spine"]["signed"] = False
    env["spine"]["linkage"] = "hash-linked, unsigned"
    env["spine"].pop("sig")
    return env


@pytest.mark.parametrize(
    "case,expected",
    [
        ("unsigned_envelope", "LUMEN-UNSIGNED"),
        ("unsigned_bare", "LUMEN-UNSIGNED"),
        ("bad_signature", "signature does not verify"),
        ("wrong_pin", "AZN-VAULT-LUMEN-KEY-MISMATCH"),
        ("no_pin", "AZN-VAULT-LUMEN-KEY-UNPINNED"),
        ("read_only", "TOOL-OUT-OF-SCOPE"),
        ("no_scope", "TOOL-OUT-OF-SCOPE"),
        ("confirm_string", "CONFIRM-REQUIRED"),
        ("confirm_one", "CONFIRM-REQUIRED"),
        ("no_confirm", "CONFIRM-REQUIRED"),
        ("cost", "COST-HELD"),
        ("reversed", "AZN-VAULT-DOOR-REVERSAL"),
        ("wrong_direction", "AZN-VAULT-DOOR-REVERSAL"),
        ("tampered_body", "signature does not verify"),
        ("tampered_canonical", "LUMEN-TAMPERED"),
        ("tampered_hash", "LUMEN-TAMPERED"),
        ("status_ready", "AZN-VAULT-STATUS"),
        ("encrypt_claim", "AZN-VAULT-LUMEN-ENCRYPT-CLAIM"),
        ("malformed", "MALFORMED_JSON"),
        ("duplicate_key", "DUPLICATE_JSON_KEY"),
        ("array", "MALFORMED_JSON"),
    ],
)
def test_refusals_are_typed(case: str, expected: str) -> None:
    gate = dict(GATE)
    target: object = envelope()
    kwargs: dict = {}
    if case == "unsigned_envelope":
        target = _unsigned_envelope()
    elif case == "unsigned_bare":
        target = {k: v for k, v in FRAME.items() if k != "sig"}
        kwargs["direction"] = "lumen-to-aznet"
    elif case == "bad_signature":
        env = envelope()
        sig = env["spine"]["sig"]
        env["spine"]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
        target = env
    elif case == "wrong_pin":
        gate["pin"] = OTHER_PIN
    elif case == "no_pin":
        gate.pop("pin")
    elif case == "read_only":
        gate["scope"] = "read_only"
    elif case == "no_scope":
        gate.pop("scope")
    elif case == "confirm_string":
        gate["confirm"] = "true"
    elif case == "confirm_one":
        gate["confirm"] = 1
    elif case == "no_confirm":
        gate.pop("confirm")
    elif case == "cost":
        gate["cost_incurring"] = True
    elif case == "reversed":
        env = envelope()
        env["mirage_reversal"] = True
        target = env
    elif case == "wrong_direction":
        env = envelope()
        env["egress"] = "aznet-to-lumen"
        target = env
    elif case == "tampered_body":
        env = envelope()
        env["spine"]["body"]["payload_hash"] = "a" * 64
        env["spine"].pop("canonical_utf8")
        env["spine"].pop("frame_hash")
        target = env
    elif case == "tampered_canonical":
        env = envelope()
        env["spine"]["canonical_utf8"] = env["spine"]["canonical_utf8"].replace('"seq":1', '"seq":2')
        target = env
    elif case == "tampered_hash":
        env = envelope()
        env["spine"]["frame_hash"] = "b" * 64
        target = env
    elif case == "status_ready":
        env = envelope()
        env["status"] = "READY"
        target = env
    elif case == "encrypt_claim":
        env = envelope()
        env["lumen_encryption"] = True
        target = env
    elif case == "malformed":
        target = b'{"egress":"lumen_to_aznet",'
    elif case == "duplicate_key":
        text = json.dumps(envelope())
        target = text[:-1] + ',"egress":"lumen_to_aznet"}'
    elif case == "array":
        target = b"[1,2]"
    if isinstance(target, dict):
        target = raw(target)
    out = verify_lumen_ingress(target, **gate, **kwargs)
    assert out["ok"] is False, (case, out)
    assert out["code"] == expected, (case, out)
    assert out["status"] == "NOT-READY"
    assert out["live"] is False
    assert out["stored"] is False


def test_pin_inside_envelope_is_not_trusted() -> None:
    env = envelope()
    env["pin"] = PIN
    out = verify_lumen_ingress(env)
    assert out["code"] == "AZN-VAULT-LUMEN-KEY-UNPINNED"


def test_scope_and_confirm_inside_envelope_are_not_trusted() -> None:
    env = envelope()
    env["scope"] = "high_risk"
    env["confirm"] = True
    out = verify_lumen_ingress(env, pin=PIN)
    assert out["code"] == "TOOL-OUT-OF-SCOPE"


def test_wrong_signer_key_refused() -> None:
    body = {k: v for k, v in FRAME.items() if k != "sig"}
    signed = resign(body, VECTOR["seed_b_hex"])
    out = verify_lumen_ingress(envelope(signed), **GATE)
    assert out["ok"] is False
    assert out["code"] in (
        "signature does not verify",
        "AZN-VAULT-LUMEN-KEY-MISMATCH",
        "handle does not match the public key",
    )
    # a frame that names key B but is pinned to A is a pin mismatch
    swapped = dict(signed)
    out2 = verify_lumen_ingress(envelope(swapped), pin=OTHER_PIN, scope="low_risk_write", confirm=True)
    assert out2["ok"] is False


def test_expected_tip_mismatch_leaves_chain() -> None:
    spine_chain = empty_chain()
    before = copy.deepcopy(spine_chain)
    out = verify_lumen_ingress(envelope(), chain=spine_chain, expected_tip="c" * 64, **GATE)
    assert out["ok"] is False
    assert spine_chain == before


# --- old refusals stay -----------------------------------------------------


def test_plain_lumen_text_is_still_poison() -> None:
    for text in (
        b'{"op":"note","text":"activate Lumen now"}',
        raw({"egress": "lumen_to_aznet", "text": "mandible"}),
    ):
        with pytest.raises(QNMRefuse) as exc:
            APG(GATE).admit(text)
        assert exc.value.code == "QNM-APG-POISON"
    # an egress label with no spine is a Lumen candidate, and it is refused
    with pytest.raises(QNMRefuse) as exc:
        APG(GATE).admit(b'{"op":"note","egress":"lumen_to_aznet"}')
    assert exc.value.code == "MALFORMED_JSON"


def test_chain_lumen_kind_without_gate_still_poison(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    with pytest.raises(QNMRefuse) as exc:
        chain.append("Lumen", envelope())
    assert exc.value.code == "QNM-APG-POISON"
    with pytest.raises(QNMRefuse):
        chain.append("Mandible", {})
    bad = envelope()
    bad["spine"]["sig"] = "A" * 86
    with pytest.raises(QNMRefuse) as exc2:
        chain.append("Lumen", bad, lumen_gate=GATE)
    assert exc2.value.code == "signature does not verify"
    assert len(chain) == 0


def test_node_ingress_without_gate_refuses_envelope(tmp_path: Path) -> None:
    node = Node(tmp_path)
    node.boot(entropy=b"e", nonce=b"n")
    with pytest.raises(QNMRefuse) as exc:
        node.ingress(raw(envelope()))
    assert exc.value.code == "AZN-VAULT-LUMEN-KEY-UNPINNED"
    q = QNSDNode(tmp_path / "q")
    q.boot(entropy=b"e", nonce=b"n")
    with pytest.raises(QNSRefuse):
        q.ingress(raw(envelope()))


# --- invariants ------------------------------------------------------------


def test_contract_pin_intact() -> None:
    pin = json.loads((ROOT / "qnsd" / "spine" / "contract_pin.json").read_text())
    _files, digest = content_sha256(CONTRACT_DIR)
    assert digest == CONTRACT_CONTENT
    assert pin["content_sha256"] == CONTRACT_CONTENT


def test_carrier_methods_and_held_rows() -> None:
    ids = registry_ids()
    assert "xm_sdars" in ids and "satellite_relay" in ids
    lan = open_carrier("d2d_lan")
    for name in ("discover", "plan_bluetooth", "plan_rf", "plan_photon"):
        assert callable(getattr(lan, name))
    for held in ("xm_sdars", "satellite_relay"):
        row = open_carrier(held)
        honesty = row.honesty()
        assert honesty.get("held") is True or honesty.get("readiness") == "HELD" or "HELD" in json.dumps(honesty)


def test_no_private_lumen_material() -> None:
    text = (ROOT / "qnsd" / "spine" / "lumen_ingress.py").read_text()
    for token in ("PRIVATE KEY", "signKeyPath", "BEGIN OPENSSH"):
        assert token not in text


# --- forward paths (AuditBot P2 on e46b3381) -------------------------------


def _tampered() -> dict:
    env = envelope()
    env["spine"]["body"]["payload_hash"] = "a" * 64
    return env


def _boot_qnsd(tmp_path: Path) -> QNSDNode:
    node = QNSDNode(tmp_path)
    node.boot(entropy=b"e", nonce=b"n")
    return node


def _boot_qnm(tmp_path: Path) -> Node:
    node = Node(tmp_path)
    node.boot(entropy=b"e", nonce=b"n")
    return node


FORWARD_REFUSALS = [
    ("unsigned", False, "LUMEN-UNSIGNED"),
    ("unsigned", True, "LUMEN-UNSIGNED"),
    ("unpinned", False, "AZN-VAULT-LUMEN-KEY-UNPINNED"),
    ("tampered", True, "LUMEN-TAMPERED"),
    ("wrong_scope", True, "TOOL-OUT-OF-SCOPE"),
]


def _case(name: str, gated: bool) -> tuple[dict, dict | None]:
    gate = dict(GATE) if gated else None
    if name == "unsigned":
        return _unsigned_envelope(), gate
    if name == "tampered":
        return _tampered(), gate
    if name == "wrong_scope":
        gate = dict(GATE, scope="read_only")
        return envelope(), gate
    return envelope(), gate


@pytest.mark.parametrize("name,gated,code", FORWARD_REFUSALS)
@pytest.mark.parametrize("as_text", [False, True])
def test_qnsd_forward_refuses_unverified_lumen(tmp_path: Path, name: str, gated: bool, code: str, as_text: bool) -> None:
    node = _boot_qnsd(tmp_path)
    env, gate = _case(name, gated)
    node.apg.lumen_gate = gate
    payload: object = json.dumps(env) if as_text else env
    with pytest.raises(QNSRefuse) as exc:
        node.forward("peer", payload)
    assert exc.value.code == code


@pytest.mark.parametrize("as_text", [False, True])
def test_qnsd_forward_valid_lumen_stops_at_check(tmp_path: Path, as_text: bool) -> None:
    node = _boot_qnsd(tmp_path)
    node.apg.lumen_gate = dict(GATE)
    payload: object = json.dumps(envelope()) if as_text else envelope()
    out = node.forward("peer", payload)
    assert out["ok"] is True
    assert out["lumen_ingress"] is True
    assert out["forwarded"] is False
    assert out["emitted"] is False
    assert out["status"] == "NOT-READY"
    assert out["live"] is False
    # ordinary dict forwards still work afterwards
    again = node.forward("peer", {"op": "note", "text": "clear"})
    assert again.get("lumen_ingress") is not True


def _post_forward(node: QNSDNode, payload: dict) -> tuple[int, dict]:
    body = json.dumps({"dest": "peer", "payload": payload}).encode("utf-8")
    return node.handle("POST", "/local/forward", body)


@pytest.mark.parametrize("name,gated,code", FORWARD_REFUSALS)
def test_http_local_forward_refuses_unverified_lumen(tmp_path: Path, name: str, gated: bool, code: str) -> None:
    node = _boot_qnsd(tmp_path)
    env, gate = _case(name, gated)
    node.apg.lumen_gate = gate
    status, out = _post_forward(node, env)
    assert status != 200, out
    assert out.get("ok") is not True
    assert out.get("emitted") is not True
    assert code in json.dumps(out)


def test_http_local_forward_valid_lumen_not_emitted(tmp_path: Path) -> None:
    node = _boot_qnsd(tmp_path)
    node.apg.lumen_gate = dict(GATE)
    status, out = _post_forward(node, envelope())
    assert status == 200
    assert out["lumen_ingress"] is True
    assert out["emitted"] is False
    assert out["forwarded"] is False
    status, out = _post_forward(node, _unsigned_envelope())
    assert status != 200


def test_http_local_forward_plain_note_still_forwards(tmp_path: Path) -> None:
    node = _boot_qnsd(tmp_path)
    status, out = _post_forward(node, {"op": "note", "text": "clear"})
    assert status == 200
    assert out.get("lumen_ingress") is not True


@pytest.mark.parametrize("name,gated,code", FORWARD_REFUSALS)
def test_qnm_forward_refuses_unverified_lumen(tmp_path: Path, name: str, gated: bool, code: str) -> None:
    node = _boot_qnm(tmp_path)
    env, gate = _case(name, gated)
    node.apg.lumen_gate = gate
    with pytest.raises(QNMRefuse) as exc:
        node.forward("peer", env)
    assert exc.value.code == code


def test_qnm_forward_valid_lumen_stops_at_check(tmp_path: Path) -> None:
    node = _boot_qnm(tmp_path)
    node.apg.lumen_gate = dict(GATE)
    out = node.forward("peer", envelope())
    assert out["lumen_ingress"] is True
    assert out["forwarded"] is False


# --- P3 polish -------------------------------------------------------------


def test_unrelated_spine_key_is_not_lumen_envelope() -> None:
    from qnsd.spine.lumen_ingress import is_lumen_envelope

    assert is_lumen_envelope({"op": "note", "spine": 1}) is False
    assert is_lumen_envelope({"op": "note", "spine": "x"}) is False
    assert is_lumen_envelope({"op": "note", "egress": "lan"}) is False
    assert is_lumen_envelope(envelope()) is True
    assert is_lumen_envelope(_unsigned_envelope()) is True
    apg = APG(GATE)
    assert apg.admit(b'{"op":"note","spine":1}') == {"op": "note", "spine": 1}


BAD_FLAGS = ["true", 1, "1", "yes", "false", 0]


@pytest.mark.parametrize("flag", BAD_FLAGS)
@pytest.mark.parametrize(
    "key,code",
    [
        ("mirage_reversal", "AZN-VAULT-DOOR-REVERSAL"),
        ("door_reversal", "AZN-VAULT-DOOR-REVERSAL"),
        ("lumen_encryption", "AZN-VAULT-LUMEN-ENCRYPT-CLAIM"),
        ("lumen_encrypted", "AZN-VAULT-LUMEN-ENCRYPT-CLAIM"),
    ],
)
def test_non_boolean_flags_refused(flag: object, key: str, code: str) -> None:
    env = envelope()
    env[key] = flag
    out = verify_lumen_ingress(env, **GATE)
    assert out["ok"] is False
    assert out["code"] == code


def test_false_flags_still_accepted() -> None:
    env = envelope()
    env["door_reversal"] = False
    env["lumen_encrypted"] = False
    assert verify_lumen_ingress(env, **GATE)["ok"] is True


# --- fabric path (AZBot P2 on d51db3ac) -------------------------------------

from qnsd.node import Node as _QNode  # noqa: E402


def _fabric_counts(node: Node) -> tuple[int, int]:
    fabric_receipts = [r for r in node.receipts() if r.get("kind") == "fabric"]
    return len(node.outbox.list()), len(fabric_receipts)


def _attached_qnsd(tmp_path: Path) -> _QNode:
    q = _QNode(tmp_path / "qnsd")
    q.boot(entropy=b"e", nonce=b"n")
    return q


RIDERS = [
    {"forward": True, "payload": {"op": "note", "text": "unsigned rider"}},
    {"photon": {"op": "note", "text": "unsigned rider"}},
    {"op": "forward"},
]


def test_fabric_valid_lumen_stops_at_check(tmp_path: Path) -> None:
    node = _boot_qnm(tmp_path)
    node.apg.lumen_gate = dict(GATE)
    before = _fabric_counts(node)
    out = node.fabric.run(node, envelope())
    assert out["ok"] is True
    assert out["lumen_ingress"] is True
    assert out["forwarded"] is False
    assert out["emitted"] is False
    assert out["status"] == "NOT-READY"
    assert out["live"] is False
    assert _fabric_counts(node) == before
    assert before[0] == 0


@pytest.mark.parametrize("rider", RIDERS)
def test_fabric_valid_lumen_with_rider_stops_at_check(tmp_path: Path, rider: dict) -> None:
    node = _boot_qnm(tmp_path)
    node.apg.lumen_gate = dict(GATE)
    q = _attached_qnsd(tmp_path)
    before = _fabric_counts(node)
    env = envelope()
    env.update(rider)
    out = node.fabric.run(node, env, qnsd=q)
    assert out["lumen_ingress"] is True
    assert out["forwarded"] is False
    assert out["emitted"] is False
    assert _fabric_counts(node) == before


def test_fabric_bytes_valid_lumen_stops_at_check(tmp_path: Path) -> None:
    node = _boot_qnm(tmp_path)
    node.apg.lumen_gate = dict(GATE)
    before = _fabric_counts(node)
    out = node.fabric.run(node, raw(envelope()))
    assert out["lumen_ingress"] is True
    assert out["emitted"] is False
    assert _fabric_counts(node) == before


FABRIC_REFUSALS = FORWARD_REFUSALS + [("unpinned_rider", False, "AZN-VAULT-LUMEN-KEY-UNPINNED")]


def _fabric_case(name: str, gated: bool) -> tuple[dict, dict | None]:
    if name == "unpinned_rider":
        env = envelope()
        env.update(RIDERS[0])
        return env, None
    return _case(name, gated)


@pytest.mark.parametrize("name,gated,code", FABRIC_REFUSALS)
@pytest.mark.parametrize("attach", [False, True])
def test_fabric_refuses_unverified_lumen(tmp_path: Path, name: str, gated: bool, code: str, attach: bool) -> None:
    node = _boot_qnm(tmp_path)
    env, gate = _fabric_case(name, gated)
    node.apg.lumen_gate = gate
    q = _attached_qnsd(tmp_path) if attach else None
    before = _fabric_counts(node)
    with pytest.raises(QNMRefuse) as exc:
        node.fabric.run(node, env, qnsd=q)
    assert exc.value.code == code
    assert _fabric_counts(node) == before


def test_http_local_fabric_valid_lumen_stops_at_check(tmp_path: Path) -> None:
    node = _boot_qnm(tmp_path)
    node.apg.lumen_gate = dict(GATE)
    before = _fabric_counts(node)
    status, out = node.handle("POST", "/local/fabric", raw(envelope()))
    assert status == 200
    assert out["lumen_ingress"] is True
    assert out["forwarded"] is False
    assert out["emitted"] is False
    assert _fabric_counts(node) == before


@pytest.mark.parametrize("name,gated,code", FABRIC_REFUSALS)
def test_http_local_fabric_refuses_unverified_lumen(tmp_path: Path, name: str, gated: bool, code: str) -> None:
    node = _boot_qnm(tmp_path)
    env, gate = _fabric_case(name, gated)
    node.apg.lumen_gate = gate
    before = _fabric_counts(node)
    status, out = node.handle("POST", "/local/fabric", raw(env))
    assert status != 200, out
    assert out.get("ok") is not True
    assert code in json.dumps(out)
    assert _fabric_counts(node) == before


def test_fabric_plain_note_still_runs(tmp_path: Path) -> None:
    node = _boot_qnm(tmp_path)
    node.apg.lumen_gate = dict(GATE)
    before = _fabric_counts(node)
    out = node.fabric.run(node, {"op": "note", "text": "desk"})
    assert out["ok"] is True
    assert out.get("lumen_ingress") is not True
    after = _fabric_counts(node)
    assert after[0] == before[0] + 1
    assert after[1] == before[1] + 1
    status, out = node.handle("POST", "/local/fabric", b'{"op":"note","text":"desk"}')
    assert status == 200
    assert out.get("lumen_ingress") is not True
    assert _fabric_counts(node)[0] == after[0] + 1
    # an unrelated spine key is an ordinary note
    out = node.fabric.run(node, {"op": "note", "spine": 1})
    assert out.get("lumen_ingress") is not True


def test_spine_without_frame_object_is_not_lumen_envelope() -> None:
    from qnsd.spine.lumen_ingress import is_lumen_envelope

    assert is_lumen_envelope({"spine": {"signed": "x"}}) is False
    assert is_lumen_envelope({"spine": {"body": {}}}) is True
    # an egress that names lumen is still checked and refused
    assert is_lumen_envelope({"egress": "lumen-ish"}) is True
    with pytest.raises(QNMRefuse):
        APG(GATE).admit(b'{"egress":"lumen-ish"}')
