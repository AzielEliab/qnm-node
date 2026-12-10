"""Per-node and per-tenant keystore.

Ed25519 signs. A separate X25519 key encrypts. The encryption public
key is signed by the Ed25519 key (box binding) so a relay cannot swap it.

Private seeds are sealed with scrypt + AES-256-GCM.

* Tenant seals use that tenant's passphrase. The passphrase is not
  stored. The Admin role has no decrypt API.
* The host owner, when started with a passphrase, is sealed the same
  way. The passphrase is not stored.
* With no passphrase, the unattended secret is stored in the OS keyring
  when a real backend is available (optional ``keyring`` extra). The
  identity directory then holds ciphertext and a keyring account id,
  not the secret.
* When that keyring is not available, the fallback is a random file
  ``unattended.seal`` (mode 0600) beside the ciphertext. ``custody.json``
  records that tier. A copy of the directory includes the secret. That
  is file-permission protection, not a passphrase and not remote
  transport security. Refusing this fallback, migrating an existing
  file, and hardware-backed keys need an owner decision. This process
  does not guess them, and it does not move an existing
  ``unattended.seal`` on its own.

Argon2id is not used: it is not in the Python standard library or in
the ``cryptography`` package this process already depends on. scrypt
is the KDF that actually runs.

Author: Aziel Eliab only.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from qnm.boot import QNMRefuse
from qnm.fedmesh.wire import (
    b64d,
    b64e,
    box_binding,
    handle_from_pubkey,
    key_id_from_pubkey,
    sign_box_binding,
)

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SEAL_NAME = "private.seal"
PUBLIC_NAME = "public.json"
UNATTENDED_NAME = "unattended.seal"
CUSTODY_NAME = "custody.json"
SEAL_PASSPHRASE = "scrypt-passphrase"
SEAL_KEYRING = "os-keyring"
SEAL_FILE = "unattended-file"
KEYRING_SERVICE = "qnm-node.unattended"
_KEYRING_AUTO = object()

_CUSTODY_TIERS = {
    SEAL_PASSPHRASE: "passphrase",
    SEAL_KEYRING: "os-keyring",
    SEAL_FILE: "unattended-file",
}
_OWNER_DECISION = (
    "needs owner decision: require an OS keyring or a passphrase "
    "instead of the file fallback; whether to migrate an existing "
    "unattended.seal; hardware-backed keys"
)


def custody_tier_for(seal_kind: str) -> str:
    """At-rest tier. Remote transport is not a tier."""
    return _CUSTODY_TIERS.get(str(seal_kind or ""), "unknown")


def custody_document(seal_kind: str, *, fallback: bool) -> dict[str, Any]:
    """Local record of where the unattended secret lives.

    ``local_file_compromise`` is about a copy of this directory.
    ``remote_transport`` stays ``separate-control``: TLS and the body
    cipher do not change this record.
    """
    tier = custody_tier_for(seal_kind)
    if tier == "unattended-file":
        local = "opens-keystore"
        beside = True
    elif tier in {"passphrase", "os-keyring"}:
        local = "does-not-open"
        beside = False
    else:
        local = "unknown"
        beside = False
    return {
        "v": 1,
        "tier": tier,
        "seal": seal_kind,
        "fallback": bool(fallback),
        "fallback_reason": "file-permissions-only" if fallback else "",
        "secret_beside_ciphertext": beside,
        "local_file_compromise": local,
        "remote_transport": "separate-control",
        "hardware_backed": False,
        "owner_decision": _OWNER_DECISION,
    }


def _chmod_private(path: Path) -> None:
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, stat.S_IRWXU)
    path.write_text(text, encoding="utf-8")
    _chmod_private(path)


def _write_custody(directory: Path, seal_kind: str, *, fallback: bool) -> None:
    body = custody_document(seal_kind, fallback=fallback)
    _write_private(directory / CUSTODY_NAME, json.dumps(body, sort_keys=True, indent=2) + "\n")


def _write_unattended_file(directory: Path, password: bytes) -> None:
    _write_private(directory / UNATTENDED_NAME, "")
    (directory / UNATTENDED_NAME).write_bytes(password)
    _chmod_private(directory / UNATTENDED_NAME)


def _scrypt(password: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(password, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)


def _seal_bytes(password: bytes, plaintext: bytes) -> dict[str, Any]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _scrypt(password, salt)
    ct = AESGCM(key).encrypt(nonce, plaintext, b"fedmesh-seal")
    return {"salt": b64e(salt), "nonce": b64e(nonce), "ct": b64e(ct)}


def _open_bytes(password: bytes, sealed: dict[str, Any]) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        key = _scrypt(password, b64d(str(sealed["salt"])))
        return AESGCM(key).decrypt(b64d(str(sealed["nonce"])), b64d(str(sealed["ct"])), b"fedmesh-seal")
    except QNMRefuse:
        raise
    except Exception as exc:  # noqa: BLE001
        raise QNMRefuse("FED-PASSPHRASE", "keystore did not open") from exc


class Identity:
    """Unlocked signing identity. ``repr`` has the handle only."""

    def __init__(
        self,
        *,
        handle: str,
        key_id: str,
        sign_private: Any,
        box_private: Any,
        card: dict[str, Any],
        seal_kind: str,
    ) -> None:
        self.handle = handle
        self.key_id = key_id
        self._sign = sign_private
        self._box = box_private
        self.card = card
        self.seal_kind = seal_kind

    def __repr__(self) -> str:
        return f"Identity(handle={self.handle})"

    @property
    def custody_tier(self) -> str:
        return custody_tier_for(self.seal_kind)

    @property
    def sign_private(self) -> Any:
        return self._sign

    @property
    def box_private(self) -> Any:
        return self._box


def _generate_seeds() -> tuple[bytes, bytes]:
    return os.urandom(32), os.urandom(32)


def _identity_from_seeds(sign_seed: bytes, box_seed: bytes, *, seal_kind: str) -> Identity:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    sign_private = Ed25519PrivateKey.from_private_bytes(sign_seed)
    box_private = X25519PrivateKey.from_private_bytes(box_seed)
    sign_raw = sign_private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    box_raw = box_private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    handle = handle_from_pubkey(sign_raw)
    key_id = key_id_from_pubkey(sign_raw)
    sign_pub = b64e(sign_raw)
    box_pub = b64e(box_raw)
    card = box_binding(handle, key_id, sign_pub, box_pub)
    card["box_sig"] = sign_box_binding(sign_private, handle, key_id, sign_pub, box_pub)
    card["seal"] = seal_kind
    return Identity(
        handle=handle,
        key_id=key_id,
        sign_private=sign_private,
        box_private=box_private,
        card=card,
        seal_kind=seal_kind,
    )


def create_keystore(
    directory: Path,
    password: bytes,
    *,
    seal_kind: str,
    keyring_account: str | None = None,
) -> Identity:
    """Create a new keystore. ``password`` is not written."""
    directory = Path(directory)
    if (directory / SEAL_NAME).is_file():
        raise QNMRefuse("FED-TENANT", "keystore already exists")
    sign_seed, box_seed = _generate_seeds()
    ident = _identity_from_seeds(sign_seed, box_seed, seal_kind=seal_kind)
    plaintext = canonical_seeds(sign_seed, box_seed)
    sealed = _seal_bytes(password, plaintext)
    sealed["kdf"] = "scrypt"
    sealed["n"] = SCRYPT_N
    sealed["r"] = SCRYPT_R
    sealed["p"] = SCRYPT_P
    sealed["seal"] = seal_kind
    sealed["alg"] = "aes-256-gcm"
    if keyring_account:
        sealed["keyring_account"] = keyring_account
    _write_private(directory / PUBLIC_NAME, json.dumps(ident.card, sort_keys=True, indent=2) + "\n")
    # Public card is not secret, but the directory stays owner-only.
    os.chmod(directory / PUBLIC_NAME, stat.S_IRUSR | stat.S_IWUSR)
    _write_private(directory / SEAL_NAME, json.dumps(sealed, sort_keys=True, indent=2) + "\n")
    return ident


def canonical_seeds(sign_seed: bytes, box_seed: bytes) -> bytes:
    return json.dumps(
        {"box_seed": b64e(box_seed), "sign_seed": b64e(sign_seed)},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def open_keystore(directory: Path, password: bytes) -> Identity:
    directory = Path(directory)
    sealed = json.loads((directory / SEAL_NAME).read_text(encoding="utf-8"))
    raw = json.loads(_open_bytes(password, sealed).decode("utf-8"))
    ident = _identity_from_seeds(b64d(raw["sign_seed"]), b64d(raw["box_seed"]), seal_kind=str(sealed.get("seal") or ""))
    return ident


class _OsKeyring:
    """String adapter over the ``keyring`` package. Secrets stay bytes here."""

    def __init__(self, module: Any) -> None:
        self._module = module

    def get(self, account: str) -> bytes | None:
        raw = self._module.get_password(KEYRING_SERVICE, account)
        if not raw:
            return None
        try:
            return b64d(str(raw))
        except QNMRefuse:
            return None

    def set(self, account: str, secret: bytes) -> None:
        self._module.set_password(KEYRING_SERVICE, account, b64e(secret))


def system_keyring() -> _OsKeyring | None:
    """OS keyring when the package and a real backend are both present.

    A missing package, a fail/null backend, or a probe error is not a
    backend. Callers then use the explicit file fallback.
    """
    try:
        import keyring
    except ImportError:
        return None
    try:
        backend = keyring.get_keyring()
        priority = int(getattr(backend, "priority", 0) or 0)
        name = type(backend).__name__.lower()
        if priority <= 0 or "fail" in name or "null" in name:
            return None
        backend.get_password(KEYRING_SERVICE, "qnm-node-probe-absent")
    except Exception:
        return None
    return _OsKeyring(keyring)


def _store_keyring_secret(ring: Any, password: bytes) -> str | None:
    if ring is None:
        return None
    account = os.urandom(16).hex()
    try:
        ring.set(account, password)
        if ring.get(account) != password:
            return None
    except Exception:
        return None
    return account


def _read_keyring_secret(ring: Any, sealed: dict[str, Any]) -> bytes:
    if ring is None:
        raise QNMRefuse(
            "FED-PASSPHRASE",
            "owner keystore is in the OS keyring and that keyring is not available",
        )
    account = str(sealed.get("keyring_account") or "")
    if not account:
        raise QNMRefuse("FED-PASSPHRASE", "owner keystore is missing its keyring account id")
    try:
        secret = ring.get(account)
    except QNMRefuse:
        raise
    except Exception as exc:  # noqa: BLE001
        raise QNMRefuse("FED-PASSPHRASE", "OS keyring did not open") from exc
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        raise QNMRefuse("FED-PASSPHRASE", "OS keyring has no secret for this keystore")
    return bytes(secret)


def _open_owner(directory: Path, passphrase: str | None, ring: Any) -> Identity:
    if passphrase:
        ident = open_keystore(directory, passphrase.encode("utf-8"))
        _write_custody(directory, ident.seal_kind, fallback=ident.seal_kind == SEAL_FILE)
        return ident
    sealed = json.loads((directory / SEAL_NAME).read_text(encoding="utf-8"))
    kind = str(sealed.get("seal") or "")
    if kind == SEAL_KEYRING:
        secret = _read_keyring_secret(ring, sealed)
        ident = open_keystore(directory, secret)
        _write_custody(directory, SEAL_KEYRING, fallback=False)
        return ident
    if kind == SEAL_PASSPHRASE:
        raise QNMRefuse(
            "FED-PASSPHRASE",
            "owner keystore needs QNM_NODE_PASSPHRASE",
        )
    unattended = directory / UNATTENDED_NAME
    if kind == SEAL_FILE or unattended.is_file():
        if not unattended.is_file():
            raise QNMRefuse("FED-PASSPHRASE", "unattended seal file is missing")
        ident = open_keystore(directory, unattended.read_bytes())
        _write_custody(directory, SEAL_FILE, fallback=True)
        return ident
    raise QNMRefuse(
        "FED-PASSPHRASE",
        "owner keystore needs QNM_NODE_PASSPHRASE or the unattended secret",
    )


def load_or_create_owner(
    directory: Path,
    passphrase: str | None,
    *,
    keyring: Any = _KEYRING_AUTO,
) -> Identity:
    """Owner identity. Passphrase, else OS keyring, else an explicit file fallback."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, stat.S_IRWXU)
    ring = system_keyring() if keyring is _KEYRING_AUTO else keyring
    if (directory / SEAL_NAME).is_file():
        return _open_owner(directory, passphrase, ring)
    if passphrase:
        ident = create_keystore(directory, passphrase.encode("utf-8"), seal_kind=SEAL_PASSPHRASE)
        _write_custody(directory, SEAL_PASSPHRASE, fallback=False)
        return ident
    password = os.urandom(32)
    account = _store_keyring_secret(ring, password)
    if account is not None:
        ident = create_keystore(
            directory,
            password,
            seal_kind=SEAL_KEYRING,
            keyring_account=account,
        )
        _write_custody(directory, SEAL_KEYRING, fallback=False)
        return ident
    _write_unattended_file(directory, password)
    ident = create_keystore(directory, password, seal_kind=SEAL_FILE)
    _write_custody(directory, SEAL_FILE, fallback=True)
    return ident


def owner_unlock_secret(directory: Path, *, keyring: Any = _KEYRING_AUTO) -> bytes:
    """Unattended secret for this directory. Refuses a passphrase seal.

    File-tier reads ``unattended.seal``. Keyring-tier reads the OS
    keyring. A passphrase seal has nothing to return.
    """
    directory = Path(directory)
    ring = system_keyring() if keyring is _KEYRING_AUTO else keyring
    sealed = json.loads((directory / SEAL_NAME).read_text(encoding="utf-8"))
    kind = str(sealed.get("seal") or "")
    if kind == SEAL_PASSPHRASE:
        raise QNMRefuse("FED-PASSPHRASE", "passphrase seals do not store an unattended secret")
    if kind == SEAL_KEYRING:
        return _read_keyring_secret(ring, sealed)
    path = directory / UNATTENDED_NAME
    if path.is_file():
        return path.read_bytes()
    raise QNMRefuse("FED-PASSPHRASE", "unattended secret is not in the identity directory")
