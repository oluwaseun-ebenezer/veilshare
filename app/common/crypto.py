"""Per-org Ed25519 keypair generation, loading, signing and verification.

Used for org/hub keypair generation (`scripts/generate_keys.py`) and for
the CA root keypair (`scripts/manage_ca.py`,
`app/policy/cert_registry.py`). Signing/verification are the T3
mitigation in `docs/threat-model.md` (payload integrity).

Every org/hub key is generated and loaded unencrypted (`passphrase`/
`password` omitted); only the CA root key passes one, see
`scripts/manage_ca.py` for why that asymmetry is deliberate.
"""
from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature

PRIVATE_KEY_FILENAME = "private.pem"
PUBLIC_KEY_FILENAME = "public.pem"


def generate_keypair(org_dir: Path, *, passphrase: bytes | None = None) -> tuple[Path, Path]:
    """Generate a new Ed25519 keypair and write it to `org_dir`.

    Returns (private_key_path, public_key_path). Refuses to overwrite an
    existing private key so re-running the script doesn't silently rotate
    keys that are already in use.

    `passphrase`, when given, encrypts the private key at rest with
    `cryptography`'s `BestAvailableEncryption` instead of the default
    `NoEncryption()`. Used only for the CA root key.
    """
    org_dir.mkdir(parents=True, exist_ok=True)
    priv_path = org_dir / PRIVATE_KEY_FILENAME
    pub_path = org_dir / PUBLIC_KEY_FILENAME

    if priv_path.exists():
        raise FileExistsError(
            f"{priv_path} already exists, refusing to overwrite an existing key. "
            "Delete it manually first if you really want to rotate."
        )

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    encryption_algorithm = (
        serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()
    )
    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption_algorithm,
    )
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path.write_bytes(priv_bytes)
    pub_path.write_bytes(pub_bytes)
    priv_path.chmod(0o600)

    return priv_path, pub_path


def load_private_key(path: Path, password: bytes | None = None) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=password)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"could not load private key at {path} (wrong passphrase?): {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError(f"{path} is not an Ed25519 private key")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError(f"{path} is not an Ed25519 public key")
    return key


def sign(private_key: Ed25519PrivateKey, payload: bytes) -> bytes:
    return private_key.sign(payload)


def verify(public_key: Ed25519PublicKey, payload: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, payload)
        return True
    except InvalidSignature:
        return False
