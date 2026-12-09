"""Minimal internal CA cert registry: per-org, signed records attesting
that an org's registered public key is currently trusted by the CA
(the neutral issuing-authority role, distinct from any org's own
keypair). Issued/renewed/revoked only by `scripts/manage_ca.py`, verified
here against the CA root public key at `keys/ca/public.pem`.

This is an extension point alongside `app/policy/trust_registry.py`, not
a replacement for it: this module answers "is this org's key currently
CA-trusted at all"; `trust_registry.py` answers "what tier do we grant
it". Both must pass independently.

Deliberately lighter than a real PKI: no ACME, no OCSP, no live
responder. Every check below is a local signature + timestamp check
against a record already on disk - see `docs/deployment-model.md`.
"""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.common.audit import canonical_json
from app.common.crypto import load_private_key, load_public_key, sign, verify

DEFAULT_VALIDITY_DAYS = 14

_CA_DIRNAME = "ca"
_CERTS_SUBDIR = "certs"
_SIGNATURE_FIELD = "issuer_signature"


class CertInvalidError(Exception):
    """Raised for any cert record that isn't currently valid: missing, a
    CA signature that doesn't verify, a fingerprint mismatch, expired, or
    revoked. Callers must treat this as untrusted, never as an implicit
    allow."""


def ca_dir(keys_dir: Path) -> Path:
    return keys_dir / _CA_DIRNAME


def ca_root_public_key_path(keys_dir: Path) -> Path:
    return ca_dir(keys_dir) / "public.pem"


def ca_root_private_key_path(keys_dir: Path) -> Path:
    return ca_dir(keys_dir) / "private.pem"


def cert_record_path(keys_dir: Path, org_id: str) -> Path:
    return ca_dir(keys_dir) / _CERTS_SUBDIR / f"{org_id}.json"


def load_ca_root_private_key(keys_dir: Path, passphrase: bytes) -> Ed25519PrivateKey:
    return load_private_key(ca_root_private_key_path(keys_dir), password=passphrase)


def fingerprint_public_key(public_key_path: Path) -> str:
    """Stable sha256 fingerprint of a public key file, independent of PEM
    formatting (line wrapping, trailing newline), by hashing the key's
    DER encoding rather than the raw file bytes."""
    public_key = load_public_key(public_key_path)
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def _signable_fields(record: dict) -> dict:
    return {k: v for k, v in record.items() if k != _SIGNATURE_FIELD}


def _sign_record(root_private_key: Ed25519PrivateKey, record: dict) -> str:
    signature = sign(root_private_key, canonical_json(_signable_fields(record)))
    return base64.b64encode(signature).decode("ascii")


def _verify_record_signature(root_public_key: Ed25519PublicKey, record: dict) -> bool:
    signature_b64 = record.get(_SIGNATURE_FIELD)
    if not signature_b64:
        return False
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError):
        return False
    return verify(root_public_key, canonical_json(_signable_fields(record)), signature)


def _write_record(keys_dir: Path, org_id: str, record: dict) -> dict:
    path = cert_record_path(keys_dir, org_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return record


def _load_record(keys_dir: Path, org_id: str) -> dict | None:
    path = cert_record_path(keys_dir, org_id)
    if not path.exists():
        return None
    return json.loads(path.read_text())


def _build_and_sign(
    keys_dir: Path, org_id: str, root_private_key: Ed25519PrivateKey, validity_days: int, now: datetime
) -> dict:
    org_public_key_path = keys_dir / org_id / "public.pem"
    if not org_public_key_path.exists():
        raise FileNotFoundError(
            f"no public key on file for org {org_id!r} at {org_public_key_path}; "
            "run scripts/generate_keys.py first"
        )
    record = {
        "org_id": org_id,
        "public_key_fingerprint": fingerprint_public_key(org_public_key_path),
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=validity_days)).isoformat(),
        "revoked_at": None,
    }
    record[_SIGNATURE_FIELD] = _sign_record(root_private_key, record)
    return record


def issue_cert(
    keys_dir: Path,
    org_id: str,
    root_private_key: Ed25519PrivateKey,
    validity_days: int = DEFAULT_VALIDITY_DAYS,
    now: datetime | None = None,
) -> dict:
    """Issue a brand-new cert record for `org_id`. Refuses to overwrite an
    existing, not-yet-revoked record - call `renew_cert` to extend one,
    or `revoke_cert` first."""
    existing = _load_record(keys_dir, org_id)
    if existing is not None and existing.get("revoked_at") is None:
        raise FileExistsError(
            f"org {org_id!r} already has a cert record; use --renew to extend it "
            "or --revoke it first"
        )
    now = now or datetime.now(timezone.utc)
    record = _build_and_sign(keys_dir, org_id, root_private_key, validity_days, now)
    return _write_record(keys_dir, org_id, record)


def renew_cert(
    keys_dir: Path,
    org_id: str,
    root_private_key: Ed25519PrivateKey,
    validity_days: int = DEFAULT_VALIDITY_DAYS,
    now: datetime | None = None,
) -> dict:
    """Replace `org_id`'s existing cert record with a freshly-signed one
    (new `issued_at`/`expires_at`, `revoked_at` cleared). Supersedes
    whatever was on disk before, including an expired or revoked
    record."""
    if _load_record(keys_dir, org_id) is None:
        raise FileNotFoundError(f"no existing cert record for org {org_id!r}; use --issue first")
    now = now or datetime.now(timezone.utc)
    record = _build_and_sign(keys_dir, org_id, root_private_key, validity_days, now)
    return _write_record(keys_dir, org_id, record)


def revoke_cert(keys_dir: Path, org_id: str, root_private_key: Ed25519PrivateKey, now: datetime | None = None) -> dict:
    """Mark `org_id`'s existing cert record revoked, re-signed so the
    revocation itself is tamper-evident."""
    record = _load_record(keys_dir, org_id)
    if record is None:
        raise FileNotFoundError(f"no existing cert record for org {org_id!r}; nothing to revoke")
    now = now or datetime.now(timezone.utc)
    updated = _signable_fields(record)
    updated["revoked_at"] = now.isoformat()
    updated[_SIGNATURE_FIELD] = _sign_record(root_private_key, updated)
    return _write_record(keys_dir, org_id, updated)


def verify_cert(keys_dir: Path, org_id: str, public_key_fingerprint: str, now: datetime | None = None) -> dict:
    """Raise `CertInvalidError` unless `org_id` currently has a CA-issued,
    root-signature-valid, non-expired, non-revoked cert record for
    exactly `public_key_fingerprint`. Returns the record on success."""
    record = _load_record(keys_dir, org_id)
    if record is None:
        raise CertInvalidError(f"no cert record on file for org {org_id!r}")

    root_public_key_path = ca_root_public_key_path(keys_dir)
    if not root_public_key_path.exists():
        raise CertInvalidError("no CA root public key on file; has the CA been initialized?")
    root_public_key = load_public_key(root_public_key_path)
    if not _verify_record_signature(root_public_key, record):
        raise CertInvalidError(f"cert record for org {org_id!r} has an invalid CA signature")

    if record["public_key_fingerprint"] != public_key_fingerprint:
        raise CertInvalidError(
            f"cert record for org {org_id!r} does not match this public key "
            "(rotated without reissuing a cert?)"
        )

    if record.get("revoked_at"):
        raise CertInvalidError(f"cert for org {org_id!r} was revoked at {record['revoked_at']}")

    now = now or datetime.now(timezone.utc)
    expires_at = datetime.fromisoformat(record["expires_at"])
    if now >= expires_at:
        raise CertInvalidError(f"cert for org {org_id!r} expired at {record['expires_at']}")

    return record


def list_certs(keys_dir: Path) -> dict[str, dict]:
    """Every cert record on file, each annotated with a `status` computed
    against the CA root key and the current time. Read-only, no
    passphrase needed (only the root *public* key is used)."""
    certs_dir = ca_dir(keys_dir) / _CERTS_SUBDIR
    if not certs_dir.exists():
        return {}

    results: dict[str, dict] = {}
    for path in sorted(certs_dir.glob("*.json")):
        org_id = path.stem
        record = json.loads(path.read_text())
        try:
            verify_cert(keys_dir, org_id, record["public_key_fingerprint"])
            status = "valid"
        except CertInvalidError as exc:
            status = str(exc)
        results[org_id] = dict(record, status=status)
    return results
