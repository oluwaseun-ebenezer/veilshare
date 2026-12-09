#!/usr/bin/env python3
"""Admin-only tool operating the minimal internal CA (`keys/ca/`): a
neutral issuing authority distinct from any org's own keypair, used to
mint, renew, revoke, and list short-lived cert records attesting that a
given org's registered public key is currently trusted
(app/policy/cert_registry.py). Never exposed as a public, self-service
endpoint - same operating pattern as scripts/manage_trust_tiers.py.
Every issue/renew/revoke also writes to that org's own hash-chained
audit log (app/common/audit.py).

The CA root private key is the one key in this repo that is encrypted at
rest for real (`cryptography`'s `BestAvailableEncryption`, not
`NoEncryption()` as used for every other key). The passphrase is read
from the VEILSHARE_CA_PASSPHRASE env var if set, otherwise prompted for
interactively - never hardcoded, never placed in docker-compose.yml or
any committed file. This is feasible specifically because this script is
a human-run admin tool, not a long-running service: a human is always
present to supply it. Org/service keys stay exactly as documented in
docs/threat-model.md (T8's org-key row) - a long-running container has
nobody present to type a passphrase at startup, so encrypting those too
would just move the plaintext secret into an environment variable,
not a security improvement.

Usage:
    python scripts/manage_ca.py --init
    python scripts/manage_ca.py --issue org-a
    python scripts/manage_ca.py --renew org-a
    python scripts/manage_ca.py --revoke org-a
    python scripts/manage_ca.py --list
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from app.common import audit  # noqa: E402
from app.common.crypto import generate_keypair  # noqa: E402
from app.policy import cert_registry as ca  # noqa: E402

PASSPHRASE_ENV_VAR = "VEILSHARE_CA_PASSPHRASE"  # nosec B105 - env var name, not a secret

_ACTIONS = {
    "issue": (ca.issue_cert, audit.CA_CERT_ISSUED, "issued"),
    "renew": (ca.renew_cert, audit.CA_CERT_RENEWED, "renewed"),
}


def _read_passphrase(confirm: bool = False) -> bytes:
    env_value = os.environ.get(PASSPHRASE_ENV_VAR)
    if env_value:
        return env_value.encode("utf-8")

    passphrase = getpass.getpass("CA root key passphrase: ")
    if not passphrase:
        raise SystemExit("passphrase must not be empty")
    if confirm and getpass.getpass("Confirm passphrase: ") != passphrase:
        raise SystemExit("passphrases did not match")
    return passphrase.encode("utf-8")


def _audit_db_path(org_id: str, override: str | None) -> Path:
    return Path(override) if override else REPO_ROOT / "data" / f"{org_id}-audit.db"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--keys-dir", default=str(REPO_ROOT / "keys"))
    parser.add_argument("--validity-days", type=int, default=ca.DEFAULT_VALIDITY_DAYS)
    parser.add_argument(
        "--audit-db-path",
        default=None,
        help="Defaults to data/<org_id>-audit.db, matching the running node's own audit log",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--init", action="store_true", help="One-time: generate the CA root keypair")
    group.add_argument("--issue", metavar="ORG_ID")
    group.add_argument("--renew", metavar="ORG_ID")
    group.add_argument("--revoke", metavar="ORG_ID")
    group.add_argument("--list", action="store_true")
    args = parser.parse_args()

    keys_dir = Path(args.keys_dir)

    if args.init:
        passphrase = _read_passphrase(confirm=True)
        try:
            priv_path, pub_path = generate_keypair(keys_dir / "ca", passphrase=passphrase)
        except FileExistsError as exc:
            raise SystemExit(f"[skip] {exc}") from exc
        print("[ok] CA root keypair generated")
        print(f"       private key: {priv_path} (passphrase-encrypted)")
        print(f"       public key:  {pub_path}")
        return

    if args.list:
        records = ca.list_certs(keys_dir)
        if not records:
            print("No cert records issued yet.")
            return
        print(json.dumps(records, indent=2, sort_keys=True))
        return

    org_id = args.issue or args.renew or args.revoke
    passphrase = _read_passphrase()
    try:
        root_private_key = ca.load_ca_root_private_key(keys_dir, passphrase)
    except (FileNotFoundError, ValueError) as exc:
        raise SystemExit(f"error: {exc}") from exc

    try:
        if args.issue:
            func, event_type, label = _ACTIONS["issue"]
            record = func(keys_dir, org_id, root_private_key, validity_days=args.validity_days)
        elif args.renew:
            func, event_type, label = _ACTIONS["renew"]
            record = func(keys_dir, org_id, root_private_key, validity_days=args.validity_days)
        else:
            record = ca.revoke_cert(keys_dir, org_id, root_private_key)
            event_type, label = audit.CA_CERT_REVOKED, "revoked"
    except (FileExistsError, FileNotFoundError) as exc:
        raise SystemExit(f"error: {exc}") from exc

    audit_db_path = _audit_db_path(org_id, args.audit_db_path)
    audit.append_entry(
        audit_db_path,
        event_type,
        {
            "org_id": org_id,
            "public_key_fingerprint": record["public_key_fingerprint"],
            "issued_at": record["issued_at"],
            "expires_at": record["expires_at"],
            "revoked_at": record["revoked_at"],
        },
    )

    print(f"[{org_id}] cert {label} -> {ca.cert_record_path(keys_dir, org_id)}")


if __name__ == "__main__":
    main()
