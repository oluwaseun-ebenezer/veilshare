import pytest

from app.common.crypto import generate_keypair, load_private_key, load_public_key, sign, verify


def test_generate_sign_verify_roundtrip(tmp_path):
    priv_path, pub_path = generate_keypair(tmp_path / "org-a")

    private_key = load_private_key(priv_path)
    public_key = load_public_key(pub_path)

    payload = b"generalized-payload-bytes"
    signature = sign(private_key, payload)

    assert verify(public_key, payload, signature) is True


def test_verify_rejects_tampered_payload(tmp_path):
    priv_path, pub_path = generate_keypair(tmp_path / "org-a")
    private_key = load_private_key(priv_path)
    public_key = load_public_key(pub_path)

    signature = sign(private_key, b"original-payload")

    assert verify(public_key, b"tampered-payload", signature) is False


def test_verify_rejects_wrong_org_key(tmp_path):
    """Org B's key must not be able to verify Org A's signature. This is
    the property the T3 mitigation (per-org signing) actually depends on.
    """
    priv_a, _ = generate_keypair(tmp_path / "org-a")
    _, pub_b = generate_keypair(tmp_path / "org-b")

    private_key_a = load_private_key(priv_a)
    public_key_b = load_public_key(pub_b)

    signature = sign(private_key_a, b"payload")

    assert verify(public_key_b, b"payload", signature) is False


def test_generate_keypair_refuses_overwrite(tmp_path):
    org_dir = tmp_path / "org-a"
    generate_keypair(org_dir)

    with pytest.raises(FileExistsError):
        generate_keypair(org_dir)


def test_passphrase_encrypted_key_loads_with_correct_passphrase(tmp_path):
    """The CA root key is the one key generated with a passphrase
    (scripts/manage_ca.py); every other key stays unencrypted."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv_path, _ = generate_keypair(tmp_path / "ca", passphrase=b"correct horse battery staple")

    key = load_private_key(priv_path, password=b"correct horse battery staple")
    assert isinstance(key, Ed25519PrivateKey)


def test_passphrase_encrypted_key_rejects_wrong_passphrase(tmp_path):
    priv_path, _ = generate_keypair(tmp_path / "ca", passphrase=b"correct horse battery staple")

    with pytest.raises(ValueError):
        load_private_key(priv_path, password=b"wrong passphrase")


def test_passphrase_encrypted_key_rejects_loading_without_passphrase(tmp_path):
    priv_path, _ = generate_keypair(tmp_path / "ca", passphrase=b"correct horse battery staple")

    with pytest.raises(ValueError):
        load_private_key(priv_path)
