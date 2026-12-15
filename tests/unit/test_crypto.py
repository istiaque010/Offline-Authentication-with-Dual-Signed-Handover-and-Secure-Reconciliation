import json
from pathlib import Path

from offline_delivery.constants import DOMAIN_AUTH, DOMAIN_OAC
from offline_delivery.crypto.hashing import h_canonical, sha256
from offline_delivery.crypto.keys import KeyPair
from offline_delivery.crypto.signatures import sign_bytes, sign_obj, verify_bytes
from offline_delivery.crypto.test_vectors import VECTORS, compute_vectors


def test_sign_verify_and_negative():
    k = KeyPair.generate()
    sig = sign_bytes(k, DOMAIN_OAC, b"payload")
    assert len(sig) == 64 and len(k.public_bytes) == 32
    assert verify_bytes(k.public_bytes, DOMAIN_OAC, b"payload", sig)
    assert not verify_bytes(k.public_bytes, DOMAIN_OAC, b"payloae", sig)            # altered bytes
    assert not verify_bytes(KeyPair.generate().public_bytes, DOMAIN_OAC, b"payload", sig)  # wrong key
    assert not verify_bytes(k.public_bytes, DOMAIN_AUTH, b"payload", sig)            # wrong domain
    assert not verify_bytes(k.public_bytes, DOMAIN_OAC, b"payload", sig[:63])        # truncated
    assert not verify_bytes(k.public_bytes, DOMAIN_OAC, b"payload", None)


def test_domain_separation_prevents_cross_protocol_reuse():
    k = KeyPair.generate()
    digest = h_canonical(["AUTH-v1", b"x"])
    s = sign_bytes(k, DOMAIN_AUTH, digest)
    assert not verify_bytes(k.public_bytes, b"DSHR-v1", digest, s)


def test_fresh_keys_are_random():
    assert KeyPair.generate().public_bytes != KeyPair.generate().public_bytes


def test_known_answer_vectors():
    """Deterministic Ed25519 + canonical CBOR test vectors (docs/CRYPTO_SPEC.md)."""
    assert compute_vectors() == VECTORS


def test_sha256_known():
    assert sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
