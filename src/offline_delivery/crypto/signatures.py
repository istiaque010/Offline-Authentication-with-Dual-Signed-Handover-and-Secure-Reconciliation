"""Domain-separated Ed25519 signing.

Convention (docs/CRYPTO_SPEC.md): signed message = DOMAIN_TAG || 0x00 || payload_bytes,
where payload_bytes is either canonical CBOR of a structure (OAC, policy, status,
assignment) or a 32-byte SHA-256 digest of a canonical list (AOAP m, DSHR D).
Pure Ed25519 (RFC 8032), not Ed25519ph.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from cryptography.exceptions import InvalidSignature

from .canonical import encode_canonical
from .keys import KeyPair, load_public


OPS: Counter = Counter()  # measured operation counts (Table T07)


def signing_input(domain: bytes, payload: bytes) -> bytes:
    if b"\x00" in domain:
        raise ValueError("domain tag must not contain NUL")
    return domain + b"\x00" + payload


def sign_bytes(kp: KeyPair, domain: bytes, payload: bytes) -> bytes:
    OPS["ed25519_sign"] += 1
    return kp.private.sign(signing_input(domain, payload))


def verify_bytes(public_key: bytes, domain: bytes, payload: bytes, signature: Any) -> bool:
    OPS["ed25519_verify"] += 1
    if not isinstance(signature, bytes) or len(signature) != 64:
        return False
    try:
        load_public(public_key).verify(signature, signing_input(domain, payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign_obj(kp: KeyPair, domain: bytes, obj: Any) -> tuple[bytes, bytes]:
    """Return (canonical_bytes, signature)."""
    data = encode_canonical(obj)
    return data, sign_bytes(kp, domain, data)
