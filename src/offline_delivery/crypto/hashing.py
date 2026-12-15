"""SHA-256 helpers over canonical structures."""
from __future__ import annotations

import hashlib
from typing import Any

from .canonical import encode_canonical


def sha256(data: bytes) -> bytes:
    from .signatures import OPS
    OPS["sha256"] += 1
    return hashlib.sha256(data).digest()


def h_canonical(obj: Any) -> bytes:
    """SHA-256 of the canonical CBOR encoding of ``obj`` (length-unambiguous)."""
    return sha256(encode_canonical(obj))


def key_id(public_key: bytes) -> str:
    """Short, non-secret identifier of a public key (first 8 bytes of SHA-256, hex)."""
    return sha256(public_key)[:8].hex()
