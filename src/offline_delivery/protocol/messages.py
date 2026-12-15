"""Signed blob container and schema helpers.

A signed object travels as {"b": canonical_cbor_bytes, "s": ed25519_signature}; the
verifier checks the signature over exactly ``b`` and only then decodes ``b``. This removes
any sign-one-representation / verify-another ambiguity.
"""
from __future__ import annotations

from typing import Any

from ..constants import Reason
from ..crypto.canonical import CanonicalEncodingError, decode_canonical, encode_canonical
from ..crypto.hashing import sha256
from ..crypto.keys import KeyPair
from ..crypto.signatures import sign_bytes, verify_bytes


class ProtocolError(ValueError):
    def __init__(self, reason: Reason, msg: str = ""):
        super().__init__(f"{reason.value}: {msg}" if msg else reason.value)
        self.reason = reason


def seal(kp: KeyPair, domain: bytes, obj: dict[str, Any]) -> dict[str, bytes]:
    b = encode_canonical(obj)
    return {"b": b, "s": sign_bytes(kp, domain, b)}


def open_sealed(public_key: bytes, domain: bytes, blob: Any, bad_sig_reason: Reason) -> dict[str, Any]:
    if not isinstance(blob, dict) or set(blob) != {"b", "s"} or not isinstance(blob["b"], bytes):
        raise ProtocolError(Reason.SCHEMA_INVALID, "signed blob malformed")
    if not verify_bytes(public_key, domain, blob["b"], blob["s"]):
        raise ProtocolError(bad_sig_reason)
    try:
        obj = decode_canonical(blob["b"])
    except CanonicalEncodingError as exc:
        raise ProtocolError(Reason.CBOR_INVALID, str(exc)) from exc
    if not isinstance(obj, dict):
        raise ProtocolError(Reason.SCHEMA_INVALID, "signed body must be a map")
    return obj


def blob_hash(blob: dict[str, bytes]) -> bytes:
    return sha256(blob["b"])


def require(obj: dict[str, Any], schema: dict[str, type | tuple]) -> None:
    for k, t in schema.items():
        if k not in obj:
            raise ProtocolError(Reason.SCHEMA_INVALID, f"missing field {k}")
        if not isinstance(obj[k], t) or (t is int and isinstance(obj[k], bool)):
            raise ProtocolError(Reason.SCHEMA_INVALID, f"bad type for {k}")
