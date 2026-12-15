"""Canonical CBOR profile (see docs/CRYPTO_SPEC.md).

Profile "OD-CBOR-1":
* RFC 8949 section 4.2.1 core deterministic encoding as implemented by ``cbor2`` with
  ``canonical=True`` (shortest-form integers/lengths, definite lengths, map keys sorted
  by the bytewise lexicographic order of their encodings).
* Allowed types only: int, str (UTF-8), bytes, bool, None, list, dict with *str* keys.
* Floats, tags, sets, datetimes and non-string map keys are rejected so that every
  signed structure has exactly one byte representation.
* ``decode_canonical`` re-encodes the decoded object and rejects the input unless it is
  byte-identical (rejects non-canonical / malleable encodings and trailing bytes).
"""
from __future__ import annotations

from typing import Any

import cbor2


class CanonicalEncodingError(ValueError):
    pass


def _check(obj: Any, depth: int = 0) -> None:
    if depth > 16:
        raise CanonicalEncodingError("nesting too deep")
    if obj is None or isinstance(obj, (bool, str, bytes)):
        return
    if isinstance(obj, int):
        if not -(2**63) <= obj < 2**64:
            raise CanonicalEncodingError("integer out of range")
        return
    if isinstance(obj, list | tuple):
        for x in obj:
            _check(x, depth + 1)
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise CanonicalEncodingError("map keys must be text strings")
            _check(v, depth + 1)
        return
    raise CanonicalEncodingError(f"type not allowed in canonical profile: {type(obj).__name__}")


def _normalize(obj: Any) -> Any:
    if isinstance(obj, tuple):
        return [_normalize(x) for x in obj]
    if isinstance(obj, list):
        return [_normalize(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _normalize(v) for k, v in obj.items()}
    return obj


def encode_canonical(obj: Any) -> bytes:
    _check(obj)
    return cbor2.dumps(_normalize(obj), canonical=True)


def decode_canonical(data: bytes, max_len: int = 65536) -> Any:
    if not isinstance(data, bytes | bytearray):
        raise CanonicalEncodingError("input must be bytes")
    if len(data) > max_len:
        raise CanonicalEncodingError("input too large")
    try:
        obj = cbor2.loads(bytes(data))
    except Exception as exc:  # cbor2 raises several exception types
        raise CanonicalEncodingError(f"malformed CBOR: {exc}") from exc
    try:
        again = encode_canonical(obj)
    except CanonicalEncodingError:
        raise
    if again != bytes(data):
        raise CanonicalEncodingError("non-canonical encoding")
    return obj
