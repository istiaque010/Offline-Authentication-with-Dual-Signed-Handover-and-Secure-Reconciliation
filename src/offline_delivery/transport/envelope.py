"""QR-safe message envelope.

Wire format (before QR text encoding): canonical CBOR map
    {"v": 1, "t": <message_type>, "p": <payload bytes (canonical CBOR)>, "c": <crc32>}
The CRC only detects transport corruption; security comes from signatures.

Text encoding for QR: "OD1" + "+" + Base45(envelope) (RFC 9285; alphanumeric QR mode),
or "OD1" + "~" + Base64url (byte mode) for comparison. OpenCV's string API mangles raw
binary payloads (bytes >= 0x80 are transcoded), so raw byte mode is not used.
"""
from __future__ import annotations

import base64
import zlib
from typing import Any

from ..constants import PROTOCOL_VERSION, Reason
from ..crypto.canonical import CanonicalEncodingError, decode_canonical, encode_canonical

B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
B45_IDX = {c: i for i, c in enumerate(B45)}
MESSAGE_TYPES = {"OAC", "TOKEN", "CHALLENGE", "RESPONSE", "AUTH_RESULT", "HANDOVER_ACK", "RECEIPT_ACK"}
MAX_ENVELOPE_BYTES = 8192


class EnvelopeError(ValueError):
    def __init__(self, reason: Reason, msg: str = ""):
        super().__init__(f"{reason.value}: {msg}")
        self.reason = reason


def b45encode(data: bytes) -> str:
    out = []
    for i in range(0, len(data) - 1, 2):
        n = data[i] * 256 + data[i + 1]
        c, n = divmod(n, 45 * 45)
        e, d = divmod(n, 45)
        out += [B45[d], B45[e], B45[c]]
    if len(data) % 2:
        e, d = divmod(data[-1], 45)
        out += [B45[d], B45[e]]
    return "".join(out)


def b45decode(text: str) -> bytes:
    try:
        vals = [B45_IDX[c] for c in text]
    except KeyError as exc:
        raise ValueError("invalid base45 character") from exc
    out = bytearray()
    for i in range(0, len(vals), 3):
        chunk = vals[i:i + 3]
        if len(chunk) == 3:
            n = chunk[0] + chunk[1] * 45 + chunk[2] * 45 * 45
            if n > 0xFFFF:
                raise ValueError("base45 triplet out of range")
            out += bytes([n >> 8, n & 0xFF])
        elif len(chunk) == 2:
            n = chunk[0] + chunk[1] * 45
            if n > 0xFF:
                raise ValueError("base45 pair out of range")
            out.append(n)
        else:
            raise ValueError("invalid base45 length")
    return bytes(out)


def pack(message_type: str, payload: dict[str, Any]) -> bytes:
    if message_type not in MESSAGE_TYPES:
        raise ValueError(f"unknown message type {message_type}")
    p = encode_canonical(payload)
    return encode_canonical({"v": PROTOCOL_VERSION, "t": message_type, "p": p, "c": zlib.crc32(p)})


def unpack(env_bytes: bytes, expected_type: str | None = None) -> tuple[str, dict[str, Any]]:
    if len(env_bytes) > MAX_ENVELOPE_BYTES:
        raise EnvelopeError(Reason.QR_PAYLOAD_TOO_LARGE, "envelope too large")
    try:
        env = decode_canonical(env_bytes)
    except CanonicalEncodingError as exc:
        raise EnvelopeError(Reason.CBOR_INVALID, str(exc)) from exc
    if not isinstance(env, dict) or set(env) != {"v", "t", "p", "c"}:
        raise EnvelopeError(Reason.ENVELOPE_INVALID, "bad envelope fields")
    if env["v"] != PROTOCOL_VERSION:
        raise EnvelopeError(Reason.UNSUPPORTED_VERSION, str(env["v"]))
    if env["t"] not in MESSAGE_TYPES:
        raise EnvelopeError(Reason.ENVELOPE_INVALID, "unknown type")
    if expected_type is not None and env["t"] != expected_type:
        raise EnvelopeError(Reason.WRONG_MESSAGE_TYPE, f"expected {expected_type}, got {env['t']}")
    if not isinstance(env["p"], bytes) or zlib.crc32(env["p"]) != env["c"]:
        raise EnvelopeError(Reason.ENVELOPE_INVALID, "checksum mismatch")
    try:
        payload = decode_canonical(env["p"])
    except CanonicalEncodingError as exc:
        raise EnvelopeError(Reason.CBOR_INVALID, str(exc)) from exc
    if not isinstance(payload, dict):
        raise EnvelopeError(Reason.SCHEMA_INVALID, "payload must be a map")
    return env["t"], payload


def to_text(env_bytes: bytes, encoding: str = "base45") -> str:
    if encoding == "base45":
        return "OD1+" + b45encode(env_bytes)
    if encoding == "base64url":
        return "OD1~" + base64.urlsafe_b64encode(env_bytes).decode().rstrip("=")
    raise ValueError(encoding)


def from_text(text: str) -> bytes:
    try:
        if text.startswith("OD1+"):
            return b45decode(text[4:])
        if text.startswith("OD1~"):
            s = text[4:]
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception as exc:
        raise EnvelopeError(Reason.ENVELOPE_INVALID, f"text decoding failed: {exc}") from exc
    raise EnvelopeError(Reason.ENVELOPE_INVALID, "unknown text prefix")
