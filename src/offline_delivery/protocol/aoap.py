"""AOAP: session-bound challenge-response (Eq. 7-9) with optional independent assurance.

m = SHA256(canonical(["AUTH-v1", rB, SID, order_id, package_id, pk_b]))
sigma_A  = Ed25519(skA,    "AUTH-v1"    || 0x00 || m)
sigma_UV = Ed25519(skA_uv, "AUTH-UV-v1" || 0x00 || m)   (only when policy_req == "UV")
The UV key is a *separate simulated* user-verification-gated credential; it is not
hardware-backed (docs/LIMITATIONS.md).
"""
from __future__ import annotations

import secrets
from typing import Any

from ..constants import DOMAIN_AUTH, DOMAIN_AUTH_UV, LABEL_AUTH, PROTOCOL_VERSION
from ..crypto.hashing import h_canonical
from ..crypto.keys import KeyPair
from ..crypto.signatures import sign_bytes, verify_bytes

NONCE_BYTES = 16  # 128-bit nonce and session id


def new_challenge(order_id: str, package_id: str, pk_b: bytes, t_challenge: int, policy_req: str) -> dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "rb": secrets.token_bytes(NONCE_BYTES), "sid": secrets.token_bytes(NONCE_BYTES),
            "order_id": order_id, "package_id": package_id, "pk_b": pk_b, "t_challenge": t_challenge,
            "policy_req": policy_req}


def challenge_digest(ch: dict[str, Any]) -> bytes:
    return h_canonical([LABEL_AUTH, ch["rb"], ch["sid"], ch["order_id"], ch["package_id"], ch["pk_b"]])


def sign_challenge(ska: KeyPair, ch: dict[str, Any]) -> bytes:
    return sign_bytes(ska, DOMAIN_AUTH, challenge_digest(ch))


def sign_challenge_uv(ska_uv: KeyPair, ch: dict[str, Any]) -> bytes:
    return sign_bytes(ska_uv, DOMAIN_AUTH_UV, challenge_digest(ch))


def verify_response(pk_a: bytes, ch: dict[str, Any], sig: Any) -> bool:
    return verify_bytes(pk_a, DOMAIN_AUTH, challenge_digest(ch), sig)


def verify_uv(pk_a_uv: bytes | None, ch: dict[str, Any], sig: Any) -> bool:
    return pk_a_uv is not None and verify_bytes(pk_a_uv, DOMAIN_AUTH_UV, challenge_digest(ch), sig)
