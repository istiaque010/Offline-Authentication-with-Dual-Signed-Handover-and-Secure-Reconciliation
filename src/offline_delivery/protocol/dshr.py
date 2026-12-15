"""DSHR: dual-signed handover record (Eq. 10-13), transcript hash, receipts and event IDs.

statement = {v, order_id, package_id, sid, h_auth, t_i, pk_a, pk_b, meaning}
D         = SHA256(canonical(["HANDOVER-v1", statement]))
sigma_DA  = Ed25519(skA, "DSHR-v1" || 0x00 || D);  sigma_DB likewise with skB
h_auth    = SHA256(canonical(["TRANSCRIPT-v1", SHA256(oac_bytes), challenge, sigma_A, sigma_UV, level]))
EID       = SHA256(canonical(["EVENT-v1", order_id, package_id, SID, pk_b]))   (Eq. 14)
Acknowledgement order: Bob proposes t_i in AUTH_RESULT -> Alice signs first (HANDOVER_ACK)
-> Bob verifies and countersigns -> queued. Missing Alice signature => HANDOVER_INCOMPLETE.
"""
from __future__ import annotations

from typing import Any

from ..constants import DOMAIN_DSHR, DOMAIN_RECEIPT, LABEL_EVENT, LABEL_HANDOVER, LABEL_TRANSCRIPT, PROTOCOL_VERSION
from ..crypto.hashing import h_canonical, sha256
from ..crypto.keys import KeyPair
from ..crypto.signatures import sign_bytes, verify_bytes

MEANING = "RECIPIENT_AND_COURIER_ACKNOWLEDGE_SIMULATED_HANDOVER"


def transcript_hash(oac_bytes: bytes, challenge: dict[str, Any], sig_a: bytes, sig_uv: bytes | None, level: str) -> bytes:
    return h_canonical([LABEL_TRANSCRIPT, sha256(oac_bytes), challenge, sig_a, sig_uv, level])


def statement(order_id: str, package_id: str, sid: bytes, h_auth: bytes, t_i: int, pk_a: bytes, pk_b: bytes) -> dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "order_id": order_id, "package_id": package_id, "sid": sid, "h_auth": h_auth,
            "t_i": t_i, "pk_a": pk_a, "pk_b": pk_b, "meaning": MEANING}


def statement_digest(stmt: dict[str, Any]) -> bytes:
    return h_canonical([LABEL_HANDOVER, stmt])


def sign_statement(kp: KeyPair, stmt: dict[str, Any]) -> bytes:
    return sign_bytes(kp, DOMAIN_DSHR, statement_digest(stmt))


def verify_statement(pk: bytes, stmt: dict[str, Any], sig: Any) -> bool:
    return verify_bytes(pk, DOMAIN_DSHR, statement_digest(stmt), sig)


def verify_dshr(dshr: dict[str, Any], signers: str = "both") -> bool:
    """``signers`` other than "both" exist only for the signature-only arms of stage v7a."""
    stmt = dshr.get("stmt")
    if not isinstance(stmt, dict):
        return False
    return ((signers == "courier" or verify_statement(stmt.get("pk_a", b""), stmt, dshr.get("sig_da")))
            and (signers == "recipient" or verify_statement(stmt.get("pk_b", b""), stmt, dshr.get("sig_db"))))


def event_id(order_id: str, package_id: str, sid: bytes, pk_b: bytes) -> str:
    return h_canonical([LABEL_EVENT, order_id, package_id, sid, pk_b]).hex()


# ----- B3 single-signed receipt (no session / transcript binding) -----

def receipt_body(order_id: str, package_id: str, t_i: int, pk_a: bytes, pk_b: bytes) -> dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "order_id": order_id, "package_id": package_id, "t_i": t_i, "pk_a": pk_a, "pk_b": pk_b}


def sign_receipt(kp: KeyPair, body: dict[str, Any]) -> bytes:
    return sign_bytes(kp, DOMAIN_RECEIPT, h_canonical(["RECEIPT-v1", body]))


def verify_receipt(pk: bytes, body: dict[str, Any], sig: Any) -> bool:
    return verify_bytes(pk, DOMAIN_RECEIPT, h_canonical(["RECEIPT-v1", body]), sig)
