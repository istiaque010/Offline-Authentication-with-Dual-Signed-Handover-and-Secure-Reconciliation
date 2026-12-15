"""Third-party attribution for stage v7a: which keys demonstrably acknowledged a record's statement?

Written against the record format and public keys only; it does not use the reconciliation server. An answer
concerns participation of a key. It does not show that a parcel moved or who held the key.
"""
from __future__ import annotations

from typing import Any

from ..constants import DOMAIN_DSHR, DOMAIN_RECEIPT, DOMAIN_UPLOAD, LABEL_HANDOVER
from ..crypto.hashing import h_canonical
from ..crypto.signatures import verify_bytes


def _statement_signed(pk: bytes, stmt: Any, sig: Any) -> bool:
    return isinstance(stmt, dict) and sig is not None and verify_bytes(pk, DOMAIN_DSHR, h_canonical([LABEL_HANDOVER, stmt]), sig)


def attribute(body: dict, sealed: dict | None, pk_a: bytes, pk_b: bytes) -> dict[str, bool]:
    rec = body.get("record") or {}
    stmt = rec.get("stmt")
    recipient = _statement_signed(pk_a, stmt, rec.get("sig_da"))
    courier = _statement_signed(pk_b, stmt, rec.get("sig_db"))
    if rec.get("sig_a") is not None and "stmt" not in rec:   # unbound receipt
        ch = body.get("challenge") or {}
        rb = {"v": 1, "order_id": ch.get("order_id"), "package_id": ch.get("package_id"), "t_i": rec.get("t_i"),
              "pk_a": pk_a, "pk_b": pk_b}
        recipient = verify_bytes(pk_a, DOMAIN_RECEIPT, h_canonical(["RECEIPT-v1", rb]), rec["sig_a"])
    if sealed is not None:
        courier = courier or verify_bytes(pk_b, DOMAIN_UPLOAD, sealed["b"], sealed["s"])
    return {"recipient": bool(recipient), "courier": bool(courier)}
