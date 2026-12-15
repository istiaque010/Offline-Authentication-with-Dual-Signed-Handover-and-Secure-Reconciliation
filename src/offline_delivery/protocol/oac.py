"""Offline Authorization Capsule: OAC_i = (ID_i, PKG_i, pkA, pkB, P_i, T_i, F_i, Pi_i).

Field mapping (see docs/PROTOCOL_MESSAGES.md):
  ID_i  -> order_id          PKG_i -> package_id       pkA -> pk_a (+ optional pk_a_uv)
  pkB   -> pk_b              P_i   -> perm             T_i -> [t_from, t_until]
  F_i   -> fresh {snapshot_id, seq, t_status}          Pi_i -> policy {policy_id, version, hash}
The issuer signs DOMAIN_OAC || 0x00 || canonical_cbor(body)  (pure Ed25519).
"""
from __future__ import annotations

from typing import Any

from ..constants import DOMAIN_OAC, PERMISSION_RECEIVE, PROTOCOL_VERSION, Reason
from ..crypto.keys import KeyPair
from .messages import ProtocolError, open_sealed, require, seal

OAC_SCHEMA = {"v": int, "oac_id": str, "order_id": str, "package_id": str, "pk_a": bytes, "pk_b": bytes,
              "perm": str, "t_from": int, "t_until": int, "value_krw": int, "device_class": str,
              "fresh": dict, "policy": dict}


def build_oac(oac_id: str, order_id: str, package_id: str, pk_a: bytes, pk_a_uv: bytes | None, pk_b: bytes,
              t_from: int, t_until: int, value_krw: int, device_class: str, snapshot: dict[str, Any],
              policy_ref: dict[str, Any]) -> dict[str, Any]:
    return {
        "v": PROTOCOL_VERSION, "oac_id": oac_id, "order_id": order_id, "package_id": package_id,
        "pk_a": pk_a, "pk_a_uv": pk_a_uv, "pk_b": pk_b, "perm": PERMISSION_RECEIVE,
        "t_from": t_from, "t_until": t_until, "value_krw": value_krw, "device_class": device_class,
        "fresh": {"snapshot_id": snapshot["snapshot_id"], "seq": snapshot["seq"], "t_status": snapshot["t_status"]},
        "policy": policy_ref,
    }


def sign_oac(server: KeyPair, body: dict[str, Any]) -> dict[str, bytes]:
    return seal(server, DOMAIN_OAC, body)


def open_oac(server_pk: bytes, blob: Any) -> dict[str, Any]:
    body = open_sealed(server_pk, DOMAIN_OAC, blob, Reason.BAD_ISSUER_SIGNATURE)
    require(body, OAC_SCHEMA)
    if body["v"] != PROTOCOL_VERSION:
        raise ProtocolError(Reason.UNSUPPORTED_VERSION)
    if len(body["pk_a"]) != 32 or len(body["pk_b"]) != 32:
        raise ProtocolError(Reason.SCHEMA_INVALID, "bad key length")
    if body.get("pk_a_uv") is not None and (not isinstance(body["pk_a_uv"], bytes) or len(body["pk_a_uv"]) != 32):
        raise ProtocolError(Reason.SCHEMA_INVALID, "bad uv key")
    return body
